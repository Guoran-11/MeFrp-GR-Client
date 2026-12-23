package api

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
)

func TestUpgradeSiteAPI(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")
	env.up.jsonOK("POST", "/auth/proxy/upgradeSite", map[string]any{"proxyId": 30}, "升级成功")

	rec, out := doReq(t, env.app, http.MethodPost, "/tunnel/upgrade_site", map[string]any{"proxyIds": []any{20, 21}})
	requireStatus(t, rec, 200)
	if out["message"] != "升级成功" {
		t.Errorf("message = %v", out["message"])
	}
	calls := env.up.callsTo("POST", "/auth/proxy/upgradeSite")
	if len(calls) != 1 {
		t.Fatalf("upgrade calls = %d", len(calls))
	}
	ids, _ := calls[0].Body["proxyIds"].([]any)
	if len(ids) != 2 || ids[0] != float64(20) || ids[1] != float64(21) {
		t.Errorf("proxyIds = %v", calls[0].Body["proxyIds"])
	}

	// Must be exactly two distinct tunnels.
	for _, bad := range []map[string]any{
		{"proxyIds": []any{20}},
		{"proxyIds": []any{20, 20}},
		{"proxyIds": []any{20, 21, 22}},
		{},
	} {
		rec, _ = doReq(t, env.app, http.MethodPost, "/tunnel/upgrade_site", bad)
		requireStatus(t, rec, 400)
	}
}

func TestProxyDnsCheckAPI(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")
	env.up.jsonOK("POST", "/auth/node/proxyDnsCheck", map[string]any{
		"results": []any{map[string]any{"domain": "app.example.com", "ok": true}},
	}, "DNS 预检完成")

	rec, out := doReq(t, env.app, http.MethodPost, "/tunnel/dns_check", map[string]any{"proxyId": 10})
	requireStatus(t, rec, 200)
	d, _ := out["data"].(map[string]any)
	res, _ := d["results"].([]any)
	if len(res) != 1 {
		t.Fatalf("dns data = %v", out)
	}
	if c := env.up.callsTo("POST", "/auth/node/proxyDnsCheck"); len(c) != 1 || c[0].Body["proxyId"] != float64(10) {
		t.Errorf("dns check call = %+v", c)
	}

	rec, _ = doReq(t, env.app, http.MethodPost, "/tunnel/dns_check", map[string]any{})
	requireStatus(t, rec, 400)
}

func TestTunnelDiagnostics(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")
	env.up.jsonOK("GET", "/auth/proxy/list", map[string]any{
		"proxies": []any{
			map[string]any{"proxyId": 10, "proxyName": "site-http", "proxyType": "http", "nodeId": 1, "domain": `["app.example.com"]`, "isOnline": true},
			map[string]any{"proxyId": 11, "proxyName": "site-https", "proxyType": "https", "nodeId": 1, "domain": "app.example.com", "isOnline": true},
			map[string]any{"proxyId": 12, "proxyName": "bad", "proxyType": "tcp", "nodeId": 2, "isBanned": true, "banReason": "违规使用", "isDisabled": true},
			map[string]any{"proxyId": 13, "proxyName": "no-domain", "proxyType": "http", "nodeId": 3, "domain": ""},
		},
		"nodes": []any{
			map[string]any{"nodeId": 1, "name": "A"},
			map[string]any{"nodeId": 2, "name": "B"},
			map[string]any{"nodeId": 3, "name": "C"},
		},
	}, "获取成功")
	env.up.jsonOK("GET", "/auth/node/list", []any{
		map[string]any{"nodeId": 1, "name": "A"},
		map[string]any{"nodeId": 2, "name": "B"},
		map[string]any{"nodeId": 3, "name": "C"},
	}, "获取成功")
	env.up.jsonOK("GET", "/auth/node/status", []any{
		map[string]any{"nodeId": 1, "name": "A", "isOnline": true, "loadPercent": 5},
		map[string]any{"nodeId": 2, "name": "B", "isOnline": true, "loadPercent": 95, "loadDetails": map[string]any{"saturated": true}},
		map[string]any{"nodeId": 3, "name": "C", "isOnline": false},
	}, "获取成功")
	env.up.jsonOK("POST", "/auth/node/proxyDnsCheck", map[string]any{
		"results": []any{map[string]any{"domain": "app.example.com", "ok": true}},
	}, "DNS 预检完成")

	rec, out := doReq(t, env.app, http.MethodGet, "/tunnel/diagnostics?dns=1", nil)
	requireStatus(t, rec, 200)

	pairs, _ := out["legacyPairs"].([]any)
	if len(pairs) != 1 {
		t.Fatalf("legacyPairs = %v", out["legacyPairs"])
	}
	pair, _ := pairs[0].(map[string]any)
	if pair["httpsId"] != float64(11) || pair["httpId"] != float64(10) || pair["domain"] != "app.example.com" {
		t.Errorf("pair = %v", pair)
	}

	summary, _ := out["summary"].(map[string]any)
	if summary["total"] != float64(4) || summary["online"] != float64(2) || summary["disabled"] != float64(1) ||
		summary["banned"] != float64(1) || summary["upgradePairs"] != float64(1) || summary["dnsChecked"] != float64(2) {
		t.Errorf("summary = %v", summary)
	}

	tunnels, _ := out["tunnels"].([]any)
	byID := map[float64]map[string]any{}
	for _, it := range tunnels {
		m, _ := it.(map[string]any)
		byID[m["proxyId"].(float64)] = m
	}
	issueCodes := func(m map[string]any) []string {
		var codes []string
		list, _ := m["issues"].([]any)
		for _, x := range list {
			im, _ := x.(map[string]any)
			codes = append(codes, im["code"].(string))
		}
		return codes
	}
	if codes := issueCodes(byID[12]); !strings.Contains(strings.Join(codes, ","), "banned") || !strings.Contains(strings.Join(codes, ","), "disabled") || !strings.Contains(strings.Join(codes, ","), "node_load") {
		t.Errorf("tunnel 12 issues = %v", codes)
	}
	if codes := issueCodes(byID[13]); !strings.Contains(strings.Join(codes, ","), "node_offline") || !strings.Contains(strings.Join(codes, ","), "no_domain") {
		t.Errorf("tunnel 13 issues = %v", codes)
	}
	if dns, _ := byID[10]["dnsResults"].([]any); len(dns) != 1 {
		t.Errorf("tunnel 10 dnsResults = %v", byID[10]["dnsResults"])
	}
	if byID[10]["legacyPair"] == nil || byID[11]["legacyPair"] == nil {
		t.Errorf("legacyPair refs missing: %v / %v", byID[10]["legacyPair"], byID[11]["legacyPair"])
	}
	if calls := env.up.callsTo("POST", "/auth/node/proxyDnsCheck"); len(calls) != 2 {
		t.Errorf("dns check calls = %d, want 2", len(calls))
	}

	// Without dns=1 no upstream DNS pre-check is made.
	rec, out = doReq(t, env.app, http.MethodGet, "/tunnel/diagnostics", nil)
	requireStatus(t, rec, 200)
	summary, _ = out["summary"].(map[string]any)
	if summary["dnsChecked"] != float64(0) {
		t.Errorf("dnsChecked without dns=1 = %v", summary["dnsChecked"])
	}
	if calls := env.up.callsTo("POST", "/auth/node/proxyDnsCheck"); len(calls) != 2 {
		t.Errorf("dns check calls grew to %d", len(calls))
	}
}

func TestForgotAccountFlow(t *testing.T) {
	env := newTestEnv(t)
	captcha := base64.StdEncoding.EncodeToString([]byte("cap-tok||MeFrp-GR-Client"))

	env.up.jsonOK("POST", "/public/iforgot/emailCode", nil, "验证码已发送, 请检查邮箱")
	rec, out := doReq(t, env.app, http.MethodPost, "/forgot_password/send_code", map[string]any{
		"email": "alice@example.com", "captcha_token": captcha,
	})
	requireStatus(t, rec, 200)
	if out["message"] != "验证码已发送, 请检查邮箱" {
		t.Errorf("send code message = %v", out["message"])
	}
	calls := env.up.callsTo("POST", "/public/iforgot/emailCode")
	if len(calls) != 1 || calls[0].Body["email"] != "alice@example.com" || calls[0].Body["captchaToken"] != "cap-tok" {
		t.Errorf("iforgot emailCode body = %+v", calls)
	}

	// Missing captcha -> need_captcha hint, no upstream call.
	rec, out = doReq(t, env.app, http.MethodPost, "/forgot_password/send_code", map[string]any{"email": "alice@example.com"})
	requireStatus(t, rec, 400)
	if out["need_captcha"] != true {
		t.Errorf("missing captcha out = %v", out)
	}
	if n := len(env.up.callsTo("POST", "/public/iforgot/emailCode")); n != 1 {
		t.Errorf("iforgot emailCode calls = %d", n)
	}
	rec, _ = doReq(t, env.app, http.MethodPost, "/forgot_password/send_code", map[string]any{"email": "not-an-email", "captcha_token": captcha})
	requireStatus(t, rec, 400)

	env.up.on("POST", "/public/iforgot", func(w http.ResponseWriter, r *http.Request) {
		writeEnv(w, 200, nil, "密码重置成功")
	})
	rec, out = doReq(t, env.app, http.MethodPost, "/forgot_password/reset", map[string]any{
		"email": "alice@example.com", "emailCode": "123456", "password": "Abcd1234!",
	})
	requireStatus(t, rec, 200)
	if out["message"] != "密码重置成功" {
		t.Errorf("reset message = %v", out["message"])
	}
	calls = env.up.callsTo("POST", "/public/iforgot")
	if len(calls) != 1 || calls[0].Body["email"] != "alice@example.com" || calls[0].Body["emailCode"] != "123456" || calls[0].Body["password"] != "Abcd1234!" {
		t.Errorf("iforgot reset body = %+v", calls)
	}

	// Validation errors never reach upstream.
	rec, _ = doReq(t, env.app, http.MethodPost, "/forgot_password/reset", map[string]any{"email": "alice@example.com", "emailCode": "123456", "password": "short"})
	requireStatus(t, rec, 400)
	rec, _ = doReq(t, env.app, http.MethodPost, "/forgot_password/reset", map[string]any{"email": "alice@example.com", "password": "Abcd1234!"})
	requireStatus(t, rec, 400)
	if n := len(env.up.callsTo("POST", "/public/iforgot")); n != 1 {
		t.Errorf("iforgot reset calls = %d", n)
	}
}

func TestAccessRedeemAPI(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")

	// Invalid credential: upstream answers HTTP 401; must not clear the login token.
	env.up.on("POST", "/public/accessAuth/redeem", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Errorf("redeem must be called without Authorization header, got %q", r.Header.Get("Authorization"))
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"code":401,"message":"授权凭据无效、已过期或已使用，请联系隧道所有者重新生成"}`))
	})
	rec, out := doReq(t, env.app, http.MethodPost, "/tunnel/access_redeem", map[string]any{"auth": "mefrp_auth_bad"})
	requireStatus(t, rec, 400)
	if !strings.Contains(out["error"].(string), "授权凭据无效") {
		t.Errorf("redeem error = %v", out)
	}
	if env.app.currentToken() != "tok" || env.store.LoadToken() != "tok" {
		t.Fatal("redeem 401 must not clear the login token")
	}

	env.up.jsonOK("POST", "/public/accessAuth/redeem", map[string]any{"proxyName": "web", "ip": "203.0.113.9"}, "授权成功")
	rec, out = doReq(t, env.app, http.MethodPost, "/tunnel/access_redeem", map[string]any{"auth": "mefrp_auth_ok"})
	requireStatus(t, rec, 200)
	d, _ := out["data"].(map[string]any)
	if d["proxyName"] != "web" || d["ip"] != "203.0.113.9" {
		t.Errorf("redeem data = %v", out)
	}
	rec, _ = doReq(t, env.app, http.MethodPost, "/tunnel/access_redeem", map[string]any{})
	requireStatus(t, rec, 400)
}

func TestTunnelConfigMultipleAPI(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")
	env.up.jsonOK("POST", "/auth/proxy/config/multiple", map[string]any{
		"config": "serverAddr = 'x'\n[[proxies]]\nname = 'p1'\n",
		"type":   "TOML",
	}, "生成配置成功")

	rec, out := doReq(t, env.app, http.MethodPost, "/tunnels/config/multiple", map[string]any{"proxyIds": []any{1, 2}})
	requireStatus(t, rec, 200)
	d, _ := out["data"].(map[string]any)
	if !strings.Contains(d["config"].(string), "serverAddr") || d["type"] != "TOML" {
		t.Errorf("multiple config = %v", out)
	}
	calls := env.up.callsTo("POST", "/auth/proxy/config/multiple")
	if len(calls) != 1 || calls[0].Body["format"] != "toml" {
		t.Errorf("multiple config body = %+v", calls)
	}
	ids, _ := calls[0].Body["proxyIds"].([]any)
	if len(ids) != 2 || ids[0] != float64(1) || ids[1] != float64(2) {
		t.Errorf("multiple config ids = %v", calls[0].Body["proxyIds"])
	}

	// Only TOML is supported by the upstream endpoint right now.
	rec, _ = doReq(t, env.app, http.MethodPost, "/tunnels/config/multiple", map[string]any{"proxyIds": []any{1}, "format": "json"})
	requireStatus(t, rec, 400)
	rec, _ = doReq(t, env.app, http.MethodPost, "/tunnels/config/multiple", map[string]any{"proxyIds": []any{}})
	requireStatus(t, rec, 400)
	if n := len(env.up.callsTo("POST", "/auth/proxy/config/multiple")); n != 1 {
		t.Errorf("multiple config calls = %d", n)
	}
}

func TestEasyStartupAPI(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")
	// Default mock: GET /auth/user/frpToken -> {"token":"frp-token-xyz"}.
	env.up.jsonOK("POST", "/auth/easyStartup", map[string]any{"proxyId": 1, "serverAddr": "node.example.com"}, "获取快捷启动配置成功")

	rec, out := doReq(t, env.app, http.MethodPost, "/tunnel/easy_startup", map[string]any{"proxyId": 1})
	requireStatus(t, rec, 200)
	d, _ := out["data"].(map[string]any)
	if d["serverAddr"] != "node.example.com" {
		t.Errorf("easyStartup data = %v", out)
	}
	calls := env.up.callsTo("POST", "/auth/easyStartup")
	if len(calls) != 1 || calls[0].Headers.Get("Authorization") != "Bearer frp-token-xyz" {
		t.Errorf("easyStartup auth = %+v", calls)
	}

	// Restricted client: upstream 400 message is surfaced and the login token stays.
	env.up.on("POST", "/auth/easyStartup", func(w http.ResponseWriter, r *http.Request) {
		writeEnv(w, 400, nil, "非幻缘映射发行客户端，或版本过低")
	})
	rec, out = doReq(t, env.app, http.MethodPost, "/tunnel/easy_startup", map[string]any{"proxyId": 1})
	requireStatus(t, rec, 400)
	if !strings.Contains(out["error"].(string), "非幻缘映射发行客户端") {
		t.Errorf("easyStartup error = %v", out)
	}
	if env.app.currentToken() != "tok" {
		t.Fatal("easyStartup rejection must not clear login token")
	}

	// Upstream 401 on this endpoint is also a client-identity rejection.
	env.up.on("POST", "/auth/easyStartup", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"code":401,"message":"请使用“生成启动配置”功能获取最新启动命令"}`))
	})
	rec, out = doReq(t, env.app, http.MethodPost, "/tunnel/easy_startup", map[string]any{"proxyId": 1})
	requireStatus(t, rec, 400)
	if out["restricted"] != true || !strings.Contains(out["error"].(string), "生成启动配置") {
		t.Errorf("easyStartup restricted out = %v", out)
	}
	if env.app.currentToken() != "tok" {
		t.Fatal("easyStartup 401 must not clear login token")
	}
	rec, _ = doReq(t, env.app, http.MethodPost, "/tunnel/easy_startup", map[string]any{})
	requireStatus(t, rec, 400)
}

func TestOperationLogExtras(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")
	env.up.jsonOK("GET", "/auth/operationLog/categories", []any{
		map[string]any{"label": "认证相关", "value": "auth"},
		map[string]any{"label": "隧道相关", "value": "proxy"},
	}, "获取分类列表成功")

	rec, out := doReq(t, env.app, http.MethodGet, "/user/operationLog/categories", nil)
	requireStatus(t, rec, 200)
	list, _ := out["data"].([]any)
	if len(list) != 2 {
		t.Fatalf("categories = %v", out)
	}

	rec, _ = doReq(t, env.app, http.MethodGet, "/user/operationLog/list?page=1&pageSize=10&category=proxy", nil)
	requireStatus(t, rec, 200)
	calls := env.up.callsTo("GET", "/auth/operationLog/list")
	if len(calls) != 1 || !strings.Contains(calls[0].Query, "category=proxy") || !strings.Contains(calls[0].Query, "pageSize=10") {
		t.Errorf("operation log query = %+v", calls)
	}

	// Null list normalises to [].
	env.up.jsonOK("GET", "/auth/operationLog/categories", nil, "获取分类列表成功")
	rec, out = doReq(t, env.app, http.MethodGet, "/user/operationLog/categories", nil)
	requireStatus(t, rec, 200)
	if list, ok := out["data"].([]any); !ok || len(list) != 0 {
		t.Errorf("null categories = %v", out)
	}
}

func TestPublicMetadataAPIs(t *testing.T) {
	env := newTestEnv(t)

	env.up.jsonOK("GET", "/public/holiday", []any{"01-01", "10-01"}, "获取节假日数据成功")
	rec, out := doReq(t, env.app, http.MethodGet, "/holiday?year=2026", nil)
	requireStatus(t, rec, 200)
	list, _ := out["data"].([]any)
	if len(list) != 2 || list[0] != "01-01" {
		t.Errorf("holiday = %v", out)
	}
	calls := env.up.callsTo("GET", "/public/holiday")
	if len(calls) != 1 || !strings.Contains(calls[0].Query, "year=2026") {
		t.Errorf("holiday query = %+v", calls)
	}
	rec, _ = doReq(t, env.app, http.MethodGet, "/holiday?year=abcd", nil)
	requireStatus(t, rec, 400)

	// Removed endpoints must no longer be served.
	rec, _ = doReq(t, env.app, http.MethodGet, "/downloads/config", nil)
	requireStatus(t, rec, 404)
	rec, _ = doReq(t, env.app, http.MethodGet, "/products", nil)
	requireStatus(t, rec, 404)
}

func TestAppUpdateCheck(t *testing.T) {
	env := newTestEnv(t)

	release := map[string]any{
		"tag_name":     "v9.9.9",
		"html_url":     "https://github.com/Guoran-11/MeFrp-GR-Client/releases/tag/v9.9.9",
		"body":         "新版本说明",
		"published_at": "2026-12-24T00:00:00Z",
		"assets": []any{
			map[string]any{"name": "MeFrp-GR-Client.exe", "browser_download_url": "https://example.com/MeFrp-GR-Client.exe"},
		},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(release)
	}))
	defer srv.Close()
	t.Setenv("MEFRP_UPDATE_API_URL", srv.URL)

	rec, out := doReq(t, env.app, http.MethodGet, "/app/update_check", nil)
	requireStatus(t, rec, 200)
	if out["latest"] != "9.9.9" || out["hasUpdate"] != true || out["current"] == "" {
		t.Errorf("update check = %v", out)
	}
	if assets, _ := out["assets"].([]any); len(assets) != 1 {
		t.Errorf("update assets = %v", out["assets"])
	}

	release["tag_name"] = "v" + out["current"].(string)
	rec, out = doReq(t, env.app, http.MethodGet, "/app/update_check", nil)
	requireStatus(t, rec, 200)
	if out["hasUpdate"] != false {
		t.Errorf("same version hasUpdate = %v", out["hasUpdate"])
	}

	// Upstream failure surfaces as 502.
	t.Setenv("MEFRP_UPDATE_API_URL", srv.URL+"/missing")
	rec, _ = doReq(t, env.app, http.MethodGet, "/app/update_check", nil)
	requireStatus(t, rec, 502)

	// Semver comparison helper.
	cases := []struct {
		a, b string
		want int
	}{
		{"2.1.0", "2.0.0", 1},
		{"v2.0.0", "2.0.0", 0},
		{"2.0.0", "2.0.1", -1},
		{"2.10.0", "2.9.9", 1},
		{"", "2.0.0", 0},
	}
	for _, c := range cases {
		if got := compareSemver(c.a, c.b); got != c.want {
			t.Errorf("compareSemver(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestFrpcReleaseAndSwitchVersion(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")
	zipData := fakeClientZip(fakeClientBinary())
	env.up.jsonOK("POST", "/public/checkUpdate", map[string]any{
		"currentVersion": "0.72.0_test",
		"latestVersion":  "0.72.0_test",
		"hasUpdate":      true,
		"fileName":       "mefrpc_" + runtime.GOOS + "_" + runtime.GOARCH + "_0.72.0_test.zip",
		"fileSize":       len(zipData),
		"downloadUrl":    env.up.server.URL + "/public/downloads/file?version=0.72.0_test",
	}, "版本检查成功")

	rec, out := doReq(t, env.app, http.MethodGet, "/frpc/release_info", nil)
	requireStatus(t, rec, 200)
	if out["latest"] != "0.72.0_test" || out["hasUpdate"] != true || out["current"] != "" {
		t.Errorf("release info = %v", out)
	}
	cu := env.up.callsTo("POST", "/public/checkUpdate")
	if len(cu) != 1 || cu[0].Body["productId"] != "MEFrp-Core" || cu[0].Body["system"] != runtime.GOOS || cu[0].Body["arch"] != runtime.GOARCH {
		t.Errorf("checkUpdate body = %+v", cu)
	}

	rec, out = doReq(t, env.app, http.MethodPost, "/frpc/switch_version", map[string]any{"version": "0.72.0_test"})
	requireStatus(t, rec, 200)
	if out["version"] != "0.72.0_test" || out["updated"] != true {
		t.Errorf("switch version = %v", out)
	}
	if got := env.frpc.LocalVersion(); got != "0.72.0_test" {
		t.Errorf("local version = %q", got)
	}
	if !env.frpc.Exists() {
		t.Fatal("mefrpc binary not installed")
	}

	// Switching to the same version is a no-op.
	rec, out = doReq(t, env.app, http.MethodPost, "/frpc/switch_version", map[string]any{"version": "0.72.0_test"})
	requireStatus(t, rec, 200)
	if out["updated"] != false {
		t.Errorf("same version updated = %v", out["updated"])
	}

	// An older version is downloaded through /public/downloads/file?version=...
	rec, out = doReq(t, env.app, http.MethodPost, "/frpc/switch_version", map[string]any{"version": "0.71.0"})
	requireStatus(t, rec, 200)
	if out["version"] != "0.71.0" || out["updated"] != true {
		t.Errorf("older version switch = %v", out)
	}
	dl := env.up.callsTo("GET", "/public/downloads/file")
	found := false
	for _, c := range dl {
		if strings.Contains(c.Query, "version=0.71.0") {
			found = true
		}
	}
	if !found {
		t.Errorf("download calls = %+v", dl)
	}

	// Missing version resources surface the upstream message.
	env.up.on("GET", "/public/downloads/file", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"code":404,"message":"该版本资源尚未发布"}`))
	})
	rec, out = doReq(t, env.app, http.MethodPost, "/frpc/switch_version", map[string]any{"version": "9.9.9"})
	requireStatus(t, rec, 502)
	if !strings.Contains(out["error"].(string), "该版本资源尚未发布") {
		t.Errorf("missing version error = %v", out)
	}
}
