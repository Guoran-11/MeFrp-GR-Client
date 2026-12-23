package api

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestTrafficLedgerAPI(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")
	env.up.jsonOK("GET", "/auth/user/trafficLedger", map[string]any{
		"items": []any{
			map[string]any{"ledgerId": 11, "deltaBytes": "-1440", "reasonCode": "tunnel_usage", "description": "隧道消耗"},
		},
		"total": 1, "page": 2, "limit": 10, "nextCursor": "c1",
	}, "获取流量收支记录成功")
	env.up.jsonOK("GET", "/auth/user/trafficLedger/11", map[string]any{
		"ledgerId": 11, "deltaBytes": "-1440", "reasonCode": "tunnel_usage", "description": "隧道消耗",
	}, "成功")

	rec, out := doReq(t, env.app, http.MethodGet, "/traffic/ledger?page=2&limit=10&reasonCode=sign_in", nil)
	requireStatus(t, rec, 200)
	calls := env.up.callsTo("GET", "/auth/user/trafficLedger")
	if len(calls) != 1 || !strings.Contains(calls[0].Query, "page=2") || !strings.Contains(calls[0].Query, "reasonCode=sign_in") {
		t.Fatalf("ledger query not forwarded: %+v", calls)
	}
	data, _ := out["data"].(map[string]any)
	if data["total"] != float64(1) {
		t.Errorf("ledger data = %v", out["data"])
	}

	rec, out = doReq(t, env.app, http.MethodGet, "/traffic/ledger_detail?id=11", nil)
	requireStatus(t, rec, 200)
	d, _ := out["data"].(map[string]any)
	if d["ledgerId"] != float64(11) || d["reasonCode"] != "tunnel_usage" {
		t.Errorf("ledger detail = %v", out)
	}
	rec, _ = doReq(t, env.app, http.MethodGet, "/traffic/ledger_detail", nil)
	requireStatus(t, rec, 400)
}

func TestIcpDomainAPI(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")
	env.up.jsonOK("GET", "/auth/user/icpDomain/list", []any{
		map[string]any{"domain": "example.com", "icpId": "京ICP备123号", "natureName": "企业", "unitName": "示例公司"},
	}, "获取域名成功")
	env.up.jsonOK("POST", "/auth/user/icpDomain/challenge", map[string]any{
		"challengeId": "ch-1", "domain": "example.com", "mode": "slider",
		"bigImage": "AAAA", "smallImage": "BBBB", "wordCount": 0, "height": 54,
	}, "获取验证码成功")
	env.up.jsonOK("POST", "/auth/user/icpDomain/verify", map[string]any{"domain": "example.com", "icpId": "京ICP备123号"}, "域名过白成功")
	env.up.jsonOK("POST", "/auth/user/icpDomain/delete", nil, "删除域名成功")

	rec, out := doReq(t, env.app, http.MethodGet, "/icp/domains", nil)
	requireStatus(t, rec, 200)
	list, _ := out["data"].([]any)
	if len(list) != 1 {
		t.Fatalf("icp list = %v", out)
	}

	rec, out = doReq(t, env.app, http.MethodPost, "/icp/challenge", map[string]any{"domain": "example.com"})
	requireStatus(t, rec, 200)
	ch, _ := out["data"].(map[string]any)
	if ch["challengeId"] != "ch-1" || ch["mode"] != "slider" || ch["height"] != float64(54) {
		t.Errorf("challenge = %v", out)
	}

	// Slider mode -> offsetX
	rec, _ = doReq(t, env.app, http.MethodPost, "/icp/verify", map[string]any{"challengeId": "ch-1", "offsetX": 187})
	requireStatus(t, rec, 200)
	v := env.up.callsTo("POST", "/auth/user/icpDomain/verify")
	if len(v) != 1 || v[0].Body["challengeId"] != "ch-1" || v[0].Body["offsetX"] != float64(187) {
		t.Errorf("slider verify body = %+v", v)
	}

	// Point mode -> points
	rec, _ = doReq(t, env.app, http.MethodPost, "/icp/verify", map[string]any{
		"challengeId": "ch-2",
		"points":      []any{map[string]any{"x": 10, "y": 20}, map[string]any{"x": 30, "y": 40}},
	})
	requireStatus(t, rec, 200)
	v = env.up.callsTo("POST", "/auth/user/icpDomain/verify")
	if len(v) != 2 {
		t.Fatalf("verify calls = %d", len(v))
	}
	pts, _ := v[1].Body["points"].([]any)
	if len(pts) != 2 {
		t.Errorf("points = %v", v[1].Body["points"])
	}

	rec, _ = doReq(t, env.app, http.MethodPost, "/icp/delete", map[string]any{"domain": "example.com"})
	requireStatus(t, rec, 200)
	if c := env.up.callsTo("POST", "/auth/user/icpDomain/delete"); len(c) != 1 || c[0].Body["domain"] != "example.com" {
		t.Errorf("icp delete = %+v", c)
	}
	rec, _ = doReq(t, env.app, http.MethodPost, "/icp/challenge", map[string]any{})
	requireStatus(t, rec, 400)
}

func TestPasskeyManageAndProxy(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")
	env.up.jsonOK("GET", "/auth/user/passkeys", nil, "获取成功")
	env.up.jsonOK("POST", "/auth/user/passkeys/register/options", map[string]any{"sessionId": "s1", "publicKey": map[string]any{"challenge": "abc"}}, "请在设备上确认")
	env.up.jsonOK("POST", "/auth/user/passkeys/register/verify", nil, "绑定成功")
	env.up.jsonOK("POST", "/public/passkey/login/options", map[string]any{"sessionId": "s2", "publicKey": map[string]any{"challenge": "def"}}, "请验证")
	env.up.jsonOK("POST", "/public/passkey/login/verify", map[string]any{"token": "tok-passkey", "username": "alice", "group": "default"}, "登录成功")
	env.up.on("PATCH", "/auth/user/passkeys/pk-1", func(w http.ResponseWriter, r *http.Request) {
		writeEnv(w, 200, nil, "重命名成功")
	})
	env.up.on("DELETE", "/auth/user/passkeys/pk-1", func(w http.ResponseWriter, r *http.Request) {
		writeEnv(w, 200, nil, "删除成功")
	})

	// Null list normalised to empty array.
	rec, out := doReq(t, env.app, http.MethodGet, "/passkeys", nil)
	requireStatus(t, rec, 200)
	if list, ok := out["data"].([]any); !ok || len(list) != 0 {
		t.Errorf("passkey list = %v", out["data"])
	}

	rec, _ = doReq(t, env.app, http.MethodPost, "/passkey/register_options", map[string]any{"name": "我的电脑"})
	requireStatus(t, rec, 200)
	calls := env.up.callsTo("POST", "/auth/user/passkeys/register/options")
	if len(calls) != 1 || calls[0].Body["name"] != "我的电脑" || calls[0].Body["source"] != "web" {
		t.Errorf("register options body = %+v", calls)
	}
	// Origin header is required by upstream passkey endpoints.
	if got := calls[0].Headers.Get("Origin"); got != "https://www.mefrp.com" {
		t.Errorf("Origin header = %q", got)
	}

	rec, _ = doReq(t, env.app, http.MethodPost, "/passkey/register_verify", map[string]any{"sessionId": "s1", "credential": map[string]any{"id": "x"}})
	requireStatus(t, rec, 200)

	rec, _ = doReq(t, env.app, http.MethodPost, "/passkey/login_options", nil)
	requireStatus(t, rec, 200)
	if c := env.up.callsTo("POST", "/public/passkey/login/options"); len(c) != 1 {
		t.Errorf("login options calls = %d", len(c))
	}

	rec, out = doReq(t, env.app, http.MethodPost, "/passkey/login_verify", map[string]any{"sessionId": "s2", "credential": map[string]any{"id": "y"}})
	requireStatus(t, rec, 200)
	if out["token"] != "tok-passkey" || env.app.currentToken() != "tok-passkey" {
		t.Errorf("passkey login token = %v / %q", out["token"], env.app.currentToken())
	}

	rec, _ = doReq(t, env.app, http.MethodPost, "/passkeys/rename", map[string]any{"id": "pk-1", "name": "新名字"})
	requireStatus(t, rec, 200)
	if c := env.up.callsTo("PATCH", "/auth/user/passkeys/pk-1"); len(c) != 1 || c[0].Body["name"] != "新名字" {
		t.Errorf("rename call = %+v", c)
	}
	rec, _ = doReq(t, env.app, http.MethodPost, "/passkeys/delete", map[string]any{"id": "pk-1"})
	requireStatus(t, rec, 200)
	if c := env.up.callsTo("DELETE", "/auth/user/passkeys/pk-1"); len(c) != 1 {
		t.Errorf("delete calls = %d", len(c))
	}
	rec, _ = doReq(t, env.app, http.MethodPost, "/passkeys/rename", map[string]any{"id": "pk-1"})
	requireStatus(t, rec, 400)
}

func TestPasskeyHandoffLoginFlow(t *testing.T) {
	var opened string
	env := newTestEnv(t, WithOpenURL(func(u string) error { opened = u; return nil }))
	env.up.jsonOK("GET", "/auth/user/info", map[string]any{"userId": 1, "username": "bob"}, "ok")

	rec, out := doReq(t, env.app, http.MethodPost, "/passkey/handoff", map[string]any{"mode": "login"})
	requireStatus(t, rec, 200)
	id, _ := out["id"].(string)
	if id == "" || opened == "" {
		t.Fatalf("handoff = %v, opened=%q", out, opened)
	}
	u, err := url.Parse(opened)
	if err != nil {
		t.Fatalf("parse opened url: %v", err)
	}
	if u.Scheme+"://"+u.Host+u.Path != "https://www.mefrp.com/client-passkey" {
		t.Errorf("opened url = %s", opened)
	}
	q := u.Query()
	if q.Get("mode") != "login" || q.Get("redirect") == "" || q.Get("state") == "" || q.Get("client") != "MeFrp-GR-Client" {
		t.Fatalf("handoff query = %v", q)
	}
	if strings.Contains(opened, "#authToken=") {
		t.Errorf("login handoff must not include authToken")
	}

	// Simulate official page posting the result to the loopback callback.
	form := url.Values{}
	form.Set("state", q.Get("state"))
	form.Set("mode", "login")
	form.Set("status", "ok")
	form.Set("token", "tok-handoff")
	form.Set("username", "bob")
	form.Set("group", "default")
	resp, err := http.PostForm(q.Get("redirect"), form)
	if err != nil {
		t.Fatalf("callback post: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("callback status = %d", resp.StatusCode)
	}

	// Poll status.
	deadline := time.Now().Add(2 * time.Second)
	var st map[string]any
	for {
		_, st = doReq(t, env.app, http.MethodGet, "/passkey/handoff_status?id="+id, nil)
		if st["status"] == "ok" || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if st["status"] != "ok" || st["username"] != "bob" {
		t.Fatalf("handoff status = %v", st)
	}
	if env.app.currentToken() != "tok-handoff" {
		t.Errorf("token after handoff login = %q", env.app.currentToken())
	}
}

func TestPasskeyHandoffRegisterFlow(t *testing.T) {
	var opened string
	env := newTestEnv(t, WithOpenURL(func(u string) error { opened = u; return nil }))
	env.app.setToken("tok-user")

	rec, out := doReq(t, env.app, http.MethodPost, "/passkey/handoff", map[string]any{"mode": "register", "name": "我的电脑"})
	requireStatus(t, rec, 200)
	id, _ := out["id"].(string)
	u, _ := url.Parse(opened)
	q := u.Query()
	if q.Get("mode") != "register" || q.Get("name") != "我的电脑" {
		t.Fatalf("register handoff query = %v", q)
	}
	if u.Fragment != "authToken=tok-user" {
		t.Errorf("register handoff fragment = %q", u.Fragment)
	}

	form := url.Values{}
	form.Set("state", q.Get("state"))
	form.Set("mode", "register")
	form.Set("status", "ok")
	form.Set("name", "我的电脑")
	resp, err := http.PostForm(q.Get("redirect"), form)
	if err != nil {
		t.Fatalf("callback post: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	deadline := time.Now().Add(2 * time.Second)
	var st map[string]any
	for {
		_, st = doReq(t, env.app, http.MethodGet, "/passkey/handoff_status?id="+id, nil)
		if st["status"] == "ok" || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if st["status"] != "ok" || st["mode"] != "register" {
		t.Fatalf("register handoff status = %v", st)
	}
}

func TestDaemonAPI(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")
	env.up.jsonOK("GET", "/auth/daemon/list", []any{
		map[string]any{"id": "dev-1", "name": "家里的 NAS", "version": 3, "expiresAt": 0, "lastSeen": 0},
	}, "获取设备成功")
	env.up.jsonOK("POST", "/auth/daemon/register", map[string]any{
		"device":     map[string]any{"id": "dev-2", "name": "新设备", "version": 1},
		"credential": "secret-once",
	}, "注册设备成功")
	env.up.jsonOK("POST", "/auth/daemon/change", nil, "操作已提交")
	env.up.jsonOK("GET", "/auth/daemon/dev-1/audits", []any{
		map[string]any{"id": 1, "deviceId": "dev-1", "action": "start", "version": 4, "createdAt": 1700000000},
	}, "获取设备审计成功")

	rec, out := doReq(t, env.app, http.MethodGet, "/daemon/list", nil)
	requireStatus(t, rec, 200)
	list, _ := out["data"].([]any)
	if len(list) != 1 {
		t.Fatalf("daemon list = %v", out)
	}

	rec, out = doReq(t, env.app, http.MethodPost, "/daemon/register", map[string]any{"name": "新设备"})
	requireStatus(t, rec, 200)
	d, _ := out["data"].(map[string]any)
	if d["credential"] != "secret-once" {
		t.Errorf("daemon register = %v", out)
	}
	if c := env.up.callsTo("POST", "/auth/daemon/register"); len(c) != 1 || c[0].Body["name"] != "新设备" {
		t.Errorf("register body = %+v", c)
	}

	rec, _ = doReq(t, env.app, http.MethodPost, "/daemon/change", map[string]any{
		"deviceId": "dev-1", "version": 3, "action": "restart", "proxyId": 9,
	})
	requireStatus(t, rec, 200)
	c := env.up.callsTo("POST", "/auth/daemon/change")
	if len(c) != 1 || c[0].Body["deviceId"] != "dev-1" || c[0].Body["version"] != float64(3) || c[0].Body["action"] != "restart" || c[0].Body["proxyId"] != float64(9) {
		t.Errorf("change body = %+v", c)
	}

	rec, _ = doReq(t, env.app, http.MethodPost, "/daemon/change", map[string]any{"deviceId": "dev-1", "version": 3, "action": "revoke"})
	requireStatus(t, rec, 200)
	c = env.up.callsTo("POST", "/auth/daemon/change")
	if len(c) != 2 || c[1].Body["action"] != "revoke" {
		t.Errorf("revoke body = %+v", c)
	}
	if _, has := c[1].Body["proxyId"]; has {
		t.Errorf("revoke should omit proxyId: %v", c[1].Body)
	}

	// start/stop/restart require proxyId.
	rec, _ = doReq(t, env.app, http.MethodPost, "/daemon/change", map[string]any{"deviceId": "dev-1", "version": 3, "action": "start"})
	requireStatus(t, rec, 400)
	rec, _ = doReq(t, env.app, http.MethodPost, "/daemon/change", map[string]any{"deviceId": "dev-1", "version": 3, "action": "bogus"})
	requireStatus(t, rec, 400)
	rec, _ = doReq(t, env.app, http.MethodPost, "/daemon/register", map[string]any{"name": "  "})
	requireStatus(t, rec, 400)

	rec, out = doReq(t, env.app, http.MethodGet, "/daemon/audits?id=dev-1", nil)
	requireStatus(t, rec, 200)
	audits, _ := out["data"].([]any)
	if len(audits) != 1 {
		t.Fatalf("daemon audits = %v", out)
	}
}

func TestTunnelAccessAPI(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")
	env.up.jsonOK("POST", "/auth/proxy/accessIP/list", []any{
		map[string]any{"ip": "203.0.113.7", "createdAt": 1700000000},
	}, "获取成功")
	env.up.jsonOK("POST", "/auth/proxy/accessIP/action", nil, "操作成功")
	env.up.jsonOK("POST", "/auth/proxy/accessAuth/create", map[string]any{"auth": "mefrp_auth_abc", "expiresAt": 1900000000}, "签发成功")
	env.up.jsonOK("POST", "/auth/proxy/accessAuth/revoke", nil, "撤销成功")
	env.up.jsonOK("POST", "/auth/proxy/accessQR/inspect", map[string]any{
		"status": "pending", "proxyId": 6, "proxyName": "mc", "displayName": "我的世界", "visitorIp": "198.51.100.9", "expiresAt": 1900000000,
	}, "获取成功")
	env.up.jsonOK("POST", "/auth/proxy/accessQR/approve", map[string]any{"status": "approved", "proxyId": 6}, "审批成功")

	rec, out := doReq(t, env.app, http.MethodPost, "/tunnel/access_ips", map[string]any{"proxyId": 6})
	requireStatus(t, rec, 200)
	list, _ := out["data"].([]any)
	if len(list) != 1 {
		t.Fatalf("access ips = %v", out)
	}
	if c := env.up.callsTo("POST", "/auth/proxy/accessIP/list"); len(c) != 1 || c[0].Body["proxyId"] != float64(6) {
		t.Errorf("accessIP list body = %+v", c)
	}

	rec, _ = doReq(t, env.app, http.MethodPost, "/tunnel/access_ip_action", map[string]any{"proxyId": 6, "ip": "203.0.113.7", "action": "add"})
	requireStatus(t, rec, 200)
	if c := env.up.callsTo("POST", "/auth/proxy/accessIP/action"); len(c) != 1 || c[0].Body["ip"] != "203.0.113.7" || c[0].Body["action"] != "add" {
		t.Errorf("accessIP action body = %+v", c)
	}
	rec, _ = doReq(t, env.app, http.MethodPost, "/tunnel/access_ip_action", map[string]any{"proxyId": 6, "ip": "1.2.3.4", "action": "drop"})
	requireStatus(t, rec, 400)

	rec, out = doReq(t, env.app, http.MethodPost, "/tunnel/access_auth_create", map[string]any{"proxyId": 6})
	requireStatus(t, rec, 200)
	d, _ := out["data"].(map[string]any)
	if d["auth"] != "mefrp_auth_abc" {
		t.Errorf("access auth create = %v", out)
	}
	rec, _ = doReq(t, env.app, http.MethodPost, "/tunnel/access_auth_revoke", map[string]any{"proxyId": 6})
	requireStatus(t, rec, 200)
	if c := env.up.callsTo("POST", "/auth/proxy/accessAuth/revoke"); len(c) != 1 {
		t.Errorf("revoke calls = %d", len(c))
	}

	rec, out = doReq(t, env.app, http.MethodPost, "/tunnel/access_qr_inspect", map[string]any{"code": "mefrp_qr_xyz"})
	requireStatus(t, rec, 200)
	qd, _ := out["data"].(map[string]any)
	if qd["visitorIp"] != "198.51.100.9" {
		t.Errorf("qr inspect = %v", out)
	}
	rec, _ = doReq(t, env.app, http.MethodPost, "/tunnel/access_qr_approve", map[string]any{"code": "mefrp_qr_xyz", "action": "approve"})
	requireStatus(t, rec, 200)
	if c := env.up.callsTo("POST", "/auth/proxy/accessQR/approve"); len(c) != 1 || c[0].Body["action"] != "approve" {
		t.Errorf("qr approve body = %+v", c)
	}
	rec, _ = doReq(t, env.app, http.MethodPost, "/tunnel/access_qr_approve", map[string]any{"code": "mefrp_qr_xyz", "action": "maybe"})
	requireStatus(t, rec, 400)
	rec, _ = doReq(t, env.app, http.MethodPost, "/tunnel/access_ips", map[string]any{})
	requireStatus(t, rec, 400)
}
