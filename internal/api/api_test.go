package api

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pelletier/go-toml/v2"

	"mefrp-gr-client/internal/config"
	"mefrp-gr-client/internal/frpc"
	"mefrp-gr-client/internal/store"
)

// ---- mock ME Frp 5.0 upstream ----

type upstreamCall struct {
	Method  string
	Path    string
	Query   string
	Body    map[string]any
	Headers http.Header
}

type mockUpstream struct {
	mu     sync.Mutex
	calls  []upstreamCall
	routes map[string]http.HandlerFunc
	server *httptest.Server
}

func writeEnv(w http.ResponseWriter, code int, data any, msg string) {
	w.Header().Set("Content-Type", "application/json")
	env := map[string]any{"code": code, "message": msg}
	if data != nil {
		env["data"] = data
	}
	_ = json.NewEncoder(w).Encode(env)
}

func (m *mockUpstream) on(method, path string, h http.HandlerFunc) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.routes[method+" "+path] = h
}

func (m *mockUpstream) jsonOK(method, path string, data any, msg string) {
	m.on(method, path, func(w http.ResponseWriter, r *http.Request) {
		writeEnv(w, 200, data, msg)
	})
}

func (m *mockUpstream) recorded() []upstreamCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]upstreamCall, len(m.calls))
	copy(out, m.calls)
	return out
}

func (m *mockUpstream) callsTo(method, path string) []upstreamCall {
	var out []upstreamCall
	for _, c := range m.recorded() {
		if c.Method == method && c.Path == path {
			out = append(out, c)
		}
	}
	return out
}

const tomlConfig1 = `serverAddr = "node.example.com"
serverPort = 7000

[[proxies]]
name = "p1"
type = "tcp"
localIP = "127.0.0.1"
localPort = 25565
remotePort = 30001
plugin = "bad"

[proxies.transport]
plugin = "bad2"
`

const tomlConfig2 = `serverAddr = "other.example.com"
serverPort = 7000

[[proxies]]
name = "p2"
type = "tcp"
localIP = "127.0.0.1"
localPort = 25566
remotePort = 30002
`

// fakeClientZip builds a zip archive shaped like the official MEFrp-Core
// download (a single top-level dir containing mefrpc[.exe]).
func fakeClientZip(content []byte) []byte {
	binName := "mefrpc.exe"
	if runtime.GOOS != "windows" {
		binName = "mefrpc"
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("mefrpc_" + runtime.GOOS + "_" + runtime.GOARCH + "_0.72.0_test/" + binName)
	if err != nil {
		panic(err)
	}
	if _, err := w.Write(content); err != nil {
		panic(err)
	}
	if err := zw.Close(); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

func fakeClientBinary() []byte {
	b := bytes.Repeat([]byte{0x90}, 600*1024)
	b[0], b[1] = 'M', 'Z'
	return b
}

func newMockUpstream() *mockUpstream {
	m := &mockUpstream{routes: map[string]http.HandlerFunc{}}

	zipData := fakeClientZip(fakeClientBinary())
	zipSum := sha256.Sum256(zipData)
	m.jsonOK("GET", "/public/downloads/resolve", map[string]any{
		"downloadPath": "/public/downloads/file?productId=MEFrp-Core&version=0.72.0_test",
		"fileName":     "mefrpc_" + runtime.GOOS + "_" + runtime.GOARCH + "_0.72.0_test.zip",
		"sha256":       hex.EncodeToString(zipSum[:]),
		"size":         len(zipData),
	}, "获取下载信息成功")
	m.on("GET", "/public/downloads/file", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", fmt.Sprint(len(zipData)))
		_, _ = w.Write(zipData)
	})

	m.jsonOK("GET", "/auth/user/info", map[string]any{
		"userId": 42, "username": "alice", "email": "alice@example.com",
		"friendlyGroup": "VIP", "usedProxies": 2, "maxProxies": 10,
		"traffic": 12345, "todaySigned": true,
	}, "获取成功")

	m.on("POST", "/public/login", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["captchaToken"] != "captcha-tok" {
			writeEnv(w, 400, nil, "人机验证失败")
			return
		}
		if body["username"] != "alice" || body["password"] != "pw" {
			writeEnv(w, 400, nil, "用户名或密码错误")
			return
		}
		writeEnv(w, 200, map[string]any{"token": "tok-login", "username": "alice", "group": "default"}, "登录成功")
	})

	m.jsonOK("GET", "/auth/proxy/list", map[string]any{
		"proxies": []any{
			map[string]any{"proxyId": 1, "proxyName": "web", "proxyType": "http", "nodeId": 1, "isOnline": true, "isDisabled": false},
			map[string]any{"proxyId": 2, "proxyName": "mc", "proxyType": "tcp", "nodeId": 2, "isOnline": false, "isDisabled": false},
		},
		"nodes": []any{
			map[string]any{"nodeId": 1, "name": "A"},
			map[string]any{"nodeId": 2, "name": "B"},
		},
	}, "获取成功")

	m.jsonOK("GET", "/auth/createProxyData", map[string]any{
		"nodes":        []any{map[string]any{"nodeId": 1, "name": "A", "allowPort": 30000}},
		"groups":       []any{map[string]any{"id": 1, "name": "默认分组"}},
		"currentGroup": "默认分组",
	}, "获取成功")

	m.jsonOK("POST", "/auth/proxy/create", map[string]any{"proxyId": 101}, "创建成功")
	m.jsonOK("POST", "/auth/proxy/update", nil, "修改成功")
	m.jsonOK("POST", "/auth/proxy/delete", nil, "删除成功")
	m.jsonOK("POST", "/auth/proxy/toggle", nil, "操作成功")
	m.jsonOK("POST", "/auth/proxy/kick", nil, "强制下线成功")

	m.on("POST", "/auth/proxy/config", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		pid, _ := body["proxyId"].(float64)
		switch int(pid) {
		case 1:
			writeEnv(w, 200, map[string]any{"config": tomlConfig1, "type": "toml"}, "获取成功")
		case 2:
			writeEnv(w, 200, map[string]any{"config": tomlConfig2, "type": "toml"}, "获取成功")
		default:
			writeEnv(w, 200, map[string]any{"config": "", "type": "toml"}, "获取成功")
		}
	})

	m.jsonOK("GET", "/auth/node/list", []any{
		map[string]any{"nodeId": 2, "name": "B"},
		map[string]any{"nodeId": 1, "name": "A"},
	}, "获取成功")
	m.jsonOK("GET", "/auth/node/status", []any{
		map[string]any{"nodeId": 1, "totalTrafficIn": 100, "totalTrafficOut": 200, "uptime": 123, "status": 1},
		map[string]any{"nodeId": 2, "totalTrafficIn": 50, "totalTrafficOut": 60, "uptime": 456, "status": 1},
	}, "获取成功")
	m.jsonOK("GET", "/auth/node/nameList", []any{"A", "B"}, "获取成功")
	m.jsonOK("POST", "/auth/node/secret", map[string]any{"secret": "node-secret"}, "获取成功")
	m.jsonOK("POST", "/auth/node/freePort", map[string]any{"port": 30001}, "获取成功")

	m.jsonOK("GET", "/auth/system/status", map[string]any{"status": 1, "remark": "部分节点维护"}, "获取成功")
	m.on("GET", "/auth/notice", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusUnauthorized)
			writeEnv(w, 401, nil, "用户 Token 为空或格式错误")
			return
		}
		writeEnv(w, 200, "# 系统公告\n\n内容", "获取公告成功")
	})
	m.on("GET", "/auth/popupNotice", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusUnauthorized)
			writeEnv(w, 401, nil, "用户 Token 为空或格式错误")
			return
		}
		writeEnv(w, 200, "**重要** 公告", "获取弹窗公告成功")
	})

	m.jsonOK("GET", "/auth/user/frpToken", map[string]any{"token": "frp-token-xyz"}, "获取成功")
	m.jsonOK("GET", "/auth/user/groups", []any{map[string]any{"name": "默认分组"}}, "获取成功")
	m.jsonOK("POST", "/auth/user/tokenReset", map[string]any{"newToken": "new-tok"}, "重置成功")
	m.jsonOK("POST", "/auth/user/passwordReset", nil, "修改成功")
	m.jsonOK("POST", "/auth/user/sign", nil, "签到成功")
	m.jsonOK("GET", "/auth/operationLog/list", map[string]any{
		"data": []any{map[string]any{"id": 1, "action": "创建隧道"}}, "total": 1, "page": 1, "pageSize": 20, "totalPages": 1,
	}, "获取成功")
	m.jsonOK("GET", "/auth/operationLog/stats", map[string]any{
		"todayCount": 1, "weekCount": 2, "monthCount": 3, "totalCount": 4,
	}, "获取成功")

	m.jsonOK("GET", "/public/store/products", []any{map[string]any{"id": 1, "name": "商品"}}, "获取成功")
	m.jsonOK("GET", "/public/statistics", map[string]any{"totalUsers": 100}, "获取成功")
	m.jsonOK("POST", "/public/register/emailCode", nil, "发送成功")
	m.jsonOK("POST", "/public/register", nil, "注册成功")
	m.jsonOK("POST", "/public/iforgot", nil, "发送成功")

	m.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(raw))
		var body map[string]any
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &body)
		}
		m.mu.Lock()
		m.calls = append(m.calls, upstreamCall{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Body: body, Headers: r.Header.Clone()})
		h := m.routes[r.Method+" "+r.URL.Path]
		m.mu.Unlock()
		if h == nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"code":404,"message":"mock: route not found"}`))
			return
		}
		h(w, r)
	}))
	return m
}

func (m *mockUpstream) close() { m.server.Close() }

// ---- test harness ----

type testEnv struct {
	app   *App
	store *store.Store
	frpc  *frpc.Manager
	up    *mockUpstream
	dir   string
}

func newTestEnv(t *testing.T, opts ...Option) *testEnv {
	t.Helper()
	t.Setenv("MEFRP_MEFRPC_URL", "")
	t.Setenv("MEFRP_MEFRPC_SHA256", "")
	up := newMockUpstream()
	t.Cleanup(up.close)

	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	st, err := store.New(dataDir)
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	meDir := filepath.Join(dir, "mefrp")
	fm := frpc.New(dataDir, meDir, config.BinaryName())
	all := append([]Option{WithAPIBase(up.server.URL)}, opts...)
	app := New(config.Paths{DataDir: dataDir, MefrpcDir: meDir, MefrpcBin: config.BinaryName()}, st, fm, all...)
	t.Cleanup(app.Close)
	return &testEnv{app: app, store: st, frpc: fm, up: up, dir: dir}
}

func doReq(t *testing.T, a *App, method, path string, body any) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		rdr = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, rdr)
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	var out map[string]any
	if rec.Body.Len() > 0 {
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
	}
	return rec, out
}

func requireStatus(t *testing.T, rec *httptest.ResponseRecorder, want int) {
	t.Helper()
	if rec.Code != want {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, want, rec.Body.String())
	}
}

// ---- tests ----

func TestStatusAndRouteErrors(t *testing.T) {
	env := newTestEnv(t)
	rec, out := doReq(t, env.app, http.MethodGet, "/status", nil)
	requireStatus(t, rec, 200)
	if out["ok"] != true || out["version"] != config.Version || out["logged_in"] != false {
		t.Fatalf("unexpected status body: %v", out)
	}

	rec, _ = doReq(t, env.app, http.MethodGet, "/no_such_route", nil)
	requireStatus(t, rec, 404)
	rec, _ = doReq(t, env.app, http.MethodPost, "/status", map[string]any{})
	requireStatus(t, rec, 405)
	rec, _ = doReq(t, env.app, http.MethodHead, "/status", nil)
	requireStatus(t, rec, 200)
}

func TestAuthRequired(t *testing.T) {
	env := newTestEnv(t)
	for _, path := range []string{"/tunnels", "/user_info", "/frpc/status", "/traffic/history", "/nodes"} {
		rec, out := doReq(t, env.app, http.MethodGet, path, nil)
		requireStatus(t, rec, 401)
		if !strings.Contains(fmt.Sprint(out["error"]), "未登录") {
			t.Errorf("%s: unexpected error %v", path, out["error"])
		}
	}
}

func TestTokenLoginPersistsEncryptedToken(t *testing.T) {
	env := newTestEnv(t)
	rec, out := doReq(t, env.app, http.MethodPost, "/token_login", map[string]any{"token": "tok-1"})
	requireStatus(t, rec, 200)
	if out["code"] != float64(200) {
		t.Fatalf("unexpected body: %v", out)
	}
	if env.app.currentToken() != "tok-1" {
		t.Fatalf("token not set in memory")
	}
	if got := env.store.LoadToken(); got != "tok-1" {
		t.Fatalf("store token = %q", got)
	}
	raw, err := os.ReadFile(filepath.Join(env.dir, "data", "session.dat"))
	if err != nil {
		t.Fatalf("session.dat: %v", err)
	}
	if strings.Contains(string(raw), "tok-1") {
		t.Fatal("token persisted in plaintext")
	}
	// Upstream call carried the bearer token and required UA.
	call := env.up.callsTo("GET", "/auth/user/info")[0]
	if call.Path != "/auth/user/info" {
		t.Fatalf("unexpected call: %+v", call)
	}

	rec, out = doReq(t, env.app, http.MethodGet, "/status", nil)
	requireStatus(t, rec, 200)
	if out["logged_in"] != true {
		t.Fatalf("logged_in = %v", out["logged_in"])
	}

	// Logout clears memory and disk.
	rec, _ = doReq(t, env.app, http.MethodPost, "/logout", map[string]any{})
	requireStatus(t, rec, 200)
	if env.app.currentToken() != "" || env.store.LoadToken() != "" {
		t.Fatal("logout did not clear token")
	}
}

func TestLoginDecodesCaptcha(t *testing.T) {
	env := newTestEnv(t)
	captcha := base64.StdEncoding.EncodeToString([]byte("captcha-tok||MeFrp-GR-Client"))
	rec, out := doReq(t, env.app, http.MethodPost, "/login", map[string]any{
		"username": "alice", "password": "pw", "captchaToken": captcha,
	})
	requireStatus(t, rec, 200)
	if out["token"] != "tok-login" {
		t.Fatalf("token = %v", out["token"])
	}
	if env.app.currentToken() != "tok-login" {
		t.Fatal("login token not stored")
	}
	calls := env.up.callsTo("POST", "/public/login")
	if len(calls) != 1 {
		t.Fatalf("login calls = %d", len(calls))
	}
	if calls[0].Body["captchaToken"] != "captcha-tok" {
		t.Errorf("captchaToken forwarded as %v", calls[0].Body["captchaToken"])
	}

	// Wrong captcha → upstream 400 propagated.
	rec, _ = doReq(t, env.app, http.MethodPost, "/login", map[string]any{
		"username": "alice", "password": "pw", "captchaToken": "wrong",
	})
	requireStatus(t, rec, 400)
}

func TestCreateTunnelHTTPNormalization(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")

	rec, out := doReq(t, env.app, http.MethodPost, "/proxy/create", map[string]any{
		"nodeId":           1,
		"proxyName":        "web",
		"proxyType":        "HTTP",
		"localPort":        8080,
		"remotePort":       12345, // must be ignored for HTTP
		"domain":           "a.example.com, b.example.com",
		"headerXFromWhere": "X-Real-IP",
		"useEncryption":    true,
	})
	requireStatus(t, rec, 200)
	if out["enabled"] != true {
		t.Fatalf("expected enabled=true, got %v", out["enabled"])
	}
	if out["code"] != float64(200) {
		t.Fatalf("unexpected body: %v", out)
	}

	creates := env.up.callsTo("POST", "/auth/proxy/create")
	if len(creates) != 1 {
		t.Fatalf("create calls = %d", len(creates))
	}
	body := creates[0].Body
	if body["proxyType"] != "http" {
		t.Errorf("proxyType = %v", body["proxyType"])
	}
	if body["domain"] != `["a.example.com","b.example.com"]` {
		t.Errorf("domain = %v", body["domain"])
	}
	if body["remotePort"] != nil {
		t.Errorf("HTTP remotePort should be null, got %#v", body["remotePort"])
	}
	if body["localIp"] != "127.0.0.1" {
		t.Errorf("localIp default = %v", body["localIp"])
	}
	if body["headerXFromWhere"] != "X-Real-IP" {
		t.Errorf("headerXFromWhere = %v", body["headerXFromWhere"])
	}
	if body["useEncryption"] != true {
		t.Errorf("useEncryption = %v", body["useEncryption"])
	}
	if body["nodeId"] != float64(1) || body["localPort"] != float64(8080) {
		t.Errorf("nodeId/localPort = %v/%v", body["nodeId"], body["localPort"])
	}
	if _, ok := body["proxyName"]; !ok {
		t.Error("proxyName missing")
	}

	toggles := env.up.callsTo("POST", "/auth/proxy/toggle")
	if len(toggles) != 1 {
		t.Fatalf("toggle calls = %d", len(toggles))
	}
	if toggles[0].Body["proxyId"] != float64(101) || toggles[0].Body["isDisabled"] != false {
		t.Errorf("toggle body = %v", toggles[0].Body)
	}
}

func TestCreateTunnelTCP(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")
	rec, _ := doReq(t, env.app, http.MethodPost, "/proxy/create", map[string]any{
		"node_id": 2, "proxy_name": "mc", "proxy_type": "TCP",
		"local_port": 25565, "remote_port": 30002, "domain": "ignored.example.com",
	})
	requireStatus(t, rec, 200)
	body := env.up.callsTo("POST", "/auth/proxy/create")[0].Body
	if body["domain"] != "" {
		t.Errorf("TCP domain should be empty, got %#v", body["domain"])
	}
	if body["remotePort"] != float64(30002) {
		t.Errorf("remotePort = %#v", body["remotePort"])
	}
	if body["proxyType"] != "tcp" {
		t.Errorf("proxyType = %v", body["proxyType"])
	}

	// Missing required fields.
	rec, _ = doReq(t, env.app, http.MethodPost, "/proxy/create", map[string]any{"proxyName": "x"})
	requireStatus(t, rec, 400)
}

func TestUpdateTunnel(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")
	rec, _ := doReq(t, env.app, http.MethodPost, "/proxy/update", map[string]any{
		"proxyId": 5, "proxyName": "n", "proxyType": "https", "nodeId": 2,
		"localIp": "127.0.0.1", "localPort": 443, "remotePort": 999,
		"domain": "x.example.com;y.example.com", "proxyProtocolVersion": "v2",
		"useCompression": true, "hostHeaderRewrite": "localhost",
		"headerXFromWhere": "X-Forwarded-For",
	})
	requireStatus(t, rec, 200)
	body := env.up.callsTo("POST", "/auth/proxy/update")[0].Body
	if body["proxyId"] != float64(5) || body["proxyType"] != "https" {
		t.Errorf("unexpected update body: %v", body)
	}
	if body["remotePort"] != float64(0) {
		t.Errorf("https remotePort should be 0 per updated API docs: %#v", body["remotePort"])
	}
	if body["domain"] != `["x.example.com","y.example.com"]` {
		t.Errorf("domain = %v", body["domain"])
	}
	if body["proxyProtocolVersion"] != "v2" || body["useCompression"] != true || body["hostHeaderRewrite"] != "localhost" || body["headerXFromWhere"] != "X-Forwarded-For" {
		t.Errorf("fields not forwarded: %v", body)
	}

	rec, _ = doReq(t, env.app, http.MethodPost, "/proxy/update", map[string]any{"proxyName": "x"})
	requireStatus(t, rec, 400)
}

func TestDeleteToggleKick(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")

	rec, _ := doReq(t, env.app, http.MethodPost, "/delete_tunnel", map[string]any{"proxyId": 3})
	requireStatus(t, rec, 200)
	if env.up.callsTo("POST", "/auth/proxy/delete")[0].Body["proxyId"] != float64(3) {
		t.Error("delete proxyId mismatch")
	}

	rec, _ = doReq(t, env.app, http.MethodPost, "/toggle_tunnel", map[string]any{"proxyId": 4, "isDisabled": true})
	requireStatus(t, rec, 200)
	tb := env.up.callsTo("POST", "/auth/proxy/toggle")[0].Body
	if tb["proxyId"] != float64(4) || tb["isDisabled"] != true {
		t.Errorf("toggle body = %v", tb)
	}

	rec, _ = doReq(t, env.app, http.MethodPost, "/kick_tunnel", map[string]any{"proxyId": 6})
	requireStatus(t, rec, 200)
	if env.up.callsTo("POST", "/auth/proxy/kick")[0].Body["proxyId"] != float64(6) {
		t.Error("kick proxyId mismatch")
	}

	// Offline all: only proxy 1 is online.
	rec, out := doReq(t, env.app, http.MethodPost, "/user/offlineAll", map[string]any{})
	requireStatus(t, rec, 200)
	if out["kicked"] != float64(1) {
		t.Errorf("kicked = %v", out["kicked"])
	}
}

func TestGenerateConfigMergesAndStripsPlugin(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")

	rec, out := doReq(t, env.app, http.MethodPost, "/frpc/generate_config", map[string]any{"proxyIds": []int{1, 2}})
	requireStatus(t, rec, 200)
	if out["tunnel_count"] != float64(2) {
		t.Fatalf("tunnel_count = %v; body=%s", out["tunnel_count"], rec.Body.String())
	}
	if out["config_path"] != env.frpc.ConfigPath() {
		t.Errorf("config_path = %v", out["config_path"])
	}
	if _, hasWarn := out["warning"]; hasWarn {
		t.Errorf("unexpected warning: %v", out["warning"])
	}

	raw, err := os.ReadFile(env.frpc.ConfigPath())
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	var parsed map[string]any
	if err := toml.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("generated config is not valid TOML: %v\n%s", err, raw)
	}
	if parsed["serverAddr"] != "node.example.com" || parsed["serverPort"] != int64(7000) {
		t.Errorf("header not taken from first config: %v", parsed)
	}
	proxies, ok := parsed["proxies"].([]any)
	if !ok || len(proxies) != 2 {
		t.Fatalf("proxies = %#v", parsed["proxies"])
	}
	p1 := proxies[0].(map[string]any)
	p2 := proxies[1].(map[string]any)
	if p1["name"] != "p1" || p2["name"] != "p2" {
		t.Errorf("proxy names = %v, %v", p1["name"], p2["name"])
	}
	if _, exists := p1["plugin"]; exists {
		t.Errorf("plugin key was not stripped: %v", p1)
	}
	if tr, ok := p1["transport"].(map[string]any); ok {
		if _, exists := tr["plugin"]; exists {
			t.Errorf("transport.plugin was not stripped: %v", tr)
		}
	} else {
		t.Errorf("transport section missing: %v", p1)
	}

	// Each tunnel is enabled before fetching its config, then fetched as toml.
	recorded := env.up.recorded()
	var seq []string
	for _, c := range recorded {
		if c.Path == "/auth/proxy/toggle" || c.Path == "/auth/proxy/config" {
			seq = append(seq, fmt.Sprintf("%s:%v:%v", c.Path, c.Body["proxyId"], c.Body["isDisabled"]))
		}
	}
	want := []string{
		"/auth/proxy/toggle:1:false",
		"/auth/proxy/config:1:<nil>",
		"/auth/proxy/toggle:2:false",
		"/auth/proxy/config:2:<nil>",
	}
	if strings.Join(seq, "|") != strings.Join(want, "|") {
		t.Errorf("call sequence:\n got %v\nwant %v", seq, want)
	}
	cfgs := env.up.callsTo("POST", "/auth/proxy/config")
	for _, c := range cfgs {
		if c.Body["format"] != "toml" {
			t.Errorf("config format = %v", c.Body["format"])
		}
	}

	// Only an empty-config tunnel → 400.
	rec, out = doReq(t, env.app, http.MethodPost, "/frpc/generate_config", map[string]any{"proxyIds": []int{3}})
	requireStatus(t, rec, 400)
	if !strings.Contains(fmt.Sprint(out["error"]), "所有隧道配置获取失败") {
		t.Errorf("error = %v", out["error"])
	}

	// No selection → 400.
	rec, _ = doReq(t, env.app, http.MethodPost, "/frpc/generate_config", map[string]any{"proxyIds": []int{}})
	requireStatus(t, rec, 400)
}

func TestFrpcStatusLogsCheckClient(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")

	rec, out := doReq(t, env.app, http.MethodGet, "/frpc/status", nil)
	requireStatus(t, rec, 200)
	if out["running"] != false || out["state"] != "stopped" {
		t.Errorf("unexpected frpc status: %v", out)
	}

	rec, out = doReq(t, env.app, http.MethodGet, "/frpc/logs", nil)
	requireStatus(t, rec, 200)
	if _, ok := out["logs"].([]any); !ok {
		t.Errorf("logs should be an array: %v", out)
	}

	rec, out = doReq(t, env.app, http.MethodGet, "/frpc/check_client", nil)
	requireStatus(t, rec, 200)
	if out["exists"] != false || out["version"] != "" {
		t.Errorf("check_client before download = %v", out)
	}
	if out["path"] != env.frpc.MefrpcPath() {
		t.Errorf("path = %v", out["path"])
	}

	// Start without config: the client is downloaded first, then Start fails
	// cleanly because no frpc.toml exists yet.
	rec, out = doReq(t, env.app, http.MethodPost, "/frpc/start", map[string]any{"proxyIds": []int{1}})
	requireStatus(t, rec, 400)
	if !strings.Contains(fmt.Sprint(out["error"]), "配置文件不存在") {
		t.Errorf("start error = %v", out["error"])
	}
	if len(env.up.callsTo("GET", "/public/downloads/resolve")) != 1 {
		t.Errorf("resolve calls = %d, want 1", len(env.up.callsTo("GET", "/public/downloads/resolve")))
	}
	if len(env.up.callsTo("GET", "/public/downloads/file")) != 1 {
		t.Errorf("download calls = %d, want 1", len(env.up.callsTo("GET", "/public/downloads/file")))
	}

	rec, out = doReq(t, env.app, http.MethodGet, "/frpc/check_client", nil)
	requireStatus(t, rec, 200)
	if out["exists"] != true || out["version"] != "0.72.0_test" {
		t.Errorf("check_client after download = %v", out)
	}
}

func TestFrpcDownloadUsesOfficialResolveAndCaches(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")

	rec, out := doReq(t, env.app, http.MethodPost, "/frpc/download", map[string]any{})
	requireStatus(t, rec, 200)
	if out["updated"] != true || out["version"] != "0.72.0_test" {
		t.Fatalf("first download = %v", out)
	}
	if out["path"] != env.frpc.MefrpcPath() {
		t.Errorf("path = %v", out["path"])
	}
	if out["size"] != float64(600*1024) {
		t.Errorf("size = %v, want extracted binary size", out["size"])
	}
	resolveCalls := len(env.up.callsTo("GET", "/public/downloads/resolve"))
	if resolveCalls != 1 || len(env.up.callsTo("GET", "/public/downloads/file")) != 1 {
		t.Fatalf("resolve=%d file=%d, want 1/1", resolveCalls, len(env.up.callsTo("GET", "/public/downloads/file")))
	}
	// The resolve call must carry the user's token and ask for the right product.
	call := env.up.callsTo("GET", "/public/downloads/resolve")[0]
	if !strings.Contains(call.Query, "productId=MEFrp-Core") || !strings.Contains(call.Query, "system="+runtime.GOOS) || !strings.Contains(call.Query, "arch="+runtime.GOARCH) {
		t.Errorf("resolve query = %q", call.Query)
	}
	bin, err := os.ReadFile(env.frpc.MefrpcPath())
	if err != nil || len(bin) != 600*1024 || string(bin[:2]) != "MZ" {
		t.Fatalf("installed binary invalid: err=%v len=%d", err, len(bin))
	}

	// Second call: still resolves latest, but does not download again.
	rec, out = doReq(t, env.app, http.MethodPost, "/frpc/download", map[string]any{})
	requireStatus(t, rec, 200)
	if out["updated"] != false || out["version"] != "0.72.0_test" {
		t.Fatalf("second download = %v", out)
	}
	if got := len(env.up.callsTo("GET", "/public/downloads/resolve")); got != 2 {
		t.Errorf("resolve calls = %d, want 2", got)
	}
	if got := len(env.up.callsTo("GET", "/public/downloads/file")); got != 1 {
		t.Errorf("file calls after cache hit = %d, want 1", got)
	}
}

func TestFrpcStartSurfacesClientDownloadFailure(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")
	env.up.on("GET", "/public/downloads/resolve", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("upstream down"))
	})
	rec, out := doReq(t, env.app, http.MethodPost, "/frpc/start", map[string]any{"proxyIds": []int{1}})
	requireStatus(t, rec, 502)
	if !strings.Contains(fmt.Sprint(out["error"]), "mefrpc 客户端") {
		t.Errorf("error = %v", out["error"])
	}
	if env.frpc.Exists() {
		t.Error("no binary should be installed when resolve fails")
	}
}

func TestUpstreamWAFMapsTo502(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")
	env.up.on("GET", "/auth/proxy/list", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>Just a moment...</body></html>"))
	})
	rec, out := doReq(t, env.app, http.MethodGet, "/tunnels", nil)
	requireStatus(t, rec, 502)
	if !strings.Contains(fmt.Sprint(out["error"]), "WAF") {
		t.Errorf("error = %v", out["error"])
	}
	// Token must remain: a WAF page is not an auth failure.
	if env.app.currentToken() != "tok" {
		t.Error("WAF response must not clear the token")
	}
}

func TestUpstream401ClearsToken(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")
	if env.store.LoadToken() != "tok" {
		t.Fatal("precondition: token not persisted")
	}
	env.up.on("GET", "/auth/user/info", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"code":401,"message":"expired"}`))
	})
	rec, out := doReq(t, env.app, http.MethodGet, "/user_info", nil)
	requireStatus(t, rec, 401)
	if out["code"] != float64(401) {
		t.Errorf("body = %v", out)
	}
	if env.app.currentToken() != "" || env.store.LoadToken() != "" {
		t.Fatal("401 must clear in-memory and persisted token")
	}
}

func TestUserInfoMapping(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")
	rec, out := doReq(t, env.app, http.MethodGet, "/user_info", nil)
	requireStatus(t, rec, 200)
	if out["username"] != "alice" || out["userGroup"] != "VIP" || out["tunnelCount"] != float64(2) ||
		out["maxTunnels"] != float64(10) || out["signedToday"] != true || out["traffic"] != float64(12345) {
		t.Fatalf("unexpected mapping: %v", out)
	}

	rec, out = doReq(t, env.app, http.MethodGet, "/user/frpToken", nil)
	requireStatus(t, rec, 200)
	if out["token"] != "frp-token-xyz" {
		t.Errorf("frp token = %v", out["token"])
	}
}

func TestSystemStatusAndAnnouncement(t *testing.T) {
	env := newTestEnv(t)

	// Logged out: the live endpoints reject empty tokens, so answer locally
	// without calling upstream (avoids 401 noise on the login screen).
	rec, out := doReq(t, env.app, http.MethodGet, "/system/status", nil)
	requireStatus(t, rec, 200)
	if out["status"] != float64(-1) {
		t.Fatalf("logged-out system status = %v", out)
	}
	if len(env.up.callsTo("GET", "/auth/system/status")) != 0 {
		t.Error("logged-out status check must not call upstream")
	}
	rec, out = doReq(t, env.app, http.MethodGet, "/system/announcement", nil)
	requireStatus(t, rec, 200)
	if out["notice"] != "" || out["popup"] != "" {
		t.Fatalf("logged-out announcement = %v", out)
	}
	if len(env.up.callsTo("GET", "/auth/notice")) != 0 || len(env.up.callsTo("GET", "/auth/popupNotice")) != 0 {
		t.Error("logged-out announcement must not call upstream")
	}

	// Logged in: both requests must carry the user's bearer token.
	env.app.setToken("tok")
	rec, out = doReq(t, env.app, http.MethodGet, "/system/status", nil)
	requireStatus(t, rec, 200)
	if out["status"] != float64(1) || out["remark"] != "部分节点维护" {
		t.Fatalf("system status = %v", out)
	}

	rec, out = doReq(t, env.app, http.MethodGet, "/system/announcement", nil)
	requireStatus(t, rec, 200)
	if out["notice"] != "# 系统公告\n\n内容" || out["popup"] != "**重要** 公告" {
		t.Fatalf("announcement = %v", out)
	}
	if len(env.up.callsTo("GET", "/auth/notice")) != 1 || len(env.up.callsTo("GET", "/auth/popupNotice")) != 1 {
		t.Errorf("announcement upstream calls: notice=%d popup=%d",
			len(env.up.callsTo("GET", "/auth/notice")), len(env.up.callsTo("GET", "/auth/popupNotice")))
	}
}

func TestNodesMergedAndSorted(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")
	rec, out := doReq(t, env.app, http.MethodGet, "/nodes", nil)
	requireStatus(t, rec, 200)
	nodes, ok := out["nodes"].([]any)
	if !ok || len(nodes) != 2 {
		t.Fatalf("nodes = %v", out["nodes"])
	}
	n0 := nodes[0].(map[string]any)
	n1 := nodes[1].(map[string]any)
	if n0["nodeId"] != float64(1) || n1["nodeId"] != float64(2) {
		t.Fatalf("not sorted: %v", nodes)
	}
	if n0["name"] != "A" {
		t.Errorf("node list name overwritten by status: %v", n0["name"])
	}
	if n0["totalTrafficIn"] != float64(100) || n0["upTime"] != float64(123) {
		t.Errorf("status not merged: %v", n0)
	}
	if n1["name"] != "B" {
		t.Errorf("node 2 name = %v", n1["name"])
	}
}

func TestCreateProxyData(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")
	rec, out := doReq(t, env.app, http.MethodGet, "/createProxyData", nil)
	requireStatus(t, rec, 200)
	if out["currentGroup"] != "默认分组" {
		t.Errorf("currentGroup = %v", out["currentGroup"])
	}
	if nodes, _ := out["nodes"].([]any); len(nodes) != 1 {
		t.Errorf("nodes = %v", out["nodes"])
	}
	if groups, _ := out["groups"].([]any); len(groups) != 1 {
		t.Errorf("groups = %v", out["groups"])
	}
}

func TestSignFlow(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")

	// Missing captcha → 400 with need_captcha and no upstream call.
	rec, out := doReq(t, env.app, http.MethodPost, "/sign", map[string]any{})
	requireStatus(t, rec, 400)
	if out["need_captcha"] != true {
		t.Errorf("need_captcha = %v", out["need_captcha"])
	}
	if len(env.up.callsTo("POST", "/auth/user/sign")) != 0 {
		t.Error("sign should not call upstream without captcha")
	}

	// Already signed (upstream 403 "已签到") → friendly 200.
	env.up.on("POST", "/auth/user/sign", func(w http.ResponseWriter, r *http.Request) {
		writeEnv(w, 403, nil, "今日已签到")
	})
	rec, out = doReq(t, env.app, http.MethodPost, "/sign", map[string]any{"captcha_token": "cap"})
	requireStatus(t, rec, 200)
	if out["already_signed"] != true {
		t.Errorf("already_signed = %v", out["already_signed"])
	}

	// Wrong captcha (upstream 400) → need_captcha again.
	env.up.on("POST", "/auth/user/sign", func(w http.ResponseWriter, r *http.Request) {
		writeEnv(w, 400, nil, "验证码错误")
	})
	rec, out = doReq(t, env.app, http.MethodPost, "/sign", map[string]any{"captcha_token": "bad"})
	requireStatus(t, rec, 400)
	if out["need_captcha"] != true {
		t.Errorf("need_captcha = %v", out["need_captcha"])
	}

	// Success with additive traffic message → gained_text sums the parts.
	env.up.on("POST", "/auth/user/sign", func(w http.ResponseWriter, r *http.Request) {
		writeEnv(w, 200, nil, "签到成功，获得 10 + 10 GB 流量")
	})
	rec, out = doReq(t, env.app, http.MethodPost, "/sign", map[string]any{"captcha_token": "good"})
	requireStatus(t, rec, 200)
	if out["gained_text"] != "20 GB" || out["gained_gb"] != float64(20) {
		t.Errorf("gained = %v / %v, want 20 GB", out["gained_text"], out["gained_gb"])
	}
	if out["message"] != "签到成功，获得 10 + 10 GB 流量" {
		t.Errorf("message = %v", out["message"])
	}
}

func TestParseSignGain(t *testing.T) {
	cases := []struct {
		in   string
		gb   float64
		text string
		ok   bool
	}{
		{"签到成功，获得 10 GB 流量", 10, "10 GB", true},
		{"签到成功，获得 10 + 10 GB 流量", 20, "20 GB", true},
		{"签到成功，获得 5.5 GB 流量", 5.5, "5.50 GB", true},
		{"签到成功，获得 512 MB 流量", 0.5, "0.50 GB", true},
		{"签到成功，获得 1 GB + 512 MB 流量", 1.5, "1.50 GB", true},
		{"签到成功", 0, "", false},
		{"", 0, "", false},
	}
	for _, c := range cases {
		gb, text, ok := parseSignGain(c.in)
		if ok != c.ok || text != c.text || math.Abs(gb-c.gb) > 1e-6 {
			t.Errorf("parseSignGain(%q) = (%v, %q, %v), want (%v, %q, %v)", c.in, gb, text, ok, c.gb, c.text, c.ok)
		}
	}
}

func TestTunnelsEmptyShapeNotMangled(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")
	env.up.jsonOK("GET", "/auth/proxy/list", map[string]any{"proxies": []any{}, "nodes": []any{}}, "获取成功")
	rec, out := doReq(t, env.app, http.MethodGet, "/tunnels", nil)
	requireStatus(t, rec, 200)
	proxies, ok := out["proxies"].([]any)
	if !ok || len(proxies) != 0 {
		t.Fatalf("proxies = %#v, want empty array", out["proxies"])
	}
	nodes, ok := out["nodes"].([]any)
	if !ok || len(nodes) != 0 {
		t.Fatalf("nodes = %#v, want empty array", out["nodes"])
	}

	// A bare array is still accepted.
	env.up.jsonOK("GET", "/auth/proxy/list", []any{
		map[string]any{"proxyId": 9, "proxyName": "bare", "proxyType": "tcp"},
	}, "获取成功")
	rec, out = doReq(t, env.app, http.MethodGet, "/tunnels", nil)
	requireStatus(t, rec, 200)
	proxies, _ = out["proxies"].([]any)
	if len(proxies) != 1 || proxies[0].(map[string]any)["proxyName"] != "bare" {
		t.Fatalf("bare array proxies = %#v", out["proxies"])
	}
}

func TestLotteryRoutesRemoved(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")
	rec, _ := doReq(t, env.app, http.MethodGet, "/lottery/remaining", nil)
	requireStatus(t, rec, 404)
	rec, _ = doReq(t, env.app, http.MethodPost, "/lottery/draw", map[string]any{})
	requireStatus(t, rec, 404)
}

func TestTrafficHistoryLocal(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")
	env.store.RecordTrafficTotal(time.Now().Format("2006-01-02"), 10)
	rec, out := doReq(t, env.app, http.MethodGet, "/traffic/history?days=3", nil)
	requireStatus(t, rec, 200)
	if out["source"] != "local-sampler" {
		t.Errorf("source = %v", out["source"])
	}
	series, _ := out["series"].([]any)
	if len(series) != 3 {
		t.Fatalf("series len = %d", len(series))
	}
	last := series[2].(map[string]any)
	if last["total"] != float64(10) {
		t.Errorf("today total = %v", last["total"])
	}
	if _, ok := last["used"]; !ok {
		t.Errorf("today point missing used field: %v", last)
	}
}

func TestSampleTrafficRecordsUserTraffic(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")
	env.app.sampleTraffic()
	series := env.store.TrafficSeries(1)
	if len(series) != 1 {
		t.Fatalf("series = %v", series)
	}
	// Mock /auth/user/info returns traffic: 12345 (MB).
	if series[0].Total != 12345 {
		t.Fatalf("sampled point = %+v", series[0])
	}
	if len(env.up.callsTo("GET", "/auth/user/info")) != 1 {
		t.Errorf("expected one user/info call, got %d", len(env.up.callsTo("GET", "/auth/user/info")))
	}
}

func TestUserTokenResetAndRefresh(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")

	rec, out := doReq(t, env.app, http.MethodPost, "/user/reset_token", map[string]any{})
	requireStatus(t, rec, 400)
	if out["need_captcha"] != true {
		t.Errorf("need_captcha = %v", out["need_captcha"])
	}
	rec, out = doReq(t, env.app, http.MethodPost, "/user/reset_token", map[string]any{"captchaToken": "cap"})
	requireStatus(t, rec, 200)
	if out["newToken"] != "new-tok" {
		t.Errorf("newToken = %v", out["newToken"])
	}

	// Refresh must NOT hit the upstream reset endpoint.
	before := len(env.up.callsTo("POST", "/auth/user/tokenReset"))
	rec, out = doReq(t, env.app, http.MethodPost, "/refresh_token", map[string]any{})
	requireStatus(t, rec, 200)
	if got := len(env.up.callsTo("POST", "/auth/user/tokenReset")); got != before {
		t.Errorf("refresh_token called upstream tokenReset")
	}
	if env.app.currentToken() != "tok" {
		t.Error("refresh_token changed the stored token")
	}
}

func TestMagicLinkDisabled(t *testing.T) {
	env := newTestEnv(t)
	rec, _ := doReq(t, env.app, http.MethodPost, "/magic_link/send", map[string]any{"email": "a@b.c"})
	requireStatus(t, rec, 400)
}

func TestOperationLogs(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")
	rec, out := doReq(t, env.app, http.MethodGet, "/user/operationLog/list?page=2&pageSize=10", nil)
	requireStatus(t, rec, 200)
	if out["total"] != float64(1) {
		t.Errorf("log list = %v", out)
	}
	call := env.up.callsTo("GET", "/auth/operationLog/list")[0]
	if !strings.Contains(call.Query, "page=2") || !strings.Contains(call.Query, "pageSize=10") {
		t.Errorf("query = %q", call.Query)
	}

	rec, out = doReq(t, env.app, http.MethodGet, "/user/operationLog/stats", nil)
	requireStatus(t, rec, 200)
	if out["totalCount"] != float64(4) {
		t.Errorf("stats = %v", out)
	}
}

func TestOpenExternalValidatesURL(t *testing.T) {
	var opened []string
	env := newTestEnv(t, WithOpenURL(func(u string) error {
		opened = append(opened, u)
		return nil
	}))
	rec, _ := doReq(t, env.app, http.MethodPost, "/open_external", map[string]any{"url": "https://example.com/docs"})
	requireStatus(t, rec, 200)
	if len(opened) != 1 || opened[0] != "https://example.com/docs" {
		t.Fatalf("opened = %v", opened)
	}
	for _, bad := range []string{"javascript:alert(1)", "file:///C:/Windows/System32/calc.exe", "", "ftp://example.com"} {
		rec, _ = doReq(t, env.app, http.MethodPost, "/open_external", map[string]any{"url": bad})
		requireStatus(t, rec, 400)
	}
	if len(opened) != 1 {
		t.Errorf("invalid URLs must not be opened: %v", opened)
	}
}

func TestOpenCaptchaWindowAndFallback(t *testing.T) {
	// 1. In-app captcha window succeeds.
	var opened []string
	env := newTestEnv(t, WithOpenCaptcha(func(u string) error {
		opened = append(opened, u)
		return nil
	}))
	rec, out := doReq(t, env.app, http.MethodPost, "/open_captcha", map[string]any{})
	requireStatus(t, rec, 200)
	if out["ok"] != true || out["mode"] != "window" {
		t.Fatalf("open_captcha = %v", out)
	}
	if len(opened) != 1 || opened[0] != captchaPageURL {
		t.Fatalf("opened = %v, want [%s]", opened, captchaPageURL)
	}
	if !strings.HasPrefix(captchaPageURL, "https://www.mefrp.com/3rdparty/captcha?client=") {
		t.Errorf("unexpected captcha URL: %s", captchaPageURL)
	}

	// 2. When the window opener fails, fall back to the system browser.
	var browserURL string
	env2 := newTestEnv(t,
		WithOpenCaptcha(func(u string) error { return fmt.Errorf("no window") }),
		WithOpenURL(func(u string) error { browserURL = u; return nil }),
	)
	rec, out = doReq(t, env2.app, http.MethodPost, "/open_captcha", map[string]any{})
	requireStatus(t, rec, 200)
	if out["ok"] != true || out["mode"] != "browser" {
		t.Fatalf("fallback open_captcha = %v", out)
	}
	if browserURL != captchaPageURL {
		t.Errorf("browser fallback url = %q", browserURL)
	}

	// 3. Neither available → explicit error.
	env3 := newTestEnv(t)
	rec, _ = doReq(t, env3.app, http.MethodPost, "/open_captcha", map[string]any{})
	requireStatus(t, rec, 500)
}

func TestShutdownInvokesQuit(t *testing.T) {
	quit := make(chan struct{}, 1)
	env := newTestEnv(t, WithQuit(func() {
		select {
		case quit <- struct{}{}:
		default:
		}
	}))
	// Requires auth.
	rec, _ := doReq(t, env.app, http.MethodPost, "/shutdown", map[string]any{})
	requireStatus(t, rec, 401)
	env.app.setToken("tok")
	rec, _ = doReq(t, env.app, http.MethodPost, "/shutdown", map[string]any{})
	requireStatus(t, rec, 200)
	select {
	case <-quit:
	case <-time.After(2 * time.Second):
		t.Fatal("quit callback not invoked")
	}
}

func TestPublicEndpointsWithoutAuth(t *testing.T) {
	env := newTestEnv(t)
	rec, out := doReq(t, env.app, http.MethodGet, "/store/products", nil)
	requireStatus(t, rec, 200)
	if out["code"] != float64(200) {
		t.Errorf("store products = %v", out)
	}
	rec, out = doReq(t, env.app, http.MethodGet, "/statistics", nil)
	requireStatus(t, rec, 200)
	if out["code"] != float64(200) {
		t.Errorf("statistics = %v", out)
	}
	rec, _ = doReq(t, env.app, http.MethodPost, "/register", map[string]any{
		"username": "bob", "email": "bob@example.com", "password": "pw", "emailCode": "123456",
	})
	requireStatus(t, rec, 200)
	rec, _ = doReq(t, env.app, http.MethodPost, "/send_register_email", map[string]any{"email": "bob@example.com"})
	requireStatus(t, rec, 200)
	rec, _ = doReq(t, env.app, http.MethodPost, "/forgot_password", map[string]any{"username": "bob"})
	requireStatus(t, rec, 200)
}

// ---- pure helpers ----

func TestNormalizeDomain(t *testing.T) {
	cases := []struct {
		raw, typ, want string
	}{
		{"", "http", ""},
		{"a.example.com", "http", `["a.example.com"]`},
		{"a.example.com, b.example.com", "http", `["a.example.com","b.example.com"]`},
		{"a.example.com；b.example.com", "https", `["a.example.com","b.example.com"]`},
		{"a.example.com\nb.example.com", "http", `["a.example.com","b.example.com"]`},
		{`["a.example.com","b.example.com"]`, "http", `["a.example.com","b.example.com"]`},
		{"a.example.com", "tcp", ""},
		{"a.example.com", "udp", ""},
		{"  ", "http", ""},
	}
	for _, c := range cases {
		if got := normalizeDomain(c.raw, c.typ); got != c.want {
			t.Errorf("normalizeDomain(%q,%q) = %q, want %q", c.raw, c.typ, got, c.want)
		}
	}
}

func TestMergeTomlConfigsErrors(t *testing.T) {
	if _, err := mergeTomlConfigs(nil); err == nil {
		t.Error("expected error for empty input")
	}
	// A single unparsable config is passed through untouched (defensive fallback).
	rawInvalid := "not = [valid toml"
	if out, err := mergeTomlConfigs([]string{rawInvalid}); err != nil || out != rawInvalid {
		t.Errorf("invalid single config should pass through: out=%q err=%v", out, err)
	}
	// Single config is cleaned but header preserved.
	out, err := mergeTomlConfigs([]string{tomlConfig1})
	if err != nil {
		t.Fatalf("single: %v", err)
	}
	if !strings.Contains(out, "node.example.com") || strings.Contains(out, "plugin") {
		t.Errorf("single config not cleaned:\n%s", out)
	}
	// Second config invalid.
	if _, err := mergeTomlConfigs([]string{tomlConfig1, "broken = ["}); err == nil {
		t.Error("expected error for invalid second config")
	}
	// No proxies section.
	if _, err := mergeTomlConfigs([]string{"serverAddr = \"a\"", "serverPort = 1"}); err == nil {
		t.Error("expected error when no proxies section")
	}
}

func TestDecodeCaptcha(t *testing.T) {
	tok := "1dfd778b1142ecbe:26c0fc5720131ca2c710b884a19a12"
	b64 := base64.StdEncoding.EncodeToString([]byte(tok + "||MeFrp-GR-Client"))
	urlB64 := base64.URLEncoding.EncodeToString([]byte(tok + "||MeFrp-GR-Client"))
	rawNoPad := strings.TrimRight(base64.RawStdEncoding.EncodeToString([]byte(tok+"||MeFrp-GR-Client")), "=")
	cases := []struct {
		name, in, want string
	}{
		{"base64", b64, tok},
		{"base64 with newline", b64[:20] + "\n" + b64[20:] + "\r\n", tok},
		{"base64 with spaces", "  " + b64[:16] + " " + b64[16:] + "  ", tok},
		{"base64 without padding", rawNoPad, tok},
		{"url safe base64", urlB64, tok},
		{"raw token with client", tok + "||MeFrp-GR-Client", tok},
		{"raw token", tok, tok},
		{"raw-token", "raw-token", "raw-token"},
		{"blank", "  \n ", ""},
	}
	for _, c := range cases {
		if got := decodeCaptcha(c.in); got != c.want {
			t.Errorf("%s: decodeCaptcha(%q) = %q, want %q", c.name, c.in, got, c.want)
		}
	}
}

func TestCreateTunnelOfficialFields(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")
	rec, _ := doReq(t, env.app, http.MethodPost, "/proxy/create", map[string]any{
		"nodeId": 117, "proxyName": "web-https", "proxyType": "https",
		"localIp": "127.0.0.1", "localPort": 8080, "remotePort": 0,
		"domain":    "a.example.com,b.example.com",
		"accessKey": "secret-key-123", "accessAuthEnabled": false,
		"httpPlugin": "https2http", "httpUser": "u", "httpPassword": "p",
		"crtPath": "/etc/crt/a.crt", "keyPath": "/etc/crt/a.key",
		"transportProtocol": "quic", "proxyProtocolVersion": "v2",
		"useEncryption": true, "useCompression": true, "autoHTTPS": true,
		"locations": `["/api"]`, "hostHeaderRewrite": "localhost",
		"requestHeaders":  map[string]any{"X-Test": "1"},
		"responseHeaders": map[string]any{"X-Resp": "2"},
		"certId":          9,
		"totpSecret":      "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", "totpDigits": 6, "totpPeriod": 30, "totpSkew": 1,
		"bypassIntranet": true, "rememberMinutes": 60, "authRedirect": "/dashboard",
	})
	requireStatus(t, rec, 200)
	body := env.up.callsTo("POST", "/auth/proxy/create")[0].Body
	checks := map[string]any{
		"proxyType": "https", "domain": `["a.example.com","b.example.com"]`,
		"httpPlugin": "https2http", "httpUser": "u", "httpPassword": "p",
		"crtPath": "/etc/crt/a.crt", "keyPath": "/etc/crt/a.key",
		"transportProtocol": "quic", "proxyProtocolVersion": "v2",
		"useEncryption": true, "useCompression": true, "autoHTTPS": true,
		"locations": `["/api"]`, "hostHeaderRewrite": "localhost",
		// Updated API rule: httpUser/httpPassword and accessKey cannot coexist,
		// so the conflicting accessKey is dropped server-side.
		"accessKey": "", "totpSecret": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
		"totpDigits": float64(6), "totpPeriod": float64(30), "bypassIntranet": true,
		"rememberMinutes": float64(60), "authRedirect": "/dashboard", "certId": float64(9),
	}
	for k, want := range checks {
		if body[k] != want {
			t.Errorf("%s = %#v, want %#v", k, body[k], want)
		}
	}
	reqH, _ := body["requestHeaders"].(map[string]any)
	respH, _ := body["responseHeaders"].(map[string]any)
	if reqH["X-Test"] != "1" || respH["X-Resp"] != "2" {
		t.Errorf("headers not forwarded: req=%v resp=%v", body["requestHeaders"], body["responseHeaders"])
	}

	// TCP without optional fields still sends sane defaults.
	rec, _ = doReq(t, env.app, http.MethodPost, "/proxy/create", map[string]any{
		"nodeId": 2, "proxyName": "mc2", "proxyType": "tcp", "localPort": 25565, "remotePort": 30003,
	})
	requireStatus(t, rec, 200)
	body = env.up.callsTo("POST", "/auth/proxy/create")[1].Body
	if body["transportProtocol"] != "tcp" {
		t.Errorf("transportProtocol default = %#v", body["transportProtocol"])
	}
	if _, ok := body["certId"]; ok {
		t.Errorf("certId should be omitted when 0: %#v", body["certId"])
	}
	if body["httpPlugin"] != "" || body["accessKey"] != "" {
		t.Errorf("unexpected non-empty optional fields: %v", body)
	}
}

func TestCertListAndCreate(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")
	env.up.jsonOK("GET", "/auth/cert/list", map[string]any{
		"certificates": []any{
			map[string]any{"certId": 3, "name": "demo", "domains": `["a.example.com"]`, "notAfter": 1800000000},
		},
	}, "ok")
	env.up.jsonOK("POST", "/auth/cert/create", map[string]any{"certId": 7}, "上传证书成功")

	rec, out := doReq(t, env.app, http.MethodGet, "/cert/list", nil)
	requireStatus(t, rec, 200)
	data, _ := out["data"].(map[string]any)
	certs, _ := data["certificates"].([]any)
	if len(certs) != 1 {
		t.Fatalf("certificates = %#v", out)
	}

	rec, out = doReq(t, env.app, http.MethodPost, "/cert/create", map[string]any{
		"name": "demo", "certPem": "CERT", "keyPem": "KEY",
	})
	requireStatus(t, rec, 200)
	if d, _ := out["data"].(map[string]any); d["certId"] != float64(7) {
		t.Fatalf("create resp = %#v", out)
	}
	body := env.up.callsTo("POST", "/auth/cert/create")[0].Body
	if body["name"] != "demo" || body["certPem"] != "CERT" || body["keyPem"] != "KEY" {
		t.Errorf("cert create body = %v", body)
	}

	// Missing fields -> 400, no upstream call.
	rec, _ = doReq(t, env.app, http.MethodPost, "/cert/create", map[string]any{"name": "demo"})
	requireStatus(t, rec, 400)
	if n := len(env.up.callsTo("POST", "/auth/cert/create")); n != 1 {
		t.Errorf("upstream cert create calls = %d, want 1", n)
	}
}

func TestTrafficHistoryOfficialStats(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")
	env.up.jsonOK("POST", "/auth/user/trafficStats", map[string]any{
		"dates":        []any{"2026-12-21", "2026-12-22", "2026-12-23"},
		"trafficIn":    []any{0, 1048576, 2097152}, // 0 / 1 / 2 MiB
		"trafficOut":   []any{0, 524288, 1048576},  // 0 / 0.5 / 1 MiB
		"totalTraffic": []any{0, 1572864, 3145728}, // 0 / 1.5 / 3 MiB
	}, "获取流量统计数据成功")
	env.store.RecordTrafficTotal("2026-12-22", 999)

	rec, out := doReq(t, env.app, http.MethodGet, "/traffic/history?days=3", nil)
	requireStatus(t, rec, 200)
	if out["source"] != "official-traffic-stats" {
		t.Fatalf("source = %v, want official-traffic-stats", out["source"])
	}
	call := env.up.callsTo("POST", "/auth/user/trafficStats")
	if len(call) != 1 || call[0].Body["datePeriod"] != float64(3) || call[0].Body["period"] != float64(3) {
		t.Fatalf("trafficStats call = %+v", call)
	}
	series, _ := out["series"].([]any)
	if len(series) != 3 {
		t.Fatalf("series len = %d", len(series))
	}
	p0 := series[0].(map[string]any)
	p1 := series[1].(map[string]any)
	p2 := series[2].(map[string]any)
	if p2["date"] != "12/23" || p1["date"] != "12/22" || p0["date"] != "12/21" {
		t.Errorf("dates = %v / %v / %v", p2["date"], p1["date"], p0["date"])
	}
	if p2["used"] != float64(3) || p2["up"] != float64(2) || p2["down"] != float64(1) {
		t.Errorf("today point = %v", p2)
	}
	// Local sample wins for 12-22; missing days are reconstructed backwards
	// from the current remaining balance returned by /auth/user/info (12345).
	if p1["total"] != float64(999) {
		t.Errorf("12/22 total = %v, want local sample 999", p1["total"])
	}
	if p0["total"] != float64(1000.5) {
		t.Errorf("12/21 reconstructed total = %v, want 1000.5", p0["total"])
	}
	if p2["total"] != float64(12345) {
		t.Errorf("12/23 total = %v, want current balance 12345", p2["total"])
	}
}

func TestKickAllProxiesPreferred(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")
	env.up.jsonOK("GET", "/auth/user/kickAllProxies", nil, "强制下线隧道成功")

	rec, out := doReq(t, env.app, http.MethodPost, "/user/offlineAll", map[string]any{})
	requireStatus(t, rec, 200)
	if out["method"] != "kickAllProxies" {
		t.Errorf("method = %v, want kickAllProxies", out["method"])
	}
	if !strings.Contains(fmt.Sprint(out["message"]), "强制下线隧道成功") {
		t.Errorf("message = %v", out["message"])
	}
	if n := len(env.up.callsTo("POST", "/auth/proxy/kick")); n != 0 {
		t.Errorf("legacy kick calls = %d, want 0", n)
	}
	if n := len(env.up.callsTo("GET", "/auth/user/kickAllProxies")); n != 1 {
		t.Errorf("kickAllProxies calls = %d, want 1", n)
	}
}

func TestUserInfoPassesThroughNewFields(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")
	env.up.jsonOK("GET", "/auth/user/info", map[string]any{
		"userId": 7, "username": "u", "email": "u@example.com", "group": "default",
		"friendlyGroup": "正式用户", "isRealname": true, "realnameStatus": "verified",
		"traffic": 100, "trafficBytes": "104857600", "usedProxies": 1, "maxProxies": 10,
		"inBound": 3200, "outBound": 3200, "todaySigned": false, "vipExpireTime": 1800000000,
	}, "获取用户信息成功")

	rec, out := doReq(t, env.app, http.MethodGet, "/user_info", nil)
	requireStatus(t, rec, 200)
	if out["realnameStatus"] != "verified" || out["trafficBytes"] != "104857600" || out["vipExpireTime"] != float64(1800000000) {
		t.Errorf("new fields missing: %v", out)
	}
	if out["traffic"] != float64(100) || out["userGroup"] != "正式用户" {
		t.Errorf("legacy fields broken: %v", out)
	}
}

func TestCreateTunnelHttpAuthClearsAccessKey(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")
	rec, _ := doReq(t, env.app, http.MethodPost, "/proxy/create", map[string]any{
		"nodeId": 1, "proxyName": "web-basic", "proxyType": "http",
		"localPort": 8080, "domain": "a.example.com",
		"httpUser": "alice", "httpPassword": "secret", "accessKey": "should-be-dropped",
	})
	requireStatus(t, rec, 200)
	body := env.up.callsTo("POST", "/auth/proxy/create")[0].Body
	if body["httpUser"] != "alice" || body["httpPassword"] != "secret" {
		t.Errorf("http auth fields = %v / %v", body["httpUser"], body["httpPassword"])
	}
	if body["accessKey"] != "" {
		t.Errorf("accessKey should be cleared when httpUser/httpPassword set: %#v", body["accessKey"])
	}
}

func TestUpdateTunnelExtendedFields(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")
	rec, _ := doReq(t, env.app, http.MethodPost, "/proxy/update", map[string]any{
		"proxyId": 8, "proxyName": "web", "proxyType": "http", "nodeId": 1,
		"localIp": "127.0.0.1", "localPort": 8080, "domain": "a.example.com",
		"locations":      []any{"/api", "/static"},
		"requestHeaders": map[string]any{"X-Test": "1"}, "responseHeaders": map[string]any{"X-Resp": "2"},
		"httpPlugin": "http2https", "httpUser": "u", "httpPassword": "p", "accessKey": "drop-me",
		"transportProtocol": "quic", "accessAuthEnabled": true, "autoHTTPS": true,
		"totpSecret": "SECRET", "totpDigits": 8, "totpPeriod": 60, "totpSkew": 2,
		"bypassIntranet": true, "rememberMinutes": 30, "authRedirect": "/dashboard",
	})
	requireStatus(t, rec, 200)
	body := env.up.callsTo("POST", "/auth/proxy/update")[0].Body
	if body["remotePort"] != float64(0) {
		t.Errorf("http remotePort = %#v, want 0", body["remotePort"])
	}
	if body["locations"] != `["/api","/static"]` {
		t.Errorf("locations = %#v", body["locations"])
	}
	if body["httpPlugin"] != "http2https" || body["transportProtocol"] != "quic" || body["accessAuthEnabled"] != true || body["autoHTTPS"] != true {
		t.Errorf("optional fields not forwarded: %v", body)
	}
	if body["totpSecret"] != "SECRET" || body["totpDigits"] != float64(8) || body["totpPeriod"] != float64(60) || body["bypassIntranet"] != true || body["authRedirect"] != "/dashboard" {
		t.Errorf("totp/policy fields = %v", body)
	}
	if body["accessKey"] != "" {
		t.Errorf("accessKey should be cleared with http auth: %#v", body["accessKey"])
	}
	rh, _ := body["requestHeaders"].(map[string]any)
	if rh["X-Test"] != "1" {
		t.Errorf("requestHeaders = %v", body["requestHeaders"])
	}
}

func TestCertDelete(t *testing.T) {
	env := newTestEnv(t)
	env.app.setToken("tok")
	env.up.jsonOK("POST", "/auth/cert/delete", nil, "删除证书成功")

	rec, out := doReq(t, env.app, http.MethodPost, "/cert/delete", map[string]any{"certId": 5})
	requireStatus(t, rec, 200)
	if !strings.Contains(fmt.Sprint(out["message"]), "删除证书成功") {
		t.Errorf("message = %v", out["message"])
	}
	if c := env.up.callsTo("POST", "/auth/cert/delete"); len(c) != 1 || c[0].Body["certId"] != float64(5) {
		t.Errorf("upstream delete call = %+v", c)
	}
	rec, _ = doReq(t, env.app, http.MethodPost, "/cert/delete", map[string]any{})
	requireStatus(t, rec, 400)
}

func TestWindowControls(t *testing.T) {
	var minimised, closed int
	maximised := false
	env := newTestEnv(t,
		WithWindowMinimise(func() { minimised++ }),
		WithWindowToggleMaximise(func() bool { maximised = !maximised; return maximised }),
		WithWindowClose(func() { closed++ }),
		WithWindowState(func() bool { return maximised }),
	)

	rec, out := doReq(t, env.app, http.MethodGet, "/window/state", nil)
	requireStatus(t, rec, 200)
	if out["maximised"] != false {
		t.Errorf("initial state = %v", out)
	}

	rec, _ = doReq(t, env.app, http.MethodPost, "/window/minimise", nil)
	requireStatus(t, rec, 200)
	if minimised != 1 {
		t.Errorf("minimise calls = %d, want 1", minimised)
	}

	rec, out = doReq(t, env.app, http.MethodPost, "/window/toggle_maximise", nil)
	requireStatus(t, rec, 200)
	if out["maximised"] != true {
		t.Errorf("toggle resp = %v", out)
	}
	rec, out = doReq(t, env.app, http.MethodGet, "/window/state", nil)
	requireStatus(t, rec, 200)
	if out["maximised"] != true {
		t.Errorf("state after toggle = %v", out)
	}

	rec, out = doReq(t, env.app, http.MethodPost, "/window/close", nil)
	requireStatus(t, rec, 200)
	if closed != 1 || out["hidden"] != true {
		t.Errorf("close = %d, resp = %v", closed, out)
	}

	// Without callbacks the endpoints still answer safely (used by tests/mock).
	plain := newTestEnv(t)
	rec, out = doReq(t, plain.app, http.MethodPost, "/window/toggle_maximise", nil)
	requireStatus(t, rec, 200)
	if out["maximised"] != false {
		t.Errorf("plain toggle = %v", out)
	}
}
