package api

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"mefrp-gr-client/internal/mefrp"
)

// ---- shared helpers ----

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		// crypto/rand failure is extremely unlikely; fall back to time.
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b)
}

func (a *App) passkeyClient(token string) *mefrp.Client {
	c := a.clientWith(token)
	c.Headers = http.Header{
		"Origin":  []string{"https://www.mefrp.com"},
		"Referer": []string{"https://www.mefrp.com/"},
	}
	return c
}

func (a *App) writeUpstreamData(w http.ResponseWriter, resp *mefrp.Response, normalizeNilList bool) {
	data := decodeAny(resp.Data)
	if normalizeNilList && data == nil {
		data = []any{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"code":    200,
		"message": resp.Message,
		"data":    data,
	})
}

// ---- traffic ledger ----

func (a *App) handleTrafficLedger(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	q := url.Values{}
	for _, k := range []string{"page", "limit", "reasonCode", "startTime", "endTime", "cursor"} {
		if v := strings.TrimSpace(r.URL.Query().Get(k)); v != "" {
			q.Set(k, v)
		}
	}
	path := "/auth/user/trafficLedger"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodGet, path, nil)
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	a.writeUpstreamData(w, resp, false)
}

func (a *App) handleTrafficLedgerDetail(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	id, _ := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("id")))
	if id <= 0 {
		writeErr(w, http.StatusBadRequest, "缺少账本记录 ID")
		return
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodGet, "/auth/user/trafficLedger/"+strconv.Itoa(id), nil)
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	a.writeUpstreamData(w, resp, false)
}

// ---- ICP domain whitelist ----

func (a *App) handleIcpDomainList(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodGet, "/auth/user/icpDomain/list", nil)
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	a.writeUpstreamData(w, resp, true)
}

func (a *App) handleIcpDomainChallenge(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	domain := strings.TrimSpace(pickString(body, "domain"))
	if domain == "" {
		writeErr(w, http.StatusBadRequest, "请输入域名")
		return
	}
	ctx, cancel := contextWithTimeout(25 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodPost, "/auth/user/icpDomain/challenge", map[string]any{"domain": domain})
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	a.writeUpstreamData(w, resp, false)
}

func (a *App) handleIcpDomainVerify(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	challengeID := strings.TrimSpace(pickString(body, "challengeId", "challenge_id"))
	if challengeID == "" {
		writeErr(w, http.StatusBadRequest, "缺少验证会话 ID")
		return
	}
	payload := map[string]any{"challengeId": challengeID}
	if pts, ok := body["points"].([]any); ok && len(pts) > 0 {
		clean := make([]map[string]any, 0, len(pts))
		for _, p := range pts {
			if m, ok := p.(map[string]any); ok {
				clean = append(clean, map[string]any{"x": toInt(m["x"]), "y": toInt(m["y"])})
			}
		}
		payload["points"] = clean
	} else {
		payload["offsetX"] = toInt(body["offsetX"])
	}
	ctx, cancel := contextWithTimeout(25 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodPost, "/auth/user/icpDomain/verify", payload)
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	a.logf("[ICP] 域名过白验证成功")
	a.writeUpstreamData(w, resp, false)
}

func (a *App) handleIcpDomainDelete(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	domain := strings.TrimSpace(pickString(body, "domain"))
	if domain == "" {
		writeErr(w, http.StatusBadRequest, "缺少域名")
		return
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodPost, "/auth/user/icpDomain/delete", map[string]any{"domain": domain})
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	a.logf("[ICP] 已删除白名单域名: %s", domain)
	a.writeUpstreamData(w, resp, false)
}

// ---- passkeys (list / rename / delete + direct proxies) ----

func (a *App) handlePasskeyList(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.passkeyClient(a.currentToken()).Do(ctx, http.MethodGet, "/auth/user/passkeys", nil)
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	a.writeUpstreamData(w, resp, true)
}

func (a *App) handlePasskeyRename(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	id := strings.TrimSpace(pickString(body, "id", "passkeyId"))
	name := strings.TrimSpace(pickString(body, "name"))
	if id == "" || name == "" {
		writeErr(w, http.StatusBadRequest, "缺少通行密钥 ID 或名称")
		return
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.passkeyClient(a.currentToken()).Do(ctx, http.MethodPatch, "/auth/user/passkeys/"+url.PathEscape(id), map[string]any{"name": name})
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	a.writeUpstreamData(w, resp, false)
}

func (a *App) handlePasskeyDelete(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	id := strings.TrimSpace(pickString(body, "id", "passkeyId"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, "缺少通行密钥 ID")
		return
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.passkeyClient(a.currentToken()).Do(ctx, http.MethodDelete, "/auth/user/passkeys/"+url.PathEscape(id), nil)
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	a.writeUpstreamData(w, resp, false)
}

// Direct WebAuthn proxy endpoints (the in-app UI uses the official handoff
// page instead, see handlePasskeyHandoff).
func (a *App) handlePasskeyRegisterOptions(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	var body map[string]any
	_ = readJSON(r, &body)
	name := strings.TrimSpace(pickString(body, "name"))
	if name == "" {
		name = "MeFrp-GR-Client"
	}
	source := strings.TrimSpace(pickString(body, "source"))
	if source == "" {
		source = "web"
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.passkeyClient(a.currentToken()).Do(ctx, http.MethodPost, "/auth/user/passkeys/register/options", map[string]any{"name": name, "source": source})
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	a.writeUpstreamData(w, resp, false)
}

func (a *App) handlePasskeyRegisterVerify(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.passkeyClient(a.currentToken()).Do(ctx, http.MethodPost, "/auth/user/passkeys/register/verify", body)
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	a.writeUpstreamData(w, resp, false)
}

func (a *App) handlePasskeyLoginOptions(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.passkeyClient("").Do(ctx, http.MethodPost, "/public/passkey/login/options", map[string]any{})
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	a.writeUpstreamData(w, resp, false)
}

func (a *App) handlePasskeyLoginVerify(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.passkeyClient("").Do(ctx, http.MethodPost, "/public/passkey/login/verify", body)
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	data := mefrp.DataMap(resp)
	token := pickString(data, "token", "accessToken")
	if token == "" {
		writeErr(w, http.StatusBadGateway, "通行密钥验证成功但上游未返回访问令牌")
		return
	}
	a.setToken(token)
	a.logf("[登录] 通行密钥登录成功: %s", pickString(data, "username"))
	go a.sampleTraffic()
	writeJSON(w, http.StatusOK, map[string]any{
		"code":    200,
		"message": orDefaultMsg(resp.Message, "通行密钥登录成功"),
		"token":   token,
		"data":    data,
	})
}

// ---- passkey handoff via official website ----
//
// WebAuthn requires a trusted https origin matching the RP ID (mefrp.com), so
// the desktop client delegates the ceremony to the official handoff page
// https://www.mefrp.com/client-passkey in the system browser. The page posts
// the outcome (token for login / status for register) to a temporary loopback
// listener bound to 127.0.0.1.

const (
	passkeyHandoffPage = "https://www.mefrp.com/client-passkey"
	passkeyFlowTTL     = 180 * time.Second
)

type passkeyFlow struct {
	id     string
	mode   string // login / register
	state  string
	name   string
	server *http.Server

	mu      sync.Mutex
	status  string // pending / ok / error / expired / cancelled
	message string
	result  map[string]any
	done    chan struct{}
	once    sync.Once
}

func (f *passkeyFlow) finish(status, message string, result map[string]any) {
	f.mu.Lock()
	if f.status == "pending" {
		f.status = status
		f.message = message
		f.result = result
	}
	f.mu.Unlock()
	f.once.Do(func() { close(f.done) })
	go func() {
		time.Sleep(1500 * time.Millisecond)
		if f.server != nil {
			_ = f.server.Close()
		}
	}()
}

func (f *passkeyFlow) snapshot() (string, string, string, map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	copied := map[string]any{}
	for k, v := range f.result {
		copied[k] = v
	}
	return f.status, f.mode, f.message, copied
}

func (f *passkeyFlow) statusValue() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.status
}

func (a *App) handlePasskeyHandoff(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	_ = readJSON(r, &body)
	mode := strings.ToLower(strings.TrimSpace(pickString(body, "mode")))
	if mode == "" {
		mode = "login"
	}
	if mode != "login" && mode != "register" {
		writeErr(w, http.StatusBadRequest, "不支持的模式（仅 login / register）")
		return
	}
	token := a.currentToken()
	if mode == "register" && token == "" {
		writeErr(w, http.StatusUnauthorized, "请先登录后再绑定通行密钥")
		return
	}
	if a.onOpenURL == nil {
		writeErr(w, http.StatusInternalServerError, "当前环境不支持打开浏览器")
		return
	}
	name := strings.TrimSpace(pickString(body, "name"))
	if name == "" {
		name = "MeFrp-GR-Client"
	}
	if runes := []rune(name); len(runes) > 64 {
		name = string(runes[:64])
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "创建本地回调服务失败: "+err.Error())
		return
	}
	flow := &passkeyFlow{
		id:     randomHex(12),
		mode:   mode,
		state:  randomHex(16),
		name:   name,
		status: "pending",
		done:   make(chan struct{}),
	}
	callback := "http://" + ln.Addr().String() + "/passkey/callback"
	mux := http.NewServeMux()
	mux.HandleFunc("/passkey/callback", flow.handleCallback(a))
	mux.HandleFunc("/passkey/result", flow.handleFragmentResult(a))
	flow.server = &http.Server{Handler: mux}
	go func() { _ = flow.server.Serve(ln) }()

	a.passkeyMu.Lock()
	a.passkeyFlows[flow.id] = flow
	a.passkeyMu.Unlock()

	go func() {
		timer := time.NewTimer(passkeyFlowTTL)
		defer timer.Stop()
		select {
		case <-flow.done:
		case <-timer.C:
			flow.finish("expired", "等待通行密钥操作超时，请重试", nil)
		}
	}()

	q := url.Values{}
	q.Set("mode", mode)
	q.Set("state", flow.state)
	q.Set("redirect", callback)
	q.Set("client", "MeFrp-GR-Client")
	if mode == "register" {
		q.Set("name", name)
	}
	target := passkeyHandoffPage + "?" + q.Encode()
	if mode == "register" {
		target += "#authToken=" + url.QueryEscape(token)
	}
	if err := a.onOpenURL(target); err != nil {
		flow.finish("error", "打开浏览器失败: "+err.Error(), nil)
		writeErr(w, http.StatusInternalServerError, "打开浏览器失败: "+err.Error())
		return
	}
	action := "登录"
	if mode == "register" {
		action = "绑定"
	}
	a.logf("[Passkey] 已打开浏览器通行密钥%s页面", action)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": flow.id, "mode": mode})
}

func (f *passkeyFlow) handleCallback(a *App) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			f.applyParams(a, r.PostForm)
			if f.statusValue() == "ok" {
				_, _ = io.WriteString(w, passkeyDoneHTML("操作成功，请返回 MeFrp-GR-Client 客户端并关闭此页面。"))
			} else {
				_, _ = io.WriteString(w, passkeyDoneHTML("操作未完成或已取消，请返回客户端重试。"))
			}
			return
		}
		params := r.URL.Query()
		if params.Get("state") != "" {
			f.applyParams(a, params)
			if f.statusValue() == "ok" {
				_, _ = io.WriteString(w, passkeyDoneHTML("操作成功，请返回 MeFrp-GR-Client 客户端并关闭此页面。"))
			} else {
				_, _ = io.WriteString(w, passkeyDoneHTML("操作未完成或已取消，请返回客户端重试。"))
			}
			return
		}
		// Fallback for fragment-based redirects: forward location.hash to /passkey/result.
		_, _ = io.WriteString(w, passkeyFragmentForwardHTML)
	}
}

func (f *passkeyFlow) handleFragmentResult(a *App) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		q, _ := url.ParseQuery(strings.TrimPrefix(strings.TrimSpace(string(raw)), "#"))
		f.applyParams(a, q)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}
}

func (f *passkeyFlow) applyParams(a *App, params url.Values) {
	if params.Get("state") == "" || params.Get("state") != f.state {
		return
	}
	if errMsg := strings.TrimSpace(params.Get("error")); errMsg != "" {
		msg := "已取消通行密钥操作"
		if errMsg == "cancelled" {
			msg = "已取消通行密钥操作"
		}
		f.finish("error", msg, nil)
		return
	}
	if strings.ToLower(params.Get("status")) != "ok" {
		f.finish("error", "通行密钥操作未完成", nil)
		return
	}
	if f.mode == "login" {
		token := strings.TrimSpace(params.Get("token"))
		if token == "" {
			f.finish("error", "上游未返回访问令牌", nil)
			return
		}
		a.setToken(token)
		a.logf("[登录] 通行密钥登录成功: %s", params.Get("username"))
		go a.sampleTraffic()
		f.finish("ok", "通行密钥登录成功", map[string]any{
			"username": params.Get("username"),
			"group":    params.Get("group"),
			"mode":     "login",
		})
		return
	}
	f.finish("ok", "通行密钥绑定成功", map[string]any{
		"name": params.Get("name"),
		"mode": "register",
	})
}

func (a *App) handlePasskeyHandoffStatus(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, "缺少会话 ID")
		return
	}
	a.passkeyMu.Lock()
	flow := a.passkeyFlows[id]
	a.passkeyMu.Unlock()
	if flow == nil {
		writeJSON(w, http.StatusOK, map[string]any{"status": "expired", "message": "会话不存在或已过期"})
		return
	}
	status, mode, msg, result := flow.snapshot()
	out := map[string]any{"id": id, "status": status, "mode": mode, "message": msg}
	for k, v := range result {
		out[k] = v
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *App) handlePasskeyHandoffCancel(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	_ = readJSON(r, &body)
	id := strings.TrimSpace(pickString(body, "id"))
	a.passkeyMu.Lock()
	flow := a.passkeyFlows[id]
	a.passkeyMu.Unlock()
	if flow != nil {
		flow.finish("cancelled", "已取消通行密钥操作", nil)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

const passkeyDoneHTMLTpl = `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ME Frp 通行密钥</title><style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f5f5f7;font-family:-apple-system,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;color:#1d1d1f}.card{background:#fff;border-radius:18px;padding:32px 36px;box-shadow:0 12px 40px rgba(0,0,0,.12);max-width:420px;text-align:center}h1{font-size:19px;margin:0 0 10px}p{font-size:14px;color:#6e6e73;line-height:1.6;margin:0}</style></head><body><div class="card"><h1>ME Frp 通行密钥</h1><p>%s</p></div></body></html>`

func passkeyDoneHTML(msg string) string {
	return fmt.Sprintf(passkeyDoneHTMLTpl, msg)
}

const passkeyFragmentForwardHTML = `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><title>ME Frp 通行密钥</title></head><body><p>正在完成通行密钥操作…</p><script>(function(){var p=new URLSearchParams(location.hash.replace(/^#/,""));var r=new URLSearchParams(location.search);r.forEach(function(v,k){if(!p.has(k))p.set(k,v)});fetch("/passkey/result",{method:"POST",body:p.toString()}).finally(function(){document.body.innerHTML="<p>操作已提交，请返回 MeFrp-GR-Client 客户端并关闭此页面。</p>";});})();</script></body></html>`

// ---- daemon / device management ----

func (a *App) handleDaemonList(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodGet, "/auth/daemon/list", nil)
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	a.writeUpstreamData(w, resp, true)
}

func (a *App) handleDaemonRegister(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	name := strings.TrimSpace(pickString(body, "name"))
	if name == "" {
		writeErr(w, http.StatusBadRequest, "请输入设备名称")
		return
	}
	if runes := []rune(name); len(runes) > 80 {
		name = string(runes[:80])
	}
	ctx, cancel := contextWithTimeout(25 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodPost, "/auth/daemon/register", map[string]any{"name": name})
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	a.logf("[设备] 已注册设备: %s", name)
	a.writeUpstreamData(w, resp, false)
}

func (a *App) handleDaemonChange(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	deviceID := strings.TrimSpace(pickString(body, "deviceId", "device_id", "id"))
	action := strings.ToLower(strings.TrimSpace(pickString(body, "action")))
	version := pickInt(body, "version")
	if deviceID == "" || action == "" {
		writeErr(w, http.StatusBadRequest, "缺少设备 ID 或操作类型")
		return
	}
	switch action {
	case "start", "stop", "restart", "revoke", "delete":
	default:
		writeErr(w, http.StatusBadRequest, "不支持的操作类型")
		return
	}
	payload := map[string]any{"deviceId": deviceID, "version": version, "action": action}
	if action == "start" || action == "stop" || action == "restart" {
		proxyID := pickInt(body, "proxyId", "proxy_id")
		if proxyID <= 0 {
			writeErr(w, http.StatusBadRequest, "该操作需要指定隧道 ID")
			return
		}
		payload["proxyId"] = proxyID
	} else if proxyID := pickInt(body, "proxyId", "proxy_id"); proxyID > 0 {
		payload["proxyId"] = proxyID
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodPost, "/auth/daemon/change", payload)
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	a.logf("[设备] 已对设备 %s 执行操作 %s", deviceID, action)
	a.writeUpstreamData(w, resp, false)
}

func (a *App) handleDaemonAudits(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, "缺少设备 ID")
		return
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodGet, "/auth/daemon/"+url.PathEscape(id)+"/audits", nil)
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	a.writeUpstreamData(w, resp, true)
}

// ---- tunnel access control ----

func (a *App) proxyIDFromBody(body map[string]any) (int, bool) {
	id := pickInt(body, "proxyId", "proxy_id", "id")
	return id, id > 0
}

func (a *App) handleTunnelAccessIPList(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	proxyID, ok := a.proxyIDFromBody(body)
	if !ok {
		writeErr(w, http.StatusBadRequest, "缺少隧道 ID")
		return
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodPost, "/auth/proxy/accessIP/list", map[string]any{"proxyId": proxyID})
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	a.writeUpstreamData(w, resp, true)
}

func (a *App) handleTunnelAccessIPAction(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	proxyID, ok := a.proxyIDFromBody(body)
	if !ok {
		writeErr(w, http.StatusBadRequest, "缺少隧道 ID")
		return
	}
	ip := strings.TrimSpace(pickString(body, "ip"))
	action := strings.ToLower(strings.TrimSpace(pickString(body, "action")))
	if ip == "" || (action != "add" && action != "remove") {
		writeErr(w, http.StatusBadRequest, "缺少 IP 或操作类型（add / remove）")
		return
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodPost, "/auth/proxy/accessIP/action", map[string]any{"proxyId": proxyID, "ip": ip, "action": action})
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	a.logf("[访问控制] 隧道 #%d %s 授权 IP %s", proxyID, action, ip)
	a.writeUpstreamData(w, resp, false)
}

func (a *App) handleTunnelAccessAuthCreate(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	proxyID, ok := a.proxyIDFromBody(body)
	if !ok {
		writeErr(w, http.StatusBadRequest, "缺少隧道 ID")
		return
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodPost, "/auth/proxy/accessAuth/create", map[string]any{"proxyId": proxyID})
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	a.writeUpstreamData(w, resp, false)
}

func (a *App) handleTunnelAccessAuthRevoke(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	proxyID, ok := a.proxyIDFromBody(body)
	if !ok {
		writeErr(w, http.StatusBadRequest, "缺少隧道 ID")
		return
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodPost, "/auth/proxy/accessAuth/revoke", map[string]any{"proxyId": proxyID})
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	a.writeUpstreamData(w, resp, false)
}

func (a *App) handleTunnelAccessQRInspect(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	code := strings.TrimSpace(pickString(body, "code"))
	if code == "" {
		writeErr(w, http.StatusBadRequest, "请输入扫码授权口令或链接")
		return
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodPost, "/auth/proxy/accessQR/inspect", map[string]any{"code": code})
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	a.writeUpstreamData(w, resp, false)
}

func (a *App) handleTunnelAccessQRApprove(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	code := strings.TrimSpace(pickString(body, "code"))
	action := strings.ToLower(strings.TrimSpace(pickString(body, "action")))
	if code == "" || (action != "approve" && action != "reject") {
		writeErr(w, http.StatusBadRequest, "缺少扫码授权口令或操作类型（approve / reject）")
		return
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodPost, "/auth/proxy/accessQR/approve", map[string]any{"code": code, "action": action})
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	a.logf("[访问控制] 扫码放行审批: %s", action)
	a.writeUpstreamData(w, resp, false)
}

// keep context import used in build tags/tests where needed
