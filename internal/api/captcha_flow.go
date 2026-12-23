package api

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const captchaFlowTTL = 180 * time.Second

// captchaFlow tracks one human-verification round. The in-app captcha window
// solves the challenge on www.mefrp.com and reports the resulting code back to
// a short-lived loopback listener; the main window polls /api/captcha/result
// and auto-fills / auto-submits without any manual copy-paste.
type captchaFlow struct {
	id     string
	server *http.Server
	mu     sync.Mutex
	state  string // pending / ok / expired / cancelled
	code   string
	done   chan struct{}
	once   sync.Once
}

func (f *captchaFlow) snapshot() (string, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.state, f.code
}

func (a *App) newCaptchaFlow() (*captchaFlow, string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, "", err
	}
	flow := &captchaFlow{id: randomHex(12), state: "pending", done: make(chan struct{})}
	mux := http.NewServeMux()
	mux.HandleFunc("/captcha/callback", func(w http.ResponseWriter, r *http.Request) {
		// The script runs on https://www.mefrp.com and may report with a
		// no-cors fetch (plus a navigation fallback).
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Private-Network", "true")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "*")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_ = r.ParseForm()
		fid := strings.TrimSpace(r.URL.Query().Get("flow"))
		if fid == "" {
			fid = strings.TrimSpace(r.FormValue("flow"))
		}
		token := strings.TrimSpace(r.URL.Query().Get("token"))
		if token == "" {
			token = strings.TrimSpace(r.FormValue("token"))
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if fid != flow.id || token == "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, captchaCallbackHTML("验证参数无效", "请返回客户端重新发起人机验证。"))
			return
		}
		a.finishCaptchaFlow(flow, "ok", token)
		_, _ = io.WriteString(w, captchaCallbackHTML("验证成功", "验证码已自动填入客户端，可以关闭此窗口。"))
	})
	flow.server = &http.Server{Handler: mux}
	go func() { _ = flow.server.Serve(ln) }()
	callbackURL := "http://" + ln.Addr().String() + "/captcha/callback?flow=" + url.QueryEscape(flow.id)

	a.captchaMu.Lock()
	a.captchaFlows[flow.id] = flow
	a.activeCaptchaID = flow.id
	a.captchaMu.Unlock()

	go func() {
		timer := time.NewTimer(captchaFlowTTL)
		defer timer.Stop()
		select {
		case <-flow.done:
		case <-timer.C:
			a.finishCaptchaFlow(flow, "expired", "")
		}
		// Keep the finished flow around briefly so a late poll can still read
		// the code, then release the listener and state.
		time.Sleep(3 * time.Minute)
		a.captchaMu.Lock()
		delete(a.captchaFlows, flow.id)
		if a.activeCaptchaID == flow.id {
			a.activeCaptchaID = ""
		}
		a.captchaMu.Unlock()
	}()
	return flow, callbackURL, nil
}

func (a *App) finishCaptchaFlow(flow *captchaFlow, state, code string) {
	if flow == nil {
		return
	}
	flow.mu.Lock()
	changed := false
	if flow.state == "pending" {
		flow.state = state
		flow.code = code
		changed = true
	}
	flow.mu.Unlock()
	if !changed {
		return
	}
	flow.once.Do(func() { close(flow.done) })
	if state == "ok" && a.onCaptchaCaptured != nil {
		go a.onCaptchaCaptured(flow.id, code)
	}
	go func() {
		time.Sleep(1500 * time.Millisecond)
		if flow.server != nil {
			_ = flow.server.Close()
		}
	}()
}

func (a *App) cancelPendingCaptchaFlows() {
	a.captchaMu.Lock()
	pending := make([]*captchaFlow, 0, len(a.captchaFlows))
	for _, f := range a.captchaFlows {
		if state, _ := f.snapshot(); state == "pending" {
			pending = append(pending, f)
		}
	}
	a.captchaMu.Unlock()
	for _, f := range pending {
		a.finishCaptchaFlow(f, "cancelled", "")
	}
}

// CancelActiveCaptchaFlow marks the current pending flow as cancelled (used
// when the user closes the captcha window manually).
func (a *App) CancelActiveCaptchaFlow() {
	a.captchaMu.Lock()
	flow := a.captchaFlows[a.activeCaptchaID]
	a.captchaMu.Unlock()
	if flow != nil {
		a.finishCaptchaFlow(flow, "cancelled", "")
	}
}

// CaptchaFlowPending reports whether the flow is still waiting for the code.
func (a *App) CaptchaFlowPending(id string) bool {
	a.captchaMu.Lock()
	flow := a.captchaFlows[id]
	a.captchaMu.Unlock()
	if flow == nil {
		return false
	}
	state, _ := flow.snapshot()
	return state == "pending"
}

func (a *App) handleCaptchaResult(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, "缺少验证会话 ID")
		return
	}
	a.captchaMu.Lock()
	flow := a.captchaFlows[id]
	a.captchaMu.Unlock()
	if flow == nil {
		writeJSON(w, http.StatusOK, map[string]any{"status": "expired"})
		return
	}
	state, code := flow.snapshot()
	out := map[string]any{"status": state}
	if state == "ok" {
		out["code"] = code
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *App) handleCaptchaCancel(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	_ = readJSON(r, &body)
	id := strings.TrimSpace(pickString(body, "id", "flowId"))
	if id != "" {
		a.captchaMu.Lock()
		flow := a.captchaFlows[id]
		a.captchaMu.Unlock()
		a.finishCaptchaFlow(flow, "cancelled", "")
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

const captchaCallbackHTMLTpl = `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ME Frp 人机验证</title><style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f5f5f7;font-family:-apple-system,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;color:#1d1d1f}.card{background:#fff;border-radius:18px;padding:28px 32px;box-shadow:0 12px 40px rgba(0,0,0,.12);max-width:360px;text-align:center}h1{font-size:18px;margin:0 0 8px}p{font-size:13px;color:#6e6e73;line-height:1.6;margin:0}</style></head><body><div class="card"><h1>%s</h1><p>%s</p></div></body></html>`

func captchaCallbackHTML(title, msg string) string {
	return fmt.Sprintf(captchaCallbackHTMLTpl, title, msg)
}
