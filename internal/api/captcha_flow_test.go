package api

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestCaptchaFlowAutoCapture(t *testing.T) {
	var openedURL, flowID, callbackURL string
	captured := make(chan string, 4)
	env := newTestEnv(t,
		WithOpenCaptcha(func(u string) error {
			openedURL = u
			return nil
		}),
		WithCaptchaWatcher(func(id, cb string) {
			flowID = id
			callbackURL = cb
		}),
		WithCaptchaCaptured(func(id, code string) {
			captured <- id + "|" + code
		}),
	)

	rec, out := doReq(t, env.app, http.MethodPost, "/open_captcha", map[string]any{})
	requireStatus(t, rec, 200)
	if out["ok"] != true || out["mode"] != "window" || out["autoCapture"] != true {
		t.Fatalf("open_captcha = %v", out)
	}
	if openedURL != captchaPageURL {
		t.Errorf("opened URL = %q", openedURL)
	}
	if flowID == "" || !strings.HasPrefix(callbackURL, "http://127.0.0.1:") || !strings.Contains(callbackURL, "flow="+flowID) {
		t.Fatalf("flowID=%q callbackURL=%q", flowID, callbackURL)
	}
	if out["flowId"] != flowID {
		t.Errorf("response flowId = %v, want %q", out["flowId"], flowID)
	}

	// Before the page reports the code the flow is pending.
	rec, out = doReq(t, env.app, http.MethodGet, "/captcha/result?id="+flowID, nil)
	requireStatus(t, rec, 200)
	if out["status"] != "pending" {
		t.Fatalf("initial result = %v", out)
	}

	// Simulate the injected watcher reporting the solved token.
	code := base64.StdEncoding.EncodeToString([]byte("captcha-tok||MeFrp-GR-Client"))
	resp, err := http.Get(callbackURL + "&token=" + url.QueryEscape(code))
	if err != nil {
		t.Fatalf("callback request: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "验证成功") {
		t.Fatalf("callback status=%d body=%s", resp.StatusCode, string(body))
	}
	if resp.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Errorf("callback CORS header missing: %v", resp.Header)
	}

	select {
	case got := <-captured:
		if got != flowID+"|"+code {
			t.Errorf("captured = %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("onCaptchaCaptured not invoked")
	}

	rec, out = doReq(t, env.app, http.MethodGet, "/captcha/result?id="+flowID, nil)
	requireStatus(t, rec, 200)
	if out["status"] != "ok" || out["code"] != code {
		t.Fatalf("result after callback = %v", out)
	}

	// Invalid flow / missing token are rejected.
	resp, err = http.Get(strings.Split(callbackURL, "?")[0] + "?flow=wrong&token=abc")
	if err != nil {
		t.Fatalf("bad callback request: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Errorf("bad flow callback status = %d, want 400", resp.StatusCode)
	}
	rec, _ = doReq(t, env.app, http.MethodGet, "/captcha/result", nil)
	requireStatus(t, rec, 400)
	rec, out = doReq(t, env.app, http.MethodGet, "/captcha/result?id=does-not-exist", nil)
	requireStatus(t, rec, 200)
	if out["status"] != "expired" {
		t.Errorf("unknown flow result = %v", out)
	}
}

func TestCaptchaFlowCancel(t *testing.T) {
	env := newTestEnv(t,
		WithOpenCaptcha(func(u string) error { return nil }),
		WithCaptchaWatcher(func(id, cb string) {}),
	)

	// Cancel via API.
	_, out := doReq(t, env.app, http.MethodPost, "/open_captcha", map[string]any{})
	id, _ := out["flowId"].(string)
	if id == "" {
		t.Fatalf("no flowId: %v", out)
	}
	rec, _ := doReq(t, env.app, http.MethodPost, "/captcha/cancel", map[string]any{"id": id})
	requireStatus(t, rec, 200)
	_, out = doReq(t, env.app, http.MethodGet, "/captcha/result?id="+id, nil)
	if out["status"] != "cancelled" {
		t.Errorf("cancelled flow result = %v", out)
	}

	// Opening a new flow cancels the previous pending one.
	_, out = doReq(t, env.app, http.MethodPost, "/open_captcha", map[string]any{})
	first, _ := out["flowId"].(string)
	_, out = doReq(t, env.app, http.MethodPost, "/open_captcha", map[string]any{})
	second, _ := out["flowId"].(string)
	if first == "" || second == "" || first == second {
		t.Fatalf("flow ids: %q %q", first, second)
	}
	_, out = doReq(t, env.app, http.MethodGet, "/captcha/result?id="+first, nil)
	if out["status"] != "cancelled" {
		t.Errorf("previous flow status = %v", out)
	}
	_, out = doReq(t, env.app, http.MethodGet, "/captcha/result?id="+second, nil)
	if out["status"] != "pending" {
		t.Errorf("new flow status = %v", out)
	}

	// CancelActiveCaptchaFlow (window closed by the user) cancels the active flow.
	env.app.CancelActiveCaptchaFlow()
	_, out = doReq(t, env.app, http.MethodGet, "/captcha/result?id="+second, nil)
	if out["status"] != "cancelled" {
		t.Errorf("active flow after window close = %v", out)
	}
	if env.app.CaptchaFlowPending(second) {
		t.Error("flow should no longer be pending")
	}
}

func TestOpenCaptchaWithoutWatcher(t *testing.T) {
	env := newTestEnv(t, WithOpenCaptcha(func(u string) error { return nil }))
	rec, out := doReq(t, env.app, http.MethodPost, "/open_captcha", map[string]any{})
	requireStatus(t, rec, 200)
	if out["ok"] != true || out["mode"] != "window" || out["autoCapture"] != false {
		t.Errorf("open_captcha without watcher = %v", out)
	}
	if id, _ := out["flowId"].(string); id == "" {
		t.Error("flowId missing")
	}
}
