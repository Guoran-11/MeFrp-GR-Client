package main

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wailsapp/wails/v3/pkg/application"
)

func TestEmbeddedAssets(t *testing.T) {
	h := application.BundledAssetFileServer(assets)
	cases := []struct {
		path string
		want string // content-type prefix
	}{
		{"/", "text/html"},
		{"/index.html", "text/html"},
		{"/diagnostic.html", "text/html"},
		{"/vendor/bootstrap.min.css", "text/css"},
		{"/vendor/fontawesome.min.css", "text/css"},
		{"/vendor/marked.min.js", "javascript"},
		{"/vendor/dompurify.min.js", "javascript"},
		{"/vendor/prism/prism.min.js", "javascript"},
		{"/webfonts/fa-solid-900.woff2", "font/woff2"},
		{"/wails/runtime.js", "javascript"},
	}
	for _, c := range cases {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", c.path, nil)
		h.ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Errorf("%s -> HTTP %d: %s", c.path, rec.Code, rec.Body.String())
			continue
		}
		ct := rec.Header().Get("Content-Type")
		if !strings.Contains(ct, c.want) {
			t.Errorf("%s -> Content-Type %q, want it to contain %q", c.path, ct, c.want)
		}
		if rec.Body.Len() == 0 {
			t.Errorf("%s -> empty body", c.path)
		}
		t.Logf("%s -> %d %s (%d bytes)", c.path, rec.Code, ct, rec.Body.Len())
	}

	// index.html must be the V2 page and reference only local assets.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	body := rec.Body.String()
	for _, needle := range []string{"MeFrp-GR-Client", "/wails/runtime.js", "vendor/bootstrap.min.css", "loadSystemNotices", "openEditTunnelModal",
		"账号密码登录", "loginFormPassword", "handlePasswordLogin", "openCaptchaPage", "openSignModal", "/api/open_captcha"} {
		if !strings.Contains(body, needle) {
			t.Errorf("index.html missing %q", needle)
		}
	}
	for _, bad := range []string{"cdn.jsdelivr.net", "cdnjs.cloudflare.com", "unpkg.com", "fonts.googleapis.com", "fonts.gstatic.com",
		"lotterySection", "doLotteryBtn", "loadLotteryRemaining", "/api/lottery/"} {
		if strings.Contains(body, bad) {
			t.Errorf("index.html still references removed/forbidden %q", bad)
		}
	}
}
