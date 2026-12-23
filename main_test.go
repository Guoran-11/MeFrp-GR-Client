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
		{"/vendor/gr-map-data.js", "javascript"},
		{"/vendor/appicon.png", "image/png"},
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
		"账号密码登录", "loginFormPassword", "handlePasswordLogin", "openCaptchaPage", "openSignModal", "/api/open_captcha",
		"vendor/appicon.png", "sidebarToggleBtn", "grConfirm", "ucTrafficUsedLegend", "nodeCreateNodeLoad", "loginThemeToggle",
		"gr-titlebar", "winMinBtn", "winMaxBtn", "winCloseBtn", "/api/window/",
		"gr-native-select", "ucTrafficUnit", "wecomQrBtn", "qm.qq.com/q/Js2p1AK0Am", "docs.mefrp.com",
		"mefrp-tpca.yealqp.cn", "ME-Frp TPCA 项目", "grGroupLabel", "GR_GROUP_NAMES", "grOpenImageViewer",
		"https://www.mefrp.com/auth/register", "formatBandwidthLimit", "realnameStatus",
		"grRealnameInfo", "nodeCreateCertDeleteBtn", "官方流量统计接口",
		"openTrafficLedgerModal", "openIcpModal", "openPasskeyModal", "openDaemonModal",
		"openTunnelAccessModal", "loginFormPasskey", "handlePasskeyLogin", "gr-icp-canvas",
		"editAccessAuthEnabled", "tunnelAccessAuthBox", "/api/passkey/handoff", "/api/icp/challenge",
		"initExternalLinkGuard", "handleAnchor", "window.open = function",
		"gr-extra-style", "grDiagnoseBtn", "grOpenDiagnostics", "grDnsCheck", "grOpenMergeConfigModal",
		"grShowEasyStartup", "openRedeemAuthModal", "grSubmitRedeem", "grLoadAuditCategories",
		"auditLogCategory", "grForgotSendCode", "forgot_password/send_code", "forgot_password/reset",
		"grCheckPassword", "grAboutExtras", "grCheckAppUpdate", "grFrpcSwitchVersion", "grLoadFrpcAbout",
		"grHolidayHint", "grUcHolidayHint", "grLoadHolidays", "grTunnelPostRender", "grUpgradeSite",
		"/api/captcha/result", "grDecodeCaptchaToken", "grRunAutoCaptcha",
		"submitPasswordLogin", "自动打开人机验证窗口",
		"https://www.mefrp.com/auth/iforgot"} {
		if !strings.Contains(body, needle) {
			t.Errorf("index.html missing %q", needle)
		}
	}
	for _, bad := range []string{"cdn.jsdelivr.net", "cdnjs.cloudflare.com", "unpkg.com", "fonts.googleapis.com", "fonts.gstatic.com",
		"lotterySection", "doLotteryBtn", "loadLotteryRemaining", "/api/lottery/",
		"exportBatchImgBtn", "grBatchSelectAll", "gr-batch-check", "html2canvas", "批量导出图片",
		"console.mefrp.com/register", "faUsername", "https://www.mefrp.com/forgot'"} {
		if strings.Contains(body, bad) {
			t.Errorf("index.html still references removed/forbidden %q", bad)
		}
	}
}
