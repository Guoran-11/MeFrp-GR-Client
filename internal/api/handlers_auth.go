package api

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"mefrp-gr-client/internal/config"
	"mefrp-gr-client/internal/mefrp"
)

// decodeCaptcha extracts the captcha token from whatever the user pasted:
// the third-party captcha page outputs Base64("token||client"), but users may
// also paste the raw "token||client" text, a bare token, or a code with
// line breaks / URL-safe Base64 from copy-paste.
func decodeCaptcha(raw string) string {
	raw = strings.Join(strings.Fields(raw), "")
	if raw == "" {
		return ""
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		dec, err := enc.DecodeString(raw)
		if err != nil {
			continue
		}
		s := string(dec)
		if i := strings.Index(s, "||"); i > 0 {
			return s[:i]
		}
		if isPrintableToken(s) {
			return strings.TrimSpace(s)
		}
	}
	if i := strings.Index(raw, "||"); i > 0 {
		return raw[:i]
	}
	return raw
}

// isPrintableToken guards against treating arbitrary Base64 that happens to
// decode into binary garbage as a captcha token.
func isPrintableToken(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < 0x21 || r > 0x7e {
			return false
		}
	}
	return true
}

func (a *App) handleStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"app":       config.AppName,
		"version":   config.Version,
		"logged_in": a.currentToken() != "",
		"api":       "ME Frp 5.0",
	})
}

func (a *App) handleTokenLogin(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	token := strings.TrimSpace(pickString(body, "token", "accessToken"))
	if token == "" {
		writeErr(w, http.StatusBadRequest, "Token 不能为空")
		return
	}
	ctx, cancel := contextWithTimeout(15 * time.Second)
	defer cancel()
	c := a.clientWith(token)
	resp, err := c.Do(ctx, http.MethodGet, "/auth/user/info", nil)
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	a.setToken(token)
	a.logf("[登录] Token 登录成功")
	go a.sampleTraffic()
	writeJSON(w, http.StatusOK, map[string]any{
		"code":    200,
		"message": "Token 登录成功",
		"data":    decodeAny(resp.Data),
	})
}

func (a *App) handleLogin(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	username := pickString(body, "username", "email")
	password := pickString(body, "password")
	captcha := decodeCaptcha(pickString(body, "captchaToken", "captcha_token", "captcha"))
	if username == "" || password == "" {
		writeErr(w, http.StatusBadRequest, "用户名和密码不能为空")
		return
	}
	ctx, cancel := contextWithTimeout(15 * time.Second)
	defer cancel()
	c := a.clientWith("")
	resp, err := c.Do(ctx, http.MethodPost, "/public/login", map[string]any{
		"username":     username,
		"password":     password,
		"captchaToken": captcha,
	})
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	token := ""
	switch d := decodeAny(resp.Data).(type) {
	case map[string]any:
		token = pickString(d, "token", "accessToken")
	case string:
		token = d
	}
	if token == "" {
		writeErr(w, http.StatusBadGateway, "登录成功但上游未返回访问令牌")
		return
	}
	a.setToken(token)
	a.logf("[登录] 密码登录成功: %s", username)
	go a.sampleTraffic()
	writeJSON(w, http.StatusOK, map[string]any{
		"code":    200,
		"message": "登录成功",
		"token":   token,
		"data":    decodeAny(resp.Data),
	})
}

func (a *App) handleLogout(w http.ResponseWriter, r *http.Request) {
	a.clearToken()
	a.logf("[登录] 已退出登录")
	writeJSON(w, http.StatusOK, map[string]any{"message": "已退出登录"})
}

func (a *App) handleRegister(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	username := pickString(body, "username")
	email := pickString(body, "email")
	password := pickString(body, "password")
	emailCode := pickString(body, "emailCode", "email_code")
	if username == "" || email == "" || password == "" {
		writeErr(w, http.StatusBadRequest, "用户名、邮箱和密码不能为空")
		return
	}
	ctx, cancel := contextWithTimeout(15 * time.Second)
	defer cancel()
	resp, err := a.clientWith("").Do(ctx, http.MethodPost, "/public/register", map[string]any{
		"username":  username,
		"email":     email,
		"emailCode": emailCode,
		"password":  password,
	})
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": 200, "message": resp.Message, "data": decodeAny(resp.Data)})
}

func (a *App) handleSendRegisterEmail(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	email := pickString(body, "email")
	if email == "" {
		writeErr(w, http.StatusBadRequest, "邮箱不能为空")
		return
	}
	captcha := decodeCaptcha(pickString(body, "captchaToken", "captcha_token", "captcha"))
	ctx, cancel := contextWithTimeout(15 * time.Second)
	defer cancel()
	resp, err := a.clientWith("").Do(ctx, http.MethodPost, "/public/register/emailCode", map[string]any{
		"email":        email,
		"captchaToken": captcha,
	})
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": 200, "message": resp.Message, "data": decodeAny(resp.Data)})
}

func (a *App) handleForgotPassword(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	username := pickString(body, "username")
	if username == "" {
		writeErr(w, http.StatusBadRequest, "用户名不能为空")
		return
	}
	ctx, cancel := contextWithTimeout(15 * time.Second)
	defer cancel()
	resp, err := a.clientWith("").Do(ctx, http.MethodPost, "/public/iforgot", map[string]any{
		"username": username,
		"email":    pickString(body, "email"),
	})
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": 200, "message": resp.Message, "data": decodeAny(resp.Data)})
}

func (a *App) handleResetPassword(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	oldPwd := pickString(body, "old_password", "oldPassword")
	newPwd := pickString(body, "new_password", "newPassword")
	if oldPwd == "" || newPwd == "" {
		writeErr(w, http.StatusBadRequest, "旧密码和新密码不能为空")
		return
	}
	ctx, cancel := contextWithTimeout(15 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodPost, "/auth/user/passwordReset", map[string]any{
		"oldPassword": oldPwd,
		"newPassword": newPwd,
	})
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": 200, "message": resp.Message, "data": decodeAny(resp.Data)})
}

func (a *App) handleRefreshToken(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	// V1 called the token-reset endpoint here, which actually invalidated the
	// user's access key. ME Frp 5.0 tokens do not need refreshing.
	writeJSON(w, http.StatusOK, map[string]any{
		"code":    200,
		"message": "ME Frp 5.0 的访问令牌长期有效，无需刷新",
	})
}

func (a *App) handleMagicLink(w http.ResponseWriter, r *http.Request) {
	writeErr(w, http.StatusBadRequest, "ME Frp 5.0 暂未开放 Magic Link 接口，请使用 Token 登录")
}

func (a *App) handleUserInfo(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	ctx, cancel := contextWithTimeout(15 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodGet, "/auth/user/info", nil)
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	d := mefrp.DataMap(resp)
	writeJSON(w, http.StatusOK, map[string]any{
		"userId":      d["userId"],
		"username":    d["username"],
		"email":       d["email"],
		"userGroup":   d["friendlyGroup"],
		"traffic":     d["traffic"],
		"tunnelCount": d["usedProxies"],
		"maxTunnels":  d["maxProxies"],
		"signedToday": d["todaySigned"],
		"isRealname":  d["isRealname"],
		"group":       d["group"],
		"inBound":     d["inBound"],
		"outBound":    d["outBound"],
		"regTime":     d["regTime"],
		"status":      d["status"],
	})
}

func (a *App) handleUserFrpToken(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	ctx, cancel := contextWithTimeout(15 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodGet, "/auth/user/frpToken", nil)
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	token := ""
	switch d := decodeAny(resp.Data).(type) {
	case map[string]any:
		token = pickString(d, "token", "frpToken")
	case string:
		token = d
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"code":    200,
		"message": resp.Message,
		"token":   token,
		"data":    map[string]any{"token": token},
	})
}

func (a *App) handleUserGroups(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	ctx, cancel := contextWithTimeout(15 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodGet, "/auth/user/groups", nil)
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": 200, "message": resp.Message, "data": decodeAny(resp.Data)})
}

func (a *App) handleUserTokenReset(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	var body map[string]any
	_ = readJSON(r, &body)
	captcha := decodeCaptcha(pickString(body, "captchaToken", "captcha_token", "captcha"))
	if captcha == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请先完成人机验证", "need_captcha": true})
		return
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodPost, "/auth/user/tokenReset", map[string]any{"captchaToken": captcha})
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	newToken := ""
	switch d := decodeAny(resp.Data).(type) {
	case map[string]any:
		newToken = pickString(d, "newToken", "token", "accessKey")
	case string:
		newToken = d
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"code":     200,
		"message":  resp.Message,
		"newToken": newToken,
		"data":     decodeAny(resp.Data),
	})
}

func (a *App) handleOperationLogList(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	q := url.Values{}
	for _, k := range []string{"page", "pageSize", "startTime", "endTime"} {
		if v := r.URL.Query().Get(k); v != "" {
			q.Set(k, v)
		}
	}
	if q.Get("page") == "" {
		q.Set("page", "1")
	}
	if q.Get("pageSize") == "" {
		q.Set("pageSize", "20")
	}
	ctx, cancel := contextWithTimeout(15 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodGet, "/auth/operationLog/list?"+q.Encode(), nil)
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	// Frontend expects the inner data object directly: {data:[...], total, page, ...}
	d := decodeAny(resp.Data)
	if m, ok := d.(map[string]any); ok {
		writeJSON(w, http.StatusOK, m)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": []any{}, "total": 0, "page": 1, "pageSize": 20, "totalPages": 1})
}

func (a *App) handleOperationLogStats(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	ctx, cancel := contextWithTimeout(15 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodGet, "/auth/operationLog/stats", nil)
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	d := decodeAny(resp.Data)
	if m, ok := d.(map[string]any); ok {
		writeJSON(w, http.StatusOK, m)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"todayCount": 0, "weekCount": 0, "monthCount": 0, "totalCount": 0})
}

func (a *App) handleSign(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	var body map[string]any
	_ = readJSON(r, &body)
	captcha := decodeCaptcha(pickString(body, "captcha_token", "captchaToken", "captcha"))
	if captcha == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error":        "请先获取验证码",
			"message":      "点击“打开验证码”完成人机验证后，将验证码粘贴到输入框",
			"need_captcha": true,
		})
		return
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodPost, "/auth/user/sign", map[string]any{"captchaToken": captcha})
	if err != nil {
		var me *mefrp.Error
		if asError(err, &me) {
			if me.Code == 403 && strings.Contains(me.Message, "已签到") {
				writeJSON(w, http.StatusOK, map[string]any{"already_signed": true, "message": "今日已签到"})
				return
			}
			if me.Code == 400 || me.Code == 403 {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": me.Message, "need_captcha": true})
				return
			}
		}
		a.upstreamErr(w, err)
		return
	}
	a.logf("[签到] 签到成功: %s", resp.Message)
	go a.sampleTraffic()
	writeJSON(w, http.StatusOK, map[string]any{"code": 200, "message": resp.Message, "data": decodeAny(resp.Data)})
}

func (a *App) handleStoreProducts(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := contextWithTimeout(15 * time.Second)
	defer cancel()
	resp, err := a.clientWith("").Do(ctx, http.MethodGet, "/public/store/products", nil)
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": 200, "data": decodeAny(resp.Data), "message": resp.Message})
}

func (a *App) handleStatistics(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := contextWithTimeout(15 * time.Second)
	defer cancel()
	resp, err := a.clientWith("").Do(ctx, http.MethodGet, "/public/statistics", nil)
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": 200, "data": decodeAny(resp.Data), "message": resp.Message})
}

func (a *App) handleSystemStatus(w http.ResponseWriter, r *http.Request) {
	// The live v5 endpoint rejects requests without a token (401) even though
	// the API doc marks it public, so skip it entirely when logged out.
	if a.currentToken() == "" {
		writeJSON(w, http.StatusOK, map[string]any{
			"code":    200,
			"status":  -1,
			"remark":  "登录后可见",
			"data":    map[string]any{"status": -1, "remark": "登录后可见"},
			"message": "未登录",
		})
		return
	}
	ctx, cancel := contextWithTimeout(15 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodGet, "/auth/system/status", nil)
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	d := mefrp.DataMap(resp)
	writeJSON(w, http.StatusOK, map[string]any{
		"code":    200,
		"status":  toInt(d["status"]),
		"remark":  toString(d["remark"]),
		"data":    d,
		"message": resp.Message,
	})
}

func noticeText(raw json.RawMessage) string {
	v := decodeAny(raw)
	switch t := v.(type) {
	case string:
		return t
	case map[string]any:
		return pickString(t, "content", "notice", "message", "text", "data")
	default:
		return ""
	}
}

func (a *App) handleSystemAnnouncement(w http.ResponseWriter, r *http.Request) {
	// The live server requires a user token for /auth/notice and
	// /auth/popupNotice (anonymous calls get 401), so while logged out just
	// report "no announcements" instead of triggering an auth error.
	if a.currentToken() == "" {
		writeJSON(w, http.StatusOK, map[string]any{
			"code":    200,
			"notice":  "",
			"popup":   "",
			"message": "未登录",
		})
		return
	}
	ctx, cancel := contextWithTimeout(15 * time.Second)
	defer cancel()
	c := a.client()
	notice, popup := "", ""
	if resp, err := c.Do(ctx, http.MethodGet, "/auth/notice", nil); err == nil {
		notice = noticeText(resp.Data)
	} else {
		a.logf("[公告] 获取系统公告失败: %v", err)
	}
	if resp, err := c.Do(ctx, http.MethodGet, "/auth/popupNotice", nil); err == nil {
		popup = noticeText(resp.Data)
	} else {
		a.logf("[公告] 获取重要公告失败: %v", err)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"code":    200,
		"notice":  notice,
		"popup":   popup,
		"message": "获取公告成功",
	})
}

func (a *App) handleTrafficHistory(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	days, _ := strconv.Atoi(r.URL.Query().Get("days"))
	if days <= 0 {
		days = 7
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"series": a.store.TrafficSeries(days),
		"source": "local-sampler",
	})
}

func (a *App) handleConsoleLog(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	a.logMu.Lock()
	logs := strings.Join(a.logs, "\n")
	total := len(a.logs)
	a.logMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"logs": logs, "total": total})
}

func (a *App) handleOpenExternal(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	u := strings.TrimSpace(pickString(body, "url"))
	if !isHTTPURL(u) {
		writeErr(w, http.StatusBadRequest, "非法的 URL 协议（仅允许 http/https）")
		return
	}
	if a.onOpenURL == nil {
		writeErr(w, http.StatusInternalServerError, "当前环境不支持打开外部链接")
		return
	}
	if err := a.onOpenURL(u); err != nil {
		writeErr(w, http.StatusInternalServerError, "打开失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// captchaPageURL is the official ME Frp third-party captcha page. The client
// codename is only shown on the page ("请求来源客户端").
const captchaPageURL = "https://www.mefrp.com/3rdparty/captcha?client=MeFrp-GR-Client"

// handleOpenCaptcha opens the official captcha page in an in-app window when
// available (so the user does not leave the client), falling back to the
// system browser. The URL is fixed on the server side.
func (a *App) handleOpenCaptcha(w http.ResponseWriter, r *http.Request) {
	if a.onOpenCaptcha != nil {
		if err := a.onOpenCaptcha(captchaPageURL); err == nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "mode": "window", "url": captchaPageURL})
			return
		} else {
			a.logf("[验证码] 打开应用内验证窗口失败，回退到系统浏览器: %v", err)
		}
	}
	if a.onOpenURL == nil {
		writeErr(w, http.StatusInternalServerError, "当前环境不支持打开验证页面")
		return
	}
	if err := a.onOpenURL(captchaPageURL); err != nil {
		writeErr(w, http.StatusInternalServerError, "打开验证页面失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "mode": "browser", "url": captchaPageURL})
}

func (a *App) handleShutdown(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "程序正在关闭..."})
	go func() {
		time.Sleep(300 * time.Millisecond)
		if a.onQuit != nil {
			a.onQuit()
		}
	}()
}

// helper to keep json import used in this file (raw payloads).
var _ = json.RawMessage(nil)
