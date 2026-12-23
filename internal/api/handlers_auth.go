package api

import (
	"encoding/base64"
	"encoding/json"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"mefrp-gr-client/internal/config"
	"mefrp-gr-client/internal/mefrp"
	"mefrp-gr-client/internal/store"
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
	username := strings.TrimSpace(pickString(body, "username"))
	email := strings.TrimSpace(pickString(body, "email"))
	password := pickString(body, "password")
	emailCode := pickString(body, "emailCode", "email_code")
	if username == "" && email == "" {
		writeErr(w, http.StatusBadRequest, "用户名或邮箱不能为空")
		return
	}
	payload := map[string]any{}
	if username != "" {
		payload["username"] = username
	}
	if email != "" {
		payload["email"] = email
	}
	if password != "" {
		payload["password"] = password
	}
	if emailCode != "" {
		payload["emailCode"] = emailCode
	}
	ctx, cancel := contextWithTimeout(15 * time.Second)
	defer cancel()
	resp, err := a.clientWith("").Do(ctx, http.MethodPost, "/public/iforgot", payload)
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
		// ME Frp 5.2x additions: enum realname state, exact byte balance and
		// VIP expiry (only present for VIP accounts).
		"realnameStatus": d["realnameStatus"],
		"trafficBytes":   d["trafficBytes"],
		"vipExpireTime":  d["vipExpireTime"],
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
	for _, k := range []string{"page", "pageSize", "startTime", "endTime", "category"} {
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
	out := map[string]any{"code": 200, "message": resp.Message, "data": decodeAny(resp.Data)}
	// ME Frp returns e.g. "签到成功，获得 10 GB 流量" or (VIP) "签到成功，获得 10 + 10 GB 流量";
	// parse the granted traffic so the UI can show the total gained.
	if gb, text, ok := parseSignGain(resp.Message); ok {
		out["gained_gb"] = gb
		out["gained_text"] = text
	}
	writeJSON(w, http.StatusOK, out)
}

// signGainRe matches traffic amounts in the upstream sign message, including
// additive forms like "10 + 10 GB".
var signGainRe = regexp.MustCompile(`(?i)(\d+(?:\.\d+)?)(?:\s*\+\s*(\d+(?:\.\d+)?))?\s*(TB|GB|MB|KB)`)

// parseSignGain extracts the total traffic granted by a sign-in from the
// upstream message. It returns the amount in GB and a display string such as
// "20 GB"; ok is false when the message has no recognisable amount.
func parseSignGain(message string) (gb float64, text string, ok bool) {
	for _, m := range signGainRe.FindAllStringSubmatch(message, -1) {
		mult := 1.0
		switch strings.ToUpper(m[3]) {
		case "TB":
			mult = 1024
		case "MB":
			mult = 1 / 1024.0
		case "KB":
			mult = 1 / (1024.0 * 1024.0)
		}
		if a, err := strconv.ParseFloat(m[1], 64); err == nil {
			gb += a * mult
			ok = true
		}
		if m[2] != "" {
			if b, err := strconv.ParseFloat(m[2], 64); err == nil {
				gb += b * mult
			}
		}
	}
	if !ok {
		return 0, "", false
	}
	if math.Abs(gb-math.Round(gb)) < 0.005 {
		return gb, strconv.FormatInt(int64(math.Round(gb)), 10) + " GB", true
	}
	return gb, strconv.FormatFloat(gb, 'f', 2, 64) + " GB", true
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
	if days > 90 {
		days = 90
	}

	// Preferred source: the official /auth/user/trafficStats endpoint added to
	// the public API (daily inbound/outbound/total usage, in bytes).
	if series, ok := a.fetchOfficialTrafficSeries(days); ok {
		writeJSON(w, http.StatusOK, map[string]any{
			"series": series,
			"source": "official-traffic-stats",
		})
		return
	}

	// Fallback for older servers / network failures: local sampler.
	var local []store.SeriesPoint
	if a.store != nil {
		local = a.store.TrafficSeries(days)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"series": local,
		"source": "local-sampler",
	})
}

func toAnySlice(v any) []any {
	if s, ok := v.([]any); ok {
		return s
	}
	return nil
}

// trafficDateLabel converts an API date "2006-01-02" into the compact "1/2"
// label used by the chart.
func trafficDateLabel(s string) string {
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return strconv.Itoa(int(t.Month())) + "/" + strconv.Itoa(t.Day())
	}
	return s
}

func bytesToMiB(bytes float64) float64 {
	if bytes <= 0 {
		return 0
	}
	return math.Round(bytes/1048576*1e6) / 1e6
}

// fetchOfficialTrafficSeries queries /auth/user/trafficStats and merges the
// result with local remaining-traffic samples (and a backward reconstruction
// from the current balance) so the dual-curve chart keeps working.
func (a *App) fetchOfficialTrafficSeries(days int) ([]store.SeriesPoint, bool) {
	token := a.currentToken()
	if token == "" {
		return nil, false
	}
	ctx, cancel := contextWithTimeout(15 * time.Second)
	defer cancel()
	c := a.clientWith(token)
	resp, err := c.Do(ctx, http.MethodPost, "/auth/user/trafficStats", map[string]any{
		"datePeriod": days,
		"period":     days,
	})
	if err != nil {
		a.logf("[流量] 官方流量统计获取失败，回退本地采样: %v", err)
		return nil, false
	}
	d := mefrp.DataMap(resp)
	datesRaw := toAnySlice(d["dates"])
	if len(datesRaw) == 0 {
		return nil, false
	}
	inRaw := toAnySlice(d["trafficIn"])
	outRaw := toAnySlice(d["trafficOut"])
	totalRaw := toAnySlice(d["totalTraffic"])
	if len(totalRaw) != len(datesRaw) {
		return nil, false
	}

	n := len(datesRaw)
	series := make([]store.SeriesPoint, n)
	usedMB := make([]float64, n)
	labels := make([]string, n)
	for i := 0; i < n; i++ {
		labels[i] = trafficDateLabel(toString(datesRaw[i]))
		var in, out float64
		if i < len(inRaw) {
			in = toFloat(inRaw[i])
		}
		if i < len(outRaw) {
			out = toFloat(outRaw[i])
		}
		used := toFloat(totalRaw[i])
		series[i] = store.SeriesPoint{
			Date: labels[i],
			Up:   bytesToMiB(in),
			Down: bytesToMiB(out),
			Used: bytesToMiB(used),
		}
		usedMB[i] = bytesToMiB(used)
	}

	// Local remaining-balance samples (MiB) keyed by chart label.
	localTotals := map[string]float64{}
	if a.store != nil {
		for _, p := range a.store.TrafficSeries(days) {
			if p.Total > 0 {
				localTotals[p.Date] = p.Total
			}
		}
	}
	// Current remaining balance (MiB) from /auth/user/info, used to reconstruct
	// historical remaining values when local samples are missing.
	remaining := 0.0
	if infoResp, err := c.Do(ctx, http.MethodGet, "/auth/user/info", nil); err == nil {
		remaining = toFloat(mefrp.DataMap(infoResp)["traffic"])
	}
	if remaining <= 0 {
		for _, p := range series {
			if lt := localTotals[p.Date]; lt > 0 {
				remaining = lt
			}
		}
	}
	for i := n - 1; i >= 0; i-- {
		if lt := localTotals[labels[i]]; lt > 0 {
			remaining = lt
		}
		series[i].Total = round2(remaining)
		// Walk back one day: end-of-day(i-1) = end-of-day(i) + usage(i).
		remaining += usedMB[i]
	}
	return series, true
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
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
//
// Each call starts a short-lived loopback listener; in window mode the injected
// watcher reports the solved code back to it, and the main window polls
// /api/captcha/result to auto-fill and auto-submit.
func (a *App) handleOpenCaptcha(w http.ResponseWriter, r *http.Request) {
	// Cancel any previous pending flow so stale pollers stop cleanly.
	a.cancelPendingCaptchaFlows()

	if a.onOpenCaptcha == nil && a.onOpenURL == nil {
		writeErr(w, http.StatusInternalServerError, "当前环境不支持打开验证页面")
		return
	}
	flow, callbackURL, err := a.newCaptchaFlow()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "创建本地回调服务失败: "+err.Error())
		return
	}
	if a.onOpenCaptcha != nil {
		if err := a.onOpenCaptcha(captchaPageURL); err == nil {
			if a.onCaptchaWatcher != nil {
				a.onCaptchaWatcher(flow.id, callbackURL)
			}
			a.logf("[验证码] 已打开应用内验证窗口")
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":          true,
				"mode":        "window",
				"flowId":      flow.id,
				"autoCapture": a.onCaptchaWatcher != nil,
			})
			return
		} else {
			a.logf("[验证码] 打开应用内验证窗口失败，回退到系统浏览器: %v", err)
		}
	}
	if a.onOpenURL == nil {
		a.finishCaptchaFlow(flow, "cancelled", "")
		writeErr(w, http.StatusInternalServerError, "当前环境不支持打开验证页面")
		return
	}
	if err := a.onOpenURL(captchaPageURL); err != nil {
		a.finishCaptchaFlow(flow, "cancelled", "")
		writeErr(w, http.StatusInternalServerError, "打开验证页面失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"mode":        "browser",
		"flowId":      flow.id,
		"autoCapture": false,
	})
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
