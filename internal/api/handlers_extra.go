package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"mefrp-gr-client/internal/config"
	"mefrp-gr-client/internal/frpc"
	"mefrp-gr-client/internal/mefrp"
)

// ---- legacy site tunnel upgrade ----

func (a *App) handleUpgradeSite(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ids := parseProxyIDList(body)
	if len(ids) != 2 || ids[0] == ids[1] {
		writeErr(w, http.StatusBadRequest, "升级旧版建站隧道需要同时传入恰好 2 个隧道 ID（HTTPS 与 HTTP 跳转）")
		return
	}
	ctx, cancel := contextWithTimeout(30 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodPost, "/auth/proxy/upgradeSite", map[string]any{"proxyIds": ids})
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	a.logf("[隧道] 已升级旧版建站隧道: #%d + #%d", ids[0], ids[1])
	writeJSON(w, http.StatusOK, map[string]any{
		"code":    200,
		"message": orDefaultMsg(resp.Message, "升级成功"),
		"data":    decodeAny(resp.Data),
	})
}

// ---- DNS pre-check ----

func (a *App) handleProxyDnsCheck(w http.ResponseWriter, r *http.Request) {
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
	ctx, cancel := contextWithTimeout(30 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodPost, "/auth/node/proxyDnsCheck", map[string]any{"proxyId": proxyID})
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	a.writeUpstreamData(w, resp, false)
}

// ---- batch tunnel diagnostics ----

type diagIssue struct {
	Level   string `json:"level"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

type diagTunnel struct {
	ProxyID    int          `json:"proxyId"`
	ProxyName  string       `json:"proxyName"`
	ProxyType  string       `json:"proxyType"`
	NodeID     int          `json:"nodeId"`
	NodeName   string       `json:"nodeName"`
	IsOnline   bool         `json:"isOnline"`
	IsDisabled bool         `json:"isDisabled"`
	IsBanned   bool         `json:"isBanned"`
	BanReason  string       `json:"banReason,omitempty"`
	Issues     []diagIssue  `json:"issues"`
	DNSResults []any        `json:"dnsResults,omitempty"`
	DNSError   string       `json:"dnsError,omitempty"`
	Domain     string       `json:"domain,omitempty"`
	LegacyPair *diagPairRef `json:"legacyPair,omitempty"`
}

type diagPairRef struct {
	Domain  string `json:"domain"`
	HTTPSID int    `json:"httpsId"`
	HTTPID  int    `json:"httpId"`
}

type diagPair struct {
	NodeID    int    `json:"nodeId"`
	NodeName  string `json:"nodeName"`
	Domain    string `json:"domain"`
	HTTPSID   int    `json:"httpsId"`
	HTTPSName string `json:"httpsName"`
	HTTPID    int    `json:"httpId"`
	HTTPName  string `json:"httpName"`
}

type nodeDiagInfo struct {
	name        string
	known       bool
	online      bool
	loadPercent int
	saturated   bool
}

// proxyDomains extracts the bound domains of a tunnel from the various shapes
// the API uses (JSON array string, comma/space separated text).
func proxyDomains(p map[string]any) []string {
	raw := strings.TrimSpace(toString(p["domain"]))
	if raw == "" {
		return nil
	}
	var out []string
	add := func(s string) {
		s = strings.Trim(strings.ToLower(strings.TrimSpace(s)), "[]\"' ")
		if s == "" {
			return
		}
		for _, x := range out {
			if x == s {
				return
			}
		}
		out = append(out, s)
	}
	if strings.HasPrefix(raw, "[") {
		var arr []any
		if json.Unmarshal([]byte(raw), &arr) == nil {
			for _, v := range arr {
				add(toString(v))
			}
			return out
		}
	}
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '，' || r == '；' || r == ' ' || r == '\n' || r == '\t'
	}) {
		add(part)
	}
	return out
}

// detectLegacyPairs finds old-style site tunnels: one HTTPS tunnel plus one
// HTTP redirect tunnel on the same node and domain. Such pairs can be merged
// into a single auto-HTTPS tunnel via /auth/proxy/upgradeSite.
func detectLegacyPairs(proxies []map[string]any) []diagPair {
	type bucket struct {
		https []map[string]any
		http  []map[string]any
	}
	groups := map[string]*bucket{}
	for _, p := range proxies {
		t := strings.ToLower(strings.TrimSpace(toString(p["proxyType"])))
		if t != "http" && t != "https" {
			continue
		}
		if t == "https" && toBool(p["autoHTTPS"]) {
			continue
		}
		nodeID := toInt(p["nodeId"])
		for _, d := range proxyDomains(p) {
			key := strconv.Itoa(nodeID) + "|" + d
			b := groups[key]
			if b == nil {
				b = &bucket{}
				groups[key] = b
			}
			if t == "https" {
				b.https = append(b.https, p)
			} else {
				b.http = append(b.http, p)
			}
		}
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	pairs := make([]diagPair, 0)
	for _, k := range keys {
		b := groups[k]
		if len(b.https) != 1 || len(b.http) != 1 {
			continue
		}
		httpsP, httpP := b.https[0], b.http[0]
		domain := k[strings.Index(k, "|")+1:]
		pairs = append(pairs, diagPair{
			NodeID:    toInt(httpsP["nodeId"]),
			Domain:    domain,
			HTTPSID:   toInt(httpsP["proxyId"]),
			HTTPSName: toString(httpsP["proxyName"]),
			HTTPID:    toInt(httpP["proxyId"]),
			HTTPName:  toString(httpP["proxyName"]),
		})
	}
	sort.SliceStable(pairs, func(i, j int) bool {
		if pairs[i].NodeID != pairs[j].NodeID {
			return pairs[i].NodeID < pairs[j].NodeID
		}
		return pairs[i].Domain < pairs[j].Domain
	})
	return pairs
}

func (a *App) handleTunnelDiagnostics(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	ctx, cancel := contextWithTimeout(60 * time.Second)
	defer cancel()
	c := a.client()
	proxies, _, err := a.fetchProxyList(ctx, c)
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	if proxies == nil {
		proxies = []map[string]any{}
	}
	mergedNodes, _ := a.fetchNodesMerged(ctx, c)
	nodeMap := map[int]nodeDiagInfo{}
	for _, n := range mergedNodes {
		id := toInt(n["nodeId"])
		info := nodeDiagInfo{name: toString(n["name"])}
		if v, has := n["isOnline"]; has && v != nil {
			info.known = true
			info.online = toBool(v)
		} else if v, has := n["status"]; has && v != nil {
			info.known = true
			info.online = toInt(v) == 1
		}
		if v, ok := n["loadPercent"]; ok && v != nil {
			info.loadPercent = toInt(v)
		}
		if ld, ok := n["loadDetails"].(map[string]any); ok {
			info.saturated = toBool(ld["saturated"])
		}
		if strings.EqualFold(toString(n["loadStatus"]), "saturated") {
			info.saturated = true
		}
		nodeMap[id] = info
	}

	pairs := detectLegacyPairs(proxies)
	pairByHTTPS := map[int]diagPair{}
	pairByHTTP := map[int]diagPair{}
	for _, p := range pairs {
		pairByHTTPS[p.HTTPSID] = p
		pairByHTTP[p.HTTPID] = p
	}

	doDNS := false
	switch strings.ToLower(strings.TrimSpace(r.URL.Query().Get("dns"))) {
	case "1", "true", "yes", "on":
		doDNS = true
	}
	const maxDNSChecks = 8
	dnsChecked := 0

	tunnels := make([]diagTunnel, 0, len(proxies))
	issueCount := 0
	onlineCount, disabledCount, bannedCount := 0, 0, 0
	for _, p := range proxies {
		t := strings.ToLower(strings.TrimSpace(toString(p["proxyType"])))
		nodeID := toInt(p["nodeId"])
		ni := nodeMap[nodeID]
		if ni.name == "" {
			ni.name = fmt.Sprintf("节点 %d", nodeID)
		}
		dt := diagTunnel{
			ProxyID:    toInt(p["proxyId"]),
			ProxyName:  toString(p["proxyName"]),
			ProxyType:  t,
			NodeID:     nodeID,
			NodeName:   ni.name,
			IsOnline:   toBool(p["isOnline"]),
			IsDisabled: toBool(p["isDisabled"]),
			IsBanned:   toBool(p["isBanned"]),
			BanReason:  toString(p["banReason"]),
			Issues:     []diagIssue{},
		}
		if dt.IsOnline {
			onlineCount++
		}
		if dt.IsDisabled {
			disabledCount++
		}
		if dt.IsBanned {
			bannedCount++
		}
		domains := proxyDomains(p)
		if len(domains) > 0 {
			dt.Domain = strings.Join(domains, ", ")
		}
		if pair, ok := pairByHTTPS[dt.ProxyID]; ok {
			dt.LegacyPair = &diagPairRef{Domain: pair.Domain, HTTPSID: pair.HTTPSID, HTTPID: pair.HTTPID}
		} else if pair, ok := pairByHTTP[dt.ProxyID]; ok {
			dt.LegacyPair = &diagPairRef{Domain: pair.Domain, HTTPSID: pair.HTTPSID, HTTPID: pair.HTTPID}
		}

		addIssue := func(level, code, msg string) {
			dt.Issues = append(dt.Issues, diagIssue{Level: level, Code: code, Message: msg})
			if level == "warn" || level == "error" {
				issueCount++
			}
		}
		if dt.IsBanned {
			msg := "隧道已被封禁"
			if dt.BanReason != "" {
				msg += "：" + dt.BanReason
			}
			addIssue("error", "banned", msg)
		}
		if dt.IsDisabled {
			addIssue("warn", "disabled", "隧道已禁用，启动客户端时不会生效")
		}
		if !ni.known {
			addIssue("warn", "node_unknown", "未获取到该节点的状态信息")
		} else if !ni.online {
			addIssue("error", "node_offline", "所在节点当前离线，隧道无法启动")
		} else if ni.saturated || ni.loadPercent >= 90 {
			addIssue("warn", "node_load", fmt.Sprintf("节点负载较高（%d%%），可能出现延迟或断流", ni.loadPercent))
		}
		if (t == "http" || t == "https") && len(domains) == 0 {
			addIssue("error", "no_domain", "建站隧道未绑定域名")
		}
		if !dt.IsOnline && !dt.IsDisabled && !dt.IsBanned {
			addIssue("info", "offline", "隧道当前离线（未启动客户端）")
		}
		if doDNS && (t == "http" || t == "https") && len(domains) > 0 && dnsChecked < maxDNSChecks {
			dnsChecked++
			resp, err := c.Do(ctx, http.MethodPost, "/auth/node/proxyDnsCheck", map[string]any{"proxyId": dt.ProxyID})
			if err != nil {
				dt.DNSError = err.Error()
			} else {
				d := mefrp.DataMap(resp)
				if list, ok := d["results"].([]any); ok {
					dt.DNSResults = list
				} else {
					dt.DNSResults = []any{}
				}
			}
		}
		tunnels = append(tunnels, dt)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"generatedAt": time.Now().Format(time.RFC3339),
		"summary": map[string]any{
			"total":        len(tunnels),
			"online":       onlineCount,
			"disabled":     disabledCount,
			"banned":       bannedCount,
			"issues":       issueCount,
			"upgradePairs": len(pairs),
			"dnsChecked":   dnsChecked,
		},
		"legacyPairs": pairs,
		"tunnels":     tunnels,
	})
}

// ---- forgot account (email code + reset) ----

func (a *App) handleForgotEmailCode(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	email := strings.TrimSpace(pickString(body, "email"))
	if email == "" || !strings.Contains(email, "@") {
		writeErr(w, http.StatusBadRequest, "请输入有效的邮箱地址")
		return
	}
	captcha := decodeCaptcha(pickString(body, "captchaToken", "captcha_token", "captcha"))
	if captcha == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error":        "请先完成人机验证",
			"message":      "点击“打开验证页面”完成人机验证后，将验证码粘贴到输入框",
			"need_captcha": true,
		})
		return
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.clientWith("").Do(ctx, http.MethodPost, "/public/iforgot/emailCode", map[string]any{
		"email":        email,
		"captchaToken": captcha,
	})
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	a.logf("[找回账户] 已向 %s 发送邮箱验证码", email)
	writeJSON(w, http.StatusOK, map[string]any{
		"code":    200,
		"message": orDefaultMsg(resp.Message, "验证码已发送, 请检查邮箱"),
		"data":    decodeAny(resp.Data),
	})
}

func (a *App) handleForgotReset(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	email := strings.TrimSpace(pickString(body, "email"))
	code := strings.TrimSpace(pickString(body, "emailCode", "email_code"))
	password := pickString(body, "password")
	if email == "" || !strings.Contains(email, "@") {
		writeErr(w, http.StatusBadRequest, "请输入有效的邮箱地址")
		return
	}
	if code == "" {
		writeErr(w, http.StatusBadRequest, "请输入邮箱验证码")
		return
	}
	if len(password) < 8 || len(password) > 72 {
		writeErr(w, http.StatusBadRequest, "密码长度需为 8-72 位")
		return
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.clientWith("").Do(ctx, http.MethodPost, "/public/iforgot", map[string]any{
		"email":     email,
		"password":  password,
		"emailCode": code,
	})
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	a.logf("[找回账户] 已重置账户密码: %s", email)
	writeJSON(w, http.StatusOK, map[string]any{
		"code":    200,
		"message": orDefaultMsg(resp.Message, "密码重置成功"),
		"data":    decodeAny(resp.Data),
	})
}

// ---- redeem tunnel access auth (public endpoint) ----

func (a *App) handleAccessRedeem(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	code := strings.TrimSpace(pickString(body, "auth", "code", "credential"))
	if code == "" {
		writeErr(w, http.StatusBadRequest, "请输入访问授权凭据")
		return
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.clientWith("").Do(ctx, http.MethodPost, "/public/accessAuth/redeem", map[string]any{"auth": code})
	if err != nil {
		var me *mefrp.Error
		if asError(err, &me) && me.Kind == mefrp.KindUnauthorized {
			// This public endpoint answers HTTP 401 for invalid/expired
			// credentials; do not treat it as an expired login session.
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error": orDefaultMsg(me.Message, "授权凭据无效、已过期或已使用，请联系隧道所有者重新生成"),
				"code":  401,
			})
			return
		}
		a.upstreamErr(w, err)
		return
	}
	a.logf("[访问控制] 已兑换一次性访问授权")
	a.writeUpstreamData(w, resp, false)
}

// ---- multiple tunnel config ----

func (a *App) handleTunnelConfigMultiple(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ids := parseProxyIDList(body)
	if len(ids) == 0 {
		writeErr(w, http.StatusBadRequest, "请至少选择一条隧道")
		return
	}
	format := strings.ToLower(strings.TrimSpace(pickString(body, "format")))
	if format == "" {
		format = "toml"
	}
	if format != "toml" {
		writeErr(w, http.StatusBadRequest, "官方合并配置接口当前仅支持 TOML 格式")
		return
	}
	ctx, cancel := contextWithTimeout(45 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodPost, "/auth/proxy/config/multiple", map[string]any{
		"proxyIds": ids,
		"format":   format,
	})
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	a.writeUpstreamData(w, resp, false)
}

// ---- official quick start config (easyStartup) ----

func (a *App) handleEasyStartup(w http.ResponseWriter, r *http.Request) {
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
	// easyStartup authenticates with the user's frpToken (the launch token
	// used by the official quick-start flow), not the web session token.
	tokResp, err := a.client().Do(ctx, http.MethodGet, "/auth/user/frpToken", nil)
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	frpToken := ""
	switch d := decodeAny(tokResp.Data).(type) {
	case map[string]any:
		frpToken = pickString(d, "token", "frpToken")
	case string:
		frpToken = d
	}
	if frpToken == "" {
		writeErr(w, http.StatusBadGateway, "上游未返回启动令牌")
		return
	}
	resp, err := a.clientWith(frpToken).Do(ctx, http.MethodPost, "/auth/easyStartup", map[string]any{"proxyId": proxyID})
	if err != nil {
		var me *mefrp.Error
		if asError(err, &me) {
			// The official server restricts this endpoint to the official
			// client (>= 0.65.0) and answers 400/401 for others. Never clear
			// the web session token because of this call.
			msg := orDefaultMsg(me.Message, "官方快捷启动接口暂不可用")
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error":      msg,
				"message":    msg,
				"code":       me.Code,
				"restricted": me.Kind == mefrp.KindUnauthorized,
			})
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.logf("[隧道] 已获取快捷启动配置 #%d", proxyID)
	a.writeUpstreamData(w, resp, false)
}

// ---- operation log categories ----

func (a *App) handleOperationLogCategories(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodGet, "/auth/operationLog/categories", nil)
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	a.writeUpstreamData(w, resp, true)
}

// ---- public metadata: holiday ----

func (a *App) handleHoliday(w http.ResponseWriter, r *http.Request) {
	path := "/public/holiday"
	if year := strings.TrimSpace(r.URL.Query().Get("year")); year != "" {
		if len(year) != 4 || strings.Trim(year, "0123456789") != "" {
			writeErr(w, http.StatusBadRequest, "年份格式不正确（例如 2026）")
			return
		}
		path += "?year=" + url.QueryEscape(year)
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.clientWith("").Do(ctx, http.MethodGet, path, nil)
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	a.writeUpstreamData(w, resp, true)
}

// ---- frpc version management ----

func (a *App) handleFrpcReleaseInfo(w http.ResponseWriter, r *http.Request) {
	local := a.frpc.LocalVersion()
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	info, err := a.frpc.CheckUpdate(ctx, a.apiBase, a.currentToken(), config.UserAgent, local)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	hasUpdate := info.HasUpdate
	if local == "" && info.LatestVersion != "" {
		hasUpdate = true
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"current":     local,
		"latest":      info.LatestVersion,
		"hasUpdate":   hasUpdate,
		"fileName":    info.FileName,
		"fileSize":    info.FileSize,
		"downloadUrl": info.DownloadURL,
		"message":     orDefaultMsg(info.Message, "版本检查成功"),
	})
}

func (a *App) handleFrpcSwitchVersion(w http.ResponseWriter, r *http.Request) {
	token, ok := a.requireAuth(w)
	if !ok {
		return
	}
	var body map[string]any
	_ = readJSON(r, &body)
	version := strings.TrimSpace(pickString(body, "version"))
	if version == "" {
		version = "latest"
	}
	ctx, cancel := contextWithTimeout(240 * time.Second)
	defer cancel()
	// A running exe is locked on Windows, so stop it before replacing.
	if st := a.frpc.Status(); st.Running {
		a.frpc.Stop()
	}
	var info frpc.ClientInfo
	var err error
	if strings.EqualFold(version, "latest") {
		info, err = a.frpc.EnsureLatest(ctx, a.apiBase, token, config.UserAgent)
	} else {
		info, err = a.frpc.EnsureVersion(ctx, a.apiBase, token, config.UserAgent, version)
	}
	if err != nil {
		writeErr(w, http.StatusBadGateway, "切换客户端版本失败: "+err.Error())
		return
	}
	msg := "客户端已是该版本"
	if info.Updated {
		msg = "客户端版本已切换为 " + info.Version
		a.logf("[FRPC] 已切换客户端版本 %s", info.Version)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"message": msg,
		"version": info.Version,
		"path":    info.Path,
		"size":    info.Size,
		"sha256":  info.SHA256,
		"updated": info.Updated,
	})
}

// ---- client self update check ----

const defaultAppReleaseURL = "https://api.github.com/repos/Guoran-11/MeFrp-GR-Client/releases/latest"

var semverRe = regexp.MustCompile(`^[vV]?(\d+)(?:\.(\d+))?(?:\.(\d+))?`)

func parseSemver(s string) ([3]int, bool) {
	var out [3]int
	m := semverRe.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return out, false
	}
	for i := 0; i < 3; i++ {
		if m[i+1] != "" {
			out[i], _ = strconv.Atoi(m[i+1])
		}
	}
	return out, true
}

func compareSemver(a, b string) int {
	pa, oka := parseSemver(a)
	pb, okb := parseSemver(b)
	if !oka || !okb {
		return 0
	}
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			if pa[i] > pb[i] {
				return 1
			}
			return -1
		}
	}
	return 0
}

func (a *App) handleAppUpdateCheck(w http.ResponseWriter, r *http.Request) {
	endpoint := strings.TrimSpace(os.Getenv("MEFRP_UPDATE_API_URL"))
	if endpoint == "" {
		endpoint = defaultAppReleaseURL
	}
	ctx, cancel := contextWithTimeout(15 * time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "检查更新失败: "+err.Error())
		return
	}
	req.Header.Set("User-Agent", config.UserAgent)
	req.Header.Set("Accept", "application/vnd.github+json")
	hc := &http.Client{Timeout: 15 * time.Second}
	resp, err := hc.Do(req)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "检查更新失败: "+err.Error())
		return
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		writeErr(w, http.StatusBadGateway, "读取更新信息失败: "+err.Error())
		return
	}
	if resp.StatusCode != http.StatusOK {
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("检查更新失败: 更新服务返回 HTTP %d", resp.StatusCode))
		return
	}
	var rel struct {
		TagName     string `json:"tag_name"`
		HTMLURL     string `json:"html_url"`
		Body        string `json:"body"`
		PublishedAt string `json:"published_at"`
		Assets      []struct {
			Name               string `json:"name"`
			BrowserDownloadURL string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(raw, &rel); err != nil {
		writeErr(w, http.StatusBadGateway, "解析更新信息失败")
		return
	}
	latest := strings.TrimPrefix(strings.TrimSpace(rel.TagName), "v")
	if latest == "" {
		writeErr(w, http.StatusBadGateway, "更新服务未返回版本号")
		return
	}
	assets := make([]map[string]string, 0, len(rel.Assets))
	for _, as := range rel.Assets {
		assets = append(assets, map[string]string{"name": as.Name, "url": as.BrowserDownloadURL})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"current":     config.Version,
		"latest":      latest,
		"hasUpdate":   compareSemver(latest, config.Version) > 0,
		"url":         rel.HTMLURL,
		"notes":       rel.Body,
		"publishedAt": rel.PublishedAt,
		"assets":      assets,
		"source":      "github",
	})
}

// parseProxyIDList extracts a list of positive proxy ids from proxyIds /
// proxy_ids (array of numbers or strings).
func parseProxyIDList(body map[string]any) []int {
	var raw []any
	if v, ok := body["proxyIds"].([]any); ok {
		raw = v
	} else if v, ok := body["proxy_ids"].([]any); ok {
		raw = v
	}
	out := make([]int, 0, len(raw))
	seen := map[int]bool{}
	for _, x := range raw {
		id := toInt(x)
		if id <= 0 || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}
