package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"mefrp-gr-client/internal/mefrp"
)

func (a *App) fetchProxyList(ctx context.Context, c *mefrp.Client) ([]map[string]any, []map[string]any, error) {
	resp, err := c.Do(ctx, http.MethodGet, "/auth/proxy/list", nil)
	if err != nil {
		return nil, nil, err
	}
	proxies := extractList(resp.Data, "proxies")
	nodes := extractList(resp.Data, "nodes")
	if proxies == nil {
		// Some deployments return the proxy list as a bare array.
		if _, isArr := decodeAny(resp.Data).([]any); isArr {
			proxies = extractList(resp.Data, "")
		}
	}
	return proxies, nodes, nil
}

func (a *App) handleTunnels(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	proxies, nodes, err := a.fetchProxyList(ctx, a.client())
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	if proxies == nil {
		proxies = []map[string]any{}
	}
	if nodes == nil {
		nodes = []map[string]any{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"proxies": proxies, "nodes": nodes})
}

func (a *App) handleCreateProxyData(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodGet, "/auth/createProxyData", nil)
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	data := mefrp.DataMap(resp)
	nodes := extractList(resp.Data, "nodes")
	groups := extractList(resp.Data, "groups")
	currentGroup := toString(data["currentGroup"])
	if nodes == nil {
		nodes = []map[string]any{}
	}
	if groups == nil {
		groups = []map[string]any{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"nodes":        nodes,
		"groups":       groups,
		"currentGroup": currentGroup,
	})
}

// normalizeDomain turns user input (comma / whitespace / JSON array) into the
// JSON array string ME Frp 5.0 expects for HTTP/HTTPS tunnels.
func normalizeDomain(raw, proxyType string) string {
	t := strings.ToLower(proxyType)
	if t != "http" && t != "https" {
		return ""
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	var domains []string
	if strings.HasPrefix(raw, "[") {
		if err := json.Unmarshal([]byte(raw), &domains); err != nil {
			domains = nil
		}
	}
	if domains == nil {
		f := strings.FieldsFunc(raw, func(r rune) bool {
			return r == ',' || r == ';' || r == '，' || r == '；' || r == '\n' || r == ' ' || r == '\t'
		})
		for _, d := range f {
			d = strings.TrimSpace(d)
			if d != "" {
				domains = append(domains, d)
			}
		}
	}
	if len(domains) == 0 {
		return ""
	}
	b, _ := json.Marshal(domains)
	return string(b)
}

func buildCreatePayload(body map[string]any) map[string]any {
	proxyType := strings.ToLower(pickString(body, "proxyType", "proxy_type"))
	if proxyType == "" {
		proxyType = "tcp"
	}
	localIP := pickString(body, "localIp", "local_ip")
	if localIP == "" {
		localIP = "127.0.0.1"
	}
	isHTTP := proxyType == "http" || proxyType == "https"
	var remotePort any
	if isHTTP {
		remotePort = nil
	} else {
		remotePort = pickInt(body, "remotePort", "remote_port")
	}
	domain := normalizeDomain(pickString(body, "domain"), proxyType)

	transport := pickString(body, "transportProtocol", "transport_protocol")
	if transport == "" {
		transport = "tcp"
	}
	payload := map[string]any{
		"nodeId":               pickInt(body, "nodeId", "node_id"),
		"proxyName":            pickString(body, "proxyName", "proxy_name", "name"),
		"localIp":              localIP,
		"localPort":            pickInt(body, "localPort", "local_port"),
		"remotePort":           remotePort,
		"domain":               domain,
		"proxyType":            proxyType,
		"accessKey":            pickString(body, "accessKey", "access_key"),
		"accessAuthEnabled":    pickBool(body, "accessAuthEnabled", "access_auth_enabled"),
		"hostHeaderRewrite":    pickString(body, "hostHeaderRewrite", "host_header_rewrite"),
		"headerXFromWhere":     pickString(body, "headerXFromWhere", "header_x_from_where"),
		"proxyProtocolVersion": pickString(body, "proxyProtocolVersion", "proxy_protocol_version"),
		"useEncryption":        pickBool(body, "useEncryption", "use_encryption"),
		"useCompression":       pickBool(body, "useCompression", "use_compression"),
		"transportProtocol":    transport,
		// ME Frp 官网创建页（CreateProxy）提交的建站/安全相关字段
		"httpPlugin":      pickString(body, "httpPlugin", "http_plugin"),
		"httpUser":        pickString(body, "httpUser", "http_user"),
		"httpPassword":    pickString(body, "httpPassword", "http_password"),
		"crtPath":         pickString(body, "crtPath", "crt_path"),
		"keyPath":         pickString(body, "keyPath", "key_path"),
		"locations":       pickString(body, "locations"),
		"requestHeaders":  pickMap(body, "requestHeaders", "request_headers"),
		"responseHeaders": pickMap(body, "responseHeaders", "response_headers"),
		"autoHTTPS":       pickBool(body, "autoHTTPS", "auto_https"),
		// TOTP 动态码与免验证（官网「访问策略」）
		"totpSecret":      pickString(body, "totpSecret", "totp_secret"),
		"totpDigits":      pickInt(body, "totpDigits", "totp_digits"),
		"totpPeriod":      pickInt(body, "totpPeriod", "totp_period"),
		"totpSkew":        pickInt(body, "totpSkew", "totp_skew"),
		"bypassIntranet":  pickBool(body, "bypassIntranet", "bypass_intranet"),
		"rememberMinutes": pickInt(body, "rememberMinutes", "remember_minutes"),
		"authRedirect":    pickString(body, "authRedirect", "auth_redirect"),
	}
	if certID := pickInt(body, "certId", "cert_id"); certID > 0 {
		payload["certId"] = certID
	}
	// Backend rule (updated API docs): httpUser/httpPassword and accessKey
	// cannot be supplied together.
	if toString(payload["httpUser"]) != "" || toString(payload["httpPassword"]) != "" {
		payload["accessKey"] = ""
	}
	return payload
}

func (a *App) handleCreateTunnel(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	payload := buildCreatePayload(body)
	if toInt(payload["nodeId"]) <= 0 || toString(payload["proxyName"]) == "" || toInt(payload["localPort"]) <= 0 {
		writeErr(w, http.StatusBadRequest, "节点、隧道名称、本地端口为必填项")
		return
	}
	ctx, cancel := contextWithTimeout(25 * time.Second)
	defer cancel()
	c := a.client()
	resp, err := c.Do(ctx, http.MethodPost, "/auth/proxy/create", payload)
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	// Try to enable the new tunnel (v5 create does not take an enabled flag).
	enabled := false
	data := decodeAny(resp.Data)
	if m, ok := data.(map[string]any); ok {
		if pid := pickInt(m, "proxyId", "id"); pid > 0 {
			if _, err := c.Do(ctx, http.MethodPost, "/auth/proxy/toggle", map[string]any{
				"proxyId":    pid,
				"isDisabled": false,
			}); err == nil {
				enabled = true
			}
		}
	}
	a.logf("[隧道] 创建隧道 %s 成功 (enabled=%v)", toString(payload["proxyName"]), enabled)
	writeJSON(w, http.StatusOK, map[string]any{
		"code":    200,
		"message": orDefaultMsg(resp.Message, "创建成功"),
		"data":    data,
		"enabled": enabled,
	})
}

func (a *App) handleUpdateTunnel(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	proxyID := pickInt(body, "proxyId", "proxy_id", "id")
	if proxyID <= 0 {
		writeErr(w, http.StatusBadRequest, "缺少隧道 ID")
		return
	}
	proxyType := strings.ToLower(pickString(body, "proxyType", "proxy_type"))
	if proxyType == "" {
		proxyType = "tcp"
	}
	isHTTP := proxyType == "http" || proxyType == "https"
	remotePort := pickInt(body, "remotePort", "remote_port")
	if isHTTP {
		remotePort = 0
	}
	payload := map[string]any{
		"proxyId":              proxyID,
		"proxyName":            pickString(body, "proxyName", "proxy_name", "name"),
		"proxyType":            proxyType,
		"localIp":              pickString(body, "localIp", "local_ip"),
		"localPort":            pickInt(body, "localPort", "local_port"),
		"remotePort":           remotePort,
		"nodeId":               pickInt(body, "nodeId", "node_id"),
		"domain":               normalizeDomain(pickString(body, "domain"), proxyType),
		"proxyProtocolVersion": pickString(body, "proxyProtocolVersion", "proxy_protocol_version"),
		"useEncryption":        pickBool(body, "useEncryption", "use_encryption"),
		"useCompression":       pickBool(body, "useCompression", "use_compression"),
		"hostHeaderRewrite":    pickString(body, "hostHeaderRewrite", "host_header_rewrite"),
		"headerXFromWhere":     pickString(body, "headerXFromWhere", "header_x_from_where"),
	}
	if ak := pickString(body, "accessKey", "access_key"); ak != "" {
		payload["accessKey"] = ak
	}
	// Optional ME Frp 5.x fields (official edit/create form).
	for _, k := range []string{"httpPlugin", "httpUser", "httpPassword", "crtPath", "keyPath", "transportProtocol", "locations", "totpSecret", "authRedirect"} {
		if v, ok := body[k]; ok && v != nil {
			payload[k] = bodyStringField(v)
		}
	}
	for _, k := range []string{"accessAuthEnabled", "autoHTTPS", "bypassIntranet"} {
		if v, ok := body[k]; ok && v != nil {
			payload[k] = toBool(v)
		}
	}
	for _, k := range []string{"totpDigits", "totpPeriod", "totpSkew", "rememberMinutes"} {
		if v, ok := body[k]; ok && v != nil {
			payload[k] = toInt(v)
		}
	}
	for _, k := range []string{"requestHeaders", "responseHeaders"} {
		if v, ok := body[k]; ok && v != nil {
			payload[k] = pickMap(body, k)
		}
	}
	if cid := pickInt(body, "certId", "cert_id"); cid > 0 {
		payload["certId"] = cid
	}
	// Backend rule: HTTP Basic Auth credentials and accessKey are mutually exclusive.
	if toString(payload["httpUser"]) != "" || toString(payload["httpPassword"]) != "" {
		payload["accessKey"] = ""
	}
	ctx, cancel := contextWithTimeout(25 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodPost, "/auth/proxy/update", payload)
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	a.logf("[隧道] 更新隧道 #%d 成功", proxyID)
	writeJSON(w, http.StatusOK, map[string]any{
		"code":    200,
		"message": orDefaultMsg(resp.Message, "修改成功"),
		"data":    decodeAny(resp.Data),
	})
}

func (a *App) handleDeleteTunnel(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	var body map[string]any
	_ = readJSON(r, &body)
	proxyID := pickInt(body, "proxyId", "proxy_id", "id")
	if proxyID <= 0 {
		writeErr(w, http.StatusBadRequest, "缺少隧道 ID")
		return
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodPost, "/auth/proxy/delete", map[string]any{"proxyId": proxyID})
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": 200, "message": orDefaultMsg(resp.Message, "删除成功"), "data": decodeAny(resp.Data)})
}

func (a *App) handleToggleTunnel(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	var body map[string]any
	_ = readJSON(r, &body)
	proxyID := pickInt(body, "proxyId", "proxy_id", "id")
	if proxyID <= 0 {
		writeErr(w, http.StatusBadRequest, "缺少隧道 ID")
		return
	}
	isDisabled := pickBool(body, "isDisabled", "is_disabled")
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodPost, "/auth/proxy/toggle", map[string]any{
		"proxyId":    proxyID,
		"isDisabled": isDisabled,
	})
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": 200, "message": orDefaultMsg(resp.Message, "操作成功"), "data": decodeAny(resp.Data)})
}

func (a *App) handleKickTunnel(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	var body map[string]any
	_ = readJSON(r, &body)
	proxyID := pickInt(body, "proxyId", "proxy_id", "id")
	if proxyID <= 0 {
		writeErr(w, http.StatusBadRequest, "缺少隧道 ID")
		return
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodPost, "/auth/proxy/kick", map[string]any{"proxyId": proxyID})
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": 200, "message": orDefaultMsg(resp.Message, "强制下线成功"), "data": decodeAny(resp.Data)})
}

func (a *App) handleOfflineAll(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	ctx, cancel := contextWithTimeout(40 * time.Second)
	defer cancel()
	c := a.client()
	// Prefer the official batch endpoint added by the updated API docs; fall
	// back to the legacy per-tunnel kick loop on older servers.
	if resp, err := c.Do(ctx, http.MethodGet, "/auth/user/kickAllProxies", nil); err == nil {
		msg := orDefaultMsg(resp.Message, "已强制下线所有在线隧道")
		a.logf("[隧道] %s", msg)
		writeJSON(w, http.StatusOK, map[string]any{
			"code":    200,
			"message": msg,
			"data":    decodeAny(resp.Data),
			"method":  "kickAllProxies",
		})
		return
	} else {
		var me *mefrp.Error
		if asError(err, &me) && me.Kind == mefrp.KindUnauthorized {
			a.upstreamErr(w, err)
			return
		}
		a.logf("[隧道] 批量下线接口不可用，回退逐个下线: %v", err)
	}
	proxies, _, err := a.fetchProxyList(ctx, c)
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	kicked := 0
	var errs []string
	for _, p := range proxies {
		if !toBool(p["isOnline"]) {
			continue
		}
		pid := toInt(p["proxyId"])
		if pid <= 0 {
			continue
		}
		if _, err := c.Do(ctx, http.MethodPost, "/auth/proxy/kick", map[string]any{"proxyId": pid}); err != nil {
			errs = append(errs, fmt.Sprintf("#%d: %v", pid, err))
			continue
		}
		kicked++
	}
	msg := fmt.Sprintf("已下线 %d 个在线隧道", kicked)
	if len(errs) > 0 {
		msg += "（部分失败: " + strings.Join(errs, "; ") + "）"
	}
	a.logf("[隧道] %s", msg)
	writeJSON(w, http.StatusOK, map[string]any{"code": 200, "message": msg, "kicked": kicked})
}

func (a *App) fetchTunnelConfig(ctx context.Context, c *mefrp.Client, proxyID int, format string) (string, string, error) {
	format = strings.ToLower(strings.TrimSpace(format))
	switch format {
	case "json", "yml", "ini", "toml":
	case "yaml":
		format = "yml"
	default:
		format = "toml"
	}
	resp, err := c.Do(ctx, http.MethodPost, "/auth/proxy/config", map[string]any{
		"proxyId": proxyID,
		"format":  format,
	})
	if err != nil {
		return "", format, err
	}
	d := mefrp.DataMap(resp)
	cfg := toString(d["config"])
	typ := toString(d["type"])
	if typ == "" {
		typ = format
	}
	return cfg, typ, nil
}

func (a *App) handleTunnelConfig(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	var body map[string]any
	_ = readJSON(r, &body)
	proxyID := pickInt(body, "proxyId", "proxy_id", "id")
	if proxyID <= 0 {
		writeErr(w, http.StatusBadRequest, "缺少隧道 ID")
		return
	}
	format := pickString(body, "format")
	ctx, cancel := contextWithTimeout(30 * time.Second)
	defer cancel()
	cfg, typ, err := a.fetchTunnelConfig(ctx, a.client(), proxyID, format)
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"code":    200,
		"message": "获取配置成功",
		"data":    map[string]any{"config": cfg, "type": typ},
	})
}

func (a *App) handleTunnelInfo(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	proxyID, _ := strconv.Atoi(r.URL.Query().Get("id"))
	if proxyID <= 0 {
		proxyID, _ = strconv.Atoi(r.URL.Query().Get("proxyId"))
	}
	if proxyID <= 0 {
		writeErr(w, http.StatusBadRequest, "缺少隧道 ID")
		return
	}
	format := r.URL.Query().Get("format")
	ctx, cancel := contextWithTimeout(30 * time.Second)
	defer cancel()
	cfg, typ, err := a.fetchTunnelConfig(ctx, a.client(), proxyID, format)
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": 200, "data": map[string]any{"config": cfg, "type": typ}})
}

func (a *App) handleTunnelsConfig(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	var body map[string]any
	_ = readJSON(r, &body)
	var ids []int
	switch v := body["proxyIds"].(type) {
	case []any:
		for _, x := range v {
			if id := toInt(x); id > 0 {
				ids = append(ids, id)
			}
		}
	}
	if len(ids) == 0 {
		if v, ok := body["proxy_ids"].([]any); ok {
			for _, x := range v {
				if id := toInt(x); id > 0 {
					ids = append(ids, id)
				}
			}
		}
	}
	if len(ids) == 0 {
		writeErr(w, http.StatusBadRequest, "proxyIds 不能为空")
		return
	}
	format := pickString(body, "format")
	if strings.EqualFold(format, "string") || format == "" {
		format = "toml"
	}
	ctx, cancel := contextWithTimeout(60 * time.Second)
	defer cancel()
	c := a.client()

	proxies, _, err := a.fetchProxyList(ctx, c)
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	meta := map[int]map[string]any{}
	for _, p := range proxies {
		meta[toInt(p["proxyId"])] = p
	}
	configs := make([]map[string]any, 0, len(ids))
	var errs []string
	for _, id := range ids {
		cfg, typ, err := a.fetchTunnelConfig(ctx, c, id, format)
		if err != nil {
			errs = append(errs, fmt.Sprintf("#%d: %v", id, err))
			continue
		}
		p := meta[id]
		if p == nil {
			p = map[string]any{"proxyId": id}
		}
		configs = append(configs, map[string]any{"proxy": p, "config": cfg, "type": typ})
	}
	if len(configs) == 0 {
		writeErr(w, http.StatusBadRequest, "获取隧道配置失败: "+strings.Join(errs, "; "))
		return
	}
	resp := map[string]any{"configs": configs, "count": len(configs)}
	if len(errs) > 0 {
		resp["warning"] = strings.Join(errs, "; ")
	}
	writeJSON(w, http.StatusOK, resp)
}

// ---- nodes ----

func (a *App) fetchNodesMerged(ctx context.Context, c *mefrp.Client) ([]map[string]any, error) {
	listResp, err := c.Do(ctx, http.MethodGet, "/auth/node/list", nil)
	if err != nil {
		return nil, err
	}
	nodes := extractList(listResp.Data, "")
	byID := map[int]map[string]any{}
	for _, n := range nodes {
		byID[toInt(n["nodeId"])] = n
	}
	if stResp, err := c.Do(ctx, http.MethodGet, "/auth/node/status", nil); err == nil {
		for _, st := range extractList(stResp.Data, "") {
			id := toInt(st["nodeId"])
			n := byID[id]
			if n == nil {
				n = map[string]any{"nodeId": id}
				byID[id] = n
				nodes = append(nodes, n)
			}
			for k, v := range st {
				if k == "name" && toString(n["name"]) != "" {
					continue
				}
				n[k] = v
			}
			if _, ok := n["upTime"]; !ok {
				if v, ok2 := st["uptime"]; ok2 {
					n["upTime"] = v
				}
			}
		}
	}
	sort.SliceStable(nodes, func(i, j int) bool {
		return toInt(nodes[i]["nodeId"]) < toInt(nodes[j]["nodeId"])
	})
	return nodes, nil
}

func (a *App) handleNodes(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	nodes, err := a.fetchNodesMerged(ctx, a.client())
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	if nodes == nil {
		nodes = []map[string]any{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": nodes})
}

func (a *App) handleNodeList(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodGet, "/auth/node/list", nil)
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": 200, "data": decodeAny(resp.Data)})
}

func (a *App) handleNodeConnection(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodGet, "/auth/node/nameList", nil)
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": 200, "data": decodeAny(resp.Data)})
}

func (a *App) handleNodeStatus(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodGet, "/auth/node/status", nil)
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": 200, "data": decodeAny(resp.Data)})
}

func (a *App) handleNodeToken(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	var body map[string]any
	_ = readJSON(r, &body)
	nodeID := pickInt(body, "nodeId", "node_id")
	if nodeID <= 0 {
		writeErr(w, http.StatusBadRequest, "缺少节点 ID")
		return
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodPost, "/auth/node/secret", map[string]any{"nodeId": nodeID})
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": 200, "data": decodeAny(resp.Data)})
}

func (a *App) handleFreePort(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	nodeID, _ := strconv.Atoi(r.URL.Query().Get("node"))
	if nodeID <= 0 {
		nodeID, _ = strconv.Atoi(r.URL.Query().Get("nodeId"))
	}
	protocol := r.URL.Query().Get("protocol")
	if protocol == "" {
		protocol = "tcp"
	}
	if nodeID <= 0 {
		writeErr(w, http.StatusBadRequest, "缺少节点参数")
		return
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodPost, "/auth/node/freePort", map[string]any{
		"nodeId":   nodeID,
		"protocol": protocol,
	})
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": 200, "data": decodeAny(resp.Data)})
}

// ---- certificates (used by the official-style create form: 证书库 / 本次上传) ----

func (a *App) handleCertList(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodGet, "/auth/cert/list", nil)
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	certs := extractList(resp.Data, "certificates")
	if certs == nil {
		certs = []map[string]any{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": 200, "data": map[string]any{"certificates": certs}})
}

func (a *App) handleCertCreate(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	name := strings.TrimSpace(pickString(body, "name"))
	certPem := pickString(body, "certPem", "cert_pem")
	keyPem := pickString(body, "keyPem", "key_pem")
	if name == "" || strings.TrimSpace(certPem) == "" || strings.TrimSpace(keyPem) == "" {
		writeErr(w, http.StatusBadRequest, "证书名称、证书内容、私钥内容均为必填项")
		return
	}
	ctx, cancel := contextWithTimeout(25 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodPost, "/auth/cert/create", map[string]any{
		"name":    name,
		"certPem": certPem,
		"keyPem":  keyPem,
	})
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	a.logf("[证书] 上传证书 %s 成功", name)
	writeJSON(w, http.StatusOK, map[string]any{
		"code":    200,
		"message": orDefaultMsg(resp.Message, "上传证书成功"),
		"data":    decodeAny(resp.Data),
	})
}

func (a *App) handleCertDelete(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	certID := pickInt(body, "certId", "cert_id", "id")
	if certID <= 0 {
		writeErr(w, http.StatusBadRequest, "缺少证书 ID")
		return
	}
	ctx, cancel := contextWithTimeout(20 * time.Second)
	defer cancel()
	resp, err := a.client().Do(ctx, http.MethodPost, "/auth/cert/delete", map[string]any{"certId": certID})
	if err != nil {
		a.upstreamErr(w, err)
		return
	}
	a.logf("[证书] 删除证书 #%d 成功", certID)
	writeJSON(w, http.StatusOK, map[string]any{
		"code":    200,
		"message": orDefaultMsg(resp.Message, "删除证书成功"),
		"data":    decodeAny(resp.Data),
	})
}

func orDefaultMsg(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}
