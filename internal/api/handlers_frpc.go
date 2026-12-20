package api

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"

	"mefrp-gr-client/internal/config"
	"mefrp-gr-client/internal/mefrp"
)

func cleanProxyMap(p map[string]any) {
	delete(p, "plugin")
	if t, ok := p["transport"].(map[string]any); ok {
		delete(t, "plugin")
	}
}

func asProxySlice(v any) []map[string]any {
	switch arr := v.(type) {
	case []any:
		out := make([]map[string]any, 0, len(arr))
		for _, item := range arr {
			if m, ok := item.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	case []map[string]any:
		return arr
	default:
		return nil
	}
}

// cleanTomlConfig removes plugin sections that can crash mefrpc, preserving
// everything else via a real TOML round-trip.
func cleanTomlConfig(content string) string {
	m := map[string]any{}
	if err := toml.Unmarshal([]byte(content), &m); err != nil {
		return content
	}
	for _, p := range asProxySlice(m["proxies"]) {
		cleanProxyMap(p)
	}
	out, err := toml.Marshal(m)
	if err != nil {
		return content
	}
	return string(out)
}

// mergeTomlConfigs merges several single-tunnel configs into one file by
// keeping the header of the first one and concatenating all [[proxies]].
func mergeTomlConfigs(configs []string) (string, error) {
	if len(configs) == 0 {
		return "", fmt.Errorf("没有可合并的配置")
	}
	if len(configs) == 1 {
		return cleanTomlConfig(configs[0]), nil
	}
	base := map[string]any{}
	if err := toml.Unmarshal([]byte(configs[0]), &base); err != nil {
		return "", fmt.Errorf("解析第一个配置失败: %w", err)
	}
	all := make([]map[string]any, 0, len(configs))
	for i, cfg := range configs {
		m := map[string]any{}
		if err := toml.Unmarshal([]byte(cfg), &m); err != nil {
			return "", fmt.Errorf("解析第 %d 个配置失败: %w", i+1, err)
		}
		for _, p := range asProxySlice(m["proxies"]) {
			cleanProxyMap(p)
			all = append(all, p)
		}
	}
	if len(all) == 0 {
		return "", fmt.Errorf("配置中没有 [[proxies]] 段")
	}
	base["proxies"] = all
	out, err := toml.Marshal(base)
	if err != nil {
		return "", fmt.Errorf("生成合并配置失败: %w", err)
	}
	return string(out), nil
}

func (a *App) handleFrpcGenerateConfig(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	var body map[string]any
	_ = readJSON(r, &body)
	var ids []int
	if arr, ok := body["proxyIds"].([]any); ok {
		for _, x := range arr {
			if id := toInt(x); id > 0 {
				ids = append(ids, id)
			}
		}
	}
	if len(ids) == 0 {
		writeErr(w, http.StatusBadRequest, "请选择要启动的隧道")
		return
	}

	ctx, cancel := contextWithTimeout(90 * time.Second)
	defer cancel()
	c := a.client()
	configs := make([]string, 0, len(ids))
	var errs []string
	for _, id := range ids {
		// Make sure the tunnel is enabled before fetching its config.
		if _, err := c.Do(ctx, http.MethodPost, "/auth/proxy/toggle", map[string]any{
			"proxyId":    id,
			"isDisabled": false,
		}); err != nil {
			a.logf("[FRPC] 启用隧道 #%d 失败（忽略）: %v", id, err)
		}
		cfg, _, err := a.fetchTunnelConfig(ctx, c, id, "toml")
		if err != nil {
			var me *mefrp.Error
			if asError(err, &me) && me.Kind == mefrp.KindUnauthorized {
				a.upstreamErr(w, err)
				return
			}
			errs = append(errs, fmt.Sprintf("隧道 %d: %v", id, err))
			continue
		}
		if strings.TrimSpace(cfg) == "" {
			errs = append(errs, fmt.Sprintf("隧道 %d: 返回的配置内容为空", id))
			continue
		}
		configs = append(configs, cfg)
	}
	if len(configs) == 0 {
		writeErr(w, http.StatusBadRequest, "所有隧道配置获取失败: "+strings.Join(errs, "; "))
		return
	}
	merged, err := mergeTomlConfigs(configs)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "合并配置失败: "+err.Error())
		return
	}
	if strings.TrimSpace(merged) == "" {
		writeErr(w, http.StatusInternalServerError, "生成的配置为空")
		return
	}
	if err := a.frpc.WriteConfig(merged); err != nil {
		writeErr(w, http.StatusInternalServerError, "写入配置失败: "+err.Error())
		return
	}
	a.logf("[FRPC] 已生成配置 %s（成功 %d/%d 个隧道）", a.frpc.ConfigPath(), len(configs), len(ids))
	resp := map[string]any{
		"message":      "TOML配置文件已生成",
		"config_path":  a.frpc.ConfigPath(),
		"tunnel_count": len(configs),
	}
	if len(errs) > 0 {
		resp["warning"] = strings.Join(errs, "; ")
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *App) handleFrpcStart(w http.ResponseWriter, r *http.Request) {
	token, ok := a.requireAuth(w)
	if !ok {
		return
	}
	var body map[string]any
	_ = readJSON(r, &body)
	var ids []int
	if arr, ok := body["proxyIds"].([]any); ok {
		for _, x := range arr {
			if id := toInt(x); id > 0 {
				ids = append(ids, id)
			}
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 240*time.Second)
	defer cancel()

	// Stop the running client first: on Windows a running exe cannot be
	// replaced when an update is available.
	if st := a.frpc.Status(); st.Running {
		a.frpc.Stop()
	}
	// Always use the newest official client instead of a bundled copy, so
	// protocol updates on the server side never strand an old binary.
	info, err := a.frpc.EnsureLatest(ctx, a.apiBase, token, config.UserAgent)
	if err != nil {
		a.logf("[FRPC] 获取/更新客户端失败: %v", err)
		writeErr(w, http.StatusBadGateway, "获取/更新 mefrpc 客户端失败: "+err.Error())
		return
	}
	if info.Updated {
		a.logf("[FRPC] 已自动下载最新客户端 %s", info.Version)
	}

	pid, err := a.frpc.Start(ids)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	a.logf("[FRPC] 启动成功 PID=%d，隧道数=%d，客户端=%s", pid, len(ids), info.Version)
	writeJSON(w, http.StatusOK, map[string]any{
		"message":        "FRPC 启动成功",
		"pid":            pid,
		"tunnel_count":   len(ids),
		"client_version": info.Version,
		"client_updated": info.Updated,
	})
}

func (a *App) handleFrpcStop(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	a.frpc.Stop()
	a.logf("[FRPC] 已停止")
	writeJSON(w, http.StatusOK, map[string]any{"message": "FRPC 已停止", "running": false})
}

func (a *App) handleFrpcStatus(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	st := a.frpc.Status()
	writeJSON(w, http.StatusOK, map[string]any{
		"running":   st.Running,
		"pid":       st.PID,
		"exit_code": st.ExitCode,
		"state":     a.frpc.State(),
	})
}

func (a *App) handleFrpcLogs(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w); !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": a.frpc.Logs()})
}

func (a *App) handleFrpcCheckClient(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"exists":  a.frpc.Exists(),
		"path":    a.frpc.MefrpcPath(),
		"version": a.frpc.LocalVersion(),
	})
}

func (a *App) handleFrpcDownload(w http.ResponseWriter, r *http.Request) {
	token, ok := a.requireAuth(w)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 240*time.Second)
	defer cancel()
	// A running exe is locked on Windows, so stop it before replacing.
	if st := a.frpc.Status(); st.Running {
		a.frpc.Stop()
	}
	info, err := a.frpc.EnsureLatest(ctx, a.apiBase, token, config.UserAgent)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	msg := "客户端已是最新版本"
	if info.Updated {
		msg = "客户端下载成功"
		a.logf("[FRPC] 已下载最新客户端 %s（%d 字节）", info.Version, info.Size)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"message": msg,
		"path":    info.Path,
		"size":    info.Size,
		"sha256":  info.SHA256,
		"version": info.Version,
		"updated": info.Updated,
	})
}
