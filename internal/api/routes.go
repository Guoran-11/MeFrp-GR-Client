package api

import "net/http"

func (a *App) registerRoutes() {
	// --- meta / app ---
	a.handle(http.MethodGet, "/status", a.handleStatus)
	a.handle(http.MethodGet, "/console_log", a.handleConsoleLog)
	a.handle(http.MethodPost, "/open_external", a.handleOpenExternal)
	a.handle(http.MethodPost, "/open_captcha", a.handleOpenCaptcha)
	a.handle(http.MethodPost, "/shutdown", a.handleShutdown)

	// --- auth ---
	a.handle(http.MethodPost, "/token_login", a.handleTokenLogin)
	a.handle(http.MethodPost, "/login", a.handleLogin)
	a.handle(http.MethodPost, "/logout", a.handleLogout)
	a.handle(http.MethodPost, "/register", a.handleRegister)
	a.handle(http.MethodPost, "/send_register_email", a.handleSendRegisterEmail)
	a.handle(http.MethodPost, "/public/register/send", a.handleSendRegisterEmail)
	a.handle(http.MethodPost, "/public/register", a.handleRegister)
	a.handle(http.MethodPost, "/forgot_password", a.handleForgotPassword)
	a.handle(http.MethodPost, "/public/reset/send", a.handleForgotPassword)
	a.handle(http.MethodPost, "/public/reset", a.handleForgotPassword)
	a.handle(http.MethodPost, "/reset_password", a.handleResetPassword)
	a.handle(http.MethodPost, "/user/change_password", a.handleResetPassword)
	a.handle(http.MethodPost, "/refresh_token", a.handleRefreshToken)
	a.handle(http.MethodPost, "/magic_link/send", a.handleMagicLink)

	// --- user ---
	a.handle(http.MethodGet, "/user_info", a.handleUserInfo)
	a.handle(http.MethodGet, "/user/frpToken", a.handleUserFrpToken)
	a.handle(http.MethodGet, "/user/frp_token", a.handleUserFrpToken)
	a.handle(http.MethodGet, "/user/uc/groups", a.handleUserGroups)
	a.handle(http.MethodGet, "/user/groups", a.handleUserGroups)
	a.handle(http.MethodGet, "/user/group", a.handleUserGroups)
	a.handle(http.MethodPost, "/user/tokenReset", a.handleUserTokenReset)
	a.handle(http.MethodPost, "/user/reset_token", a.handleUserTokenReset)
	a.handle(http.MethodGet, "/user/operationLog/list", a.handleOperationLogList)
	a.handle(http.MethodGet, "/user/operationLog/stats", a.handleOperationLogStats)
	a.handle(http.MethodGet, "/user/logs", a.handleOperationLogList)
	a.handle(http.MethodGet, "/user/log_stats", a.handleOperationLogStats)
	a.handle(http.MethodGet, "/user/operation_logs", a.handleOperationLogList)
	a.handle(http.MethodGet, "/user/operation_logs/stats", a.handleOperationLogStats)
	a.handle(http.MethodPost, "/sign", a.handleSign)

	// --- store / stats ---
	a.handle(http.MethodGet, "/store/products", a.handleStoreProducts)
	a.handle(http.MethodGet, "/public/store/products", a.handleStoreProducts)
	a.handle(http.MethodGet, "/statistics", a.handleStatistics)
	a.handle(http.MethodGet, "/public/statistics", a.handleStatistics)

	// --- system ---
	a.handle(http.MethodGet, "/system/status", a.handleSystemStatus)
	a.handle(http.MethodGet, "/system/announcement", a.handleSystemAnnouncement)
	a.handle(http.MethodGet, "/traffic/history", a.handleTrafficHistory)

	// --- tunnels ---
	a.handle(http.MethodGet, "/tunnels", a.handleTunnels)
	a.handle(http.MethodGet, "/proxy/list", a.handleTunnels)
	a.handle(http.MethodGet, "/create_proxy_data", a.handleCreateProxyData)
	a.handle(http.MethodGet, "/createProxyData", a.handleCreateProxyData)
	a.handle(http.MethodGet, "/proxy/create_data", a.handleCreateProxyData)
	a.handle(http.MethodPost, "/proxy/create", a.handleCreateTunnel)
	a.handle(http.MethodPost, "/create_tunnel", a.handleCreateTunnel)
	a.handle(http.MethodPost, "/proxy/update", a.handleUpdateTunnel)
	a.handle(http.MethodPost, "/update_tunnel", a.handleUpdateTunnel)
	a.handle(http.MethodPost, "/delete_tunnel", a.handleDeleteTunnel)
	a.handle(http.MethodPost, "/proxy/delete", a.handleDeleteTunnel)
	a.handle(http.MethodPost, "/toggle_tunnel", a.handleToggleTunnel)
	a.handle(http.MethodPost, "/proxy/toggle", a.handleToggleTunnel)
	a.handle(http.MethodPost, "/close_tunnel", a.handleToggleTunnel)
	a.handle(http.MethodPost, "/kick_tunnel", a.handleKickTunnel)
	a.handle(http.MethodPost, "/tunnel/kick", a.handleKickTunnel)
	a.handle(http.MethodPost, "/proxy/kick", a.handleKickTunnel)
	a.handle(http.MethodPost, "/user/offlineAll", a.handleOfflineAll)
	a.handle(http.MethodPost, "/tunnel/config", a.handleTunnelConfig)
	a.handle(http.MethodGet, "/tunnel_info", a.handleTunnelInfo)
	a.handle(http.MethodPost, "/tunnels/config", a.handleTunnelsConfig)
	a.handle(http.MethodPost, "/proxy/config/single", a.handleTunnelConfig)

	// --- nodes ---
	a.handle(http.MethodGet, "/nodes", a.handleNodes)
	a.handle(http.MethodGet, "/node/list", a.handleNodeList)
	a.handle(http.MethodGet, "/node/connection", a.handleNodeConnection)
	a.handle(http.MethodGet, "/node/status", a.handleNodeStatus)
	a.handle(http.MethodPost, "/node/token", a.handleNodeToken)
	a.handle(http.MethodGet, "/free_port", a.handleFreePort)

	// --- frpc ---
	a.handle(http.MethodPost, "/frpc/generate_config", a.handleFrpcGenerateConfig)
	a.handle(http.MethodPost, "/frpc/start", a.handleFrpcStart)
	a.handle(http.MethodPost, "/frpc/stop", a.handleFrpcStop)
	a.handle(http.MethodPost, "/frpc/offlineAll", a.handleFrpcStop)
	a.handle(http.MethodGet, "/frpc/status", a.handleFrpcStatus)
	a.handle(http.MethodGet, "/frpc/logs", a.handleFrpcLogs)
	a.handle(http.MethodGet, "/frpc/check_client", a.handleFrpcCheckClient)
	a.handle(http.MethodPost, "/frpc/download", a.handleFrpcDownload)
}
