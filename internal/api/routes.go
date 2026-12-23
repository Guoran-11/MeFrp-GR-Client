package api

import "net/http"

func (a *App) registerRoutes() {
	// --- meta / app ---
	a.handle(http.MethodGet, "/status", a.handleStatus)
	a.handle(http.MethodGet, "/console_log", a.handleConsoleLog)
	a.handle(http.MethodPost, "/open_external", a.handleOpenExternal)
	a.handle(http.MethodPost, "/open_captcha", a.handleOpenCaptcha)
	a.handle(http.MethodGet, "/captcha/result", a.handleCaptchaResult)
	a.handle(http.MethodPost, "/captcha/cancel", a.handleCaptchaCancel)
	a.handle(http.MethodPost, "/shutdown", a.handleShutdown)
	// Custom title bar window controls
	a.handle(http.MethodPost, "/window/minimise", a.handleWindowMinimise)
	a.handle(http.MethodPost, "/window/toggle_maximise", a.handleWindowToggleMaximise)
	a.handle(http.MethodPost, "/window/close", a.handleWindowClose)
	a.handle(http.MethodGet, "/window/state", a.handleWindowState)

	// --- auth ---
	a.handle(http.MethodPost, "/token_login", a.handleTokenLogin)
	a.handle(http.MethodPost, "/login", a.handleLogin)
	a.handle(http.MethodPost, "/logout", a.handleLogout)
	a.handle(http.MethodPost, "/register", a.handleRegister)
	a.handle(http.MethodPost, "/send_register_email", a.handleSendRegisterEmail)
	a.handle(http.MethodPost, "/public/register/send", a.handleSendRegisterEmail)
	a.handle(http.MethodPost, "/public/register", a.handleRegister)
	a.handle(http.MethodPost, "/forgot_password", a.handleForgotPassword)
	a.handle(http.MethodPost, "/forgot_password/send_code", a.handleForgotEmailCode)
	a.handle(http.MethodPost, "/forgot_password/reset", a.handleForgotReset)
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
	a.handle(http.MethodGet, "/user/operationLog/categories", a.handleOperationLogCategories)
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
	a.handle(http.MethodGet, "/holiday", a.handleHoliday)
	a.handle(http.MethodGet, "/app/update_check", a.handleAppUpdateCheck)
	a.handle(http.MethodGet, "/traffic/history", a.handleTrafficHistory)
	a.handle(http.MethodGet, "/traffic/ledger", a.handleTrafficLedger)
	a.handle(http.MethodGet, "/traffic/ledger_detail", a.handleTrafficLedgerDetail)

	// --- ICP domain whitelist ---
	a.handle(http.MethodGet, "/icp/domains", a.handleIcpDomainList)
	a.handle(http.MethodPost, "/icp/challenge", a.handleIcpDomainChallenge)
	a.handle(http.MethodPost, "/icp/verify", a.handleIcpDomainVerify)
	a.handle(http.MethodPost, "/icp/delete", a.handleIcpDomainDelete)

	// --- passkeys ---
	a.handle(http.MethodGet, "/passkeys", a.handlePasskeyList)
	a.handle(http.MethodPost, "/passkeys/rename", a.handlePasskeyRename)
	a.handle(http.MethodPost, "/passkeys/delete", a.handlePasskeyDelete)
	a.handle(http.MethodPost, "/passkey/register_options", a.handlePasskeyRegisterOptions)
	a.handle(http.MethodPost, "/passkey/register_verify", a.handlePasskeyRegisterVerify)
	a.handle(http.MethodPost, "/passkey/login_options", a.handlePasskeyLoginOptions)
	a.handle(http.MethodPost, "/passkey/login_verify", a.handlePasskeyLoginVerify)
	a.handle(http.MethodPost, "/passkey/handoff", a.handlePasskeyHandoff)
	a.handle(http.MethodGet, "/passkey/handoff_status", a.handlePasskeyHandoffStatus)
	a.handle(http.MethodPost, "/passkey/handoff_cancel", a.handlePasskeyHandoffCancel)

	// --- daemon devices ---
	a.handle(http.MethodGet, "/daemon/list", a.handleDaemonList)
	a.handle(http.MethodPost, "/daemon/register", a.handleDaemonRegister)
	a.handle(http.MethodPost, "/daemon/change", a.handleDaemonChange)
	a.handle(http.MethodGet, "/daemon/audits", a.handleDaemonAudits)

	// --- tunnel access control ---
	a.handle(http.MethodPost, "/tunnel/access_ips", a.handleTunnelAccessIPList)
	a.handle(http.MethodPost, "/tunnel/access_ip_action", a.handleTunnelAccessIPAction)
	a.handle(http.MethodPost, "/tunnel/access_auth_create", a.handleTunnelAccessAuthCreate)
	a.handle(http.MethodPost, "/tunnel/access_auth_revoke", a.handleTunnelAccessAuthRevoke)
	a.handle(http.MethodPost, "/tunnel/access_qr_inspect", a.handleTunnelAccessQRInspect)
	a.handle(http.MethodPost, "/tunnel/access_qr_approve", a.handleTunnelAccessQRApprove)
	a.handle(http.MethodPost, "/tunnel/access_redeem", a.handleAccessRedeem)
	a.handle(http.MethodPost, "/tunnel/upgrade_site", a.handleUpgradeSite)
	a.handle(http.MethodPost, "/tunnel/dns_check", a.handleProxyDnsCheck)
	a.handle(http.MethodGet, "/tunnel/diagnostics", a.handleTunnelDiagnostics)
	a.handle(http.MethodPost, "/tunnel/easy_startup", a.handleEasyStartup)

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
	a.handle(http.MethodPost, "/tunnels/config/multiple", a.handleTunnelConfigMultiple)
	a.handle(http.MethodPost, "/proxy/config/single", a.handleTunnelConfig)

	// --- nodes ---
	a.handle(http.MethodGet, "/nodes", a.handleNodes)
	a.handle(http.MethodGet, "/node/list", a.handleNodeList)
	a.handle(http.MethodGet, "/node/connection", a.handleNodeConnection)
	a.handle(http.MethodGet, "/node/status", a.handleNodeStatus)
	a.handle(http.MethodPost, "/node/token", a.handleNodeToken)
	a.handle(http.MethodGet, "/free_port", a.handleFreePort)

	// --- certs ---
	a.handle(http.MethodGet, "/cert/list", a.handleCertList)
	a.handle(http.MethodPost, "/cert/create", a.handleCertCreate)
	a.handle(http.MethodPost, "/cert/delete", a.handleCertDelete)

	// --- frpc ---
	a.handle(http.MethodPost, "/frpc/generate_config", a.handleFrpcGenerateConfig)
	a.handle(http.MethodPost, "/frpc/start", a.handleFrpcStart)
	a.handle(http.MethodPost, "/frpc/stop", a.handleFrpcStop)
	a.handle(http.MethodPost, "/frpc/offlineAll", a.handleFrpcStop)
	a.handle(http.MethodGet, "/frpc/status", a.handleFrpcStatus)
	a.handle(http.MethodGet, "/frpc/logs", a.handleFrpcLogs)
	a.handle(http.MethodGet, "/frpc/check_client", a.handleFrpcCheckClient)
	a.handle(http.MethodPost, "/frpc/download", a.handleFrpcDownload)
	a.handle(http.MethodGet, "/frpc/release_info", a.handleFrpcReleaseInfo)
	a.handle(http.MethodPost, "/frpc/switch_version", a.handleFrpcSwitchVersion)
}
