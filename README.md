# MeFrp-GR-Client v2.1.0

基于 **Go + Wails v3** 的 ME Frp 5.0 原生桌面客户端：保留 V1 的前端样式与主题，运行时直接打开原生窗口（不再跳转浏览器、不占用本地端口），并修复了 V1 在 ME Frp v5 API 下的核心问题。

## v2.1.0 更新内容（2026-12-23）

- **界面与交互**：Apple HIG 单主题重设计（浅色/深色切换）、无边框自绘标题栏、系统托盘（关闭隐藏到托盘）、侧边栏折叠、创建隧道独立页面（仿官网 CreateProxy）、节点监控三组折叠 + 离线矢量地图、使用/剩余流量双曲线、帮助中心同步官网。
- **官方 API 全面适配**：对齐更新后的 90 篇 ME Frp v5 文档；流量历史优先使用官方 `/auth/user/trafficStats`，用户信息透传 `realnameStatus` / `trafficBytes` / `vipExpireTime`，带宽按 KiB/s 换算，创建/更新隧道补齐 `locations`、TOTP、访问策略、`autoHTTPS` 等字段，证书库支持删除。
- **新接口功能**：流量收支明细、ICP 域名白名单（滑块/点选验证码）、通行密钥 Passkey（官网交接页）、设备管理 Daemon、隧道访问控制（IP 白名单 / 一次性授权链接 / 扫码放行 / 兑换访问授权）。
- **隧道工具**：一键诊断（封禁/禁用/节点在线与负载/建站域名/旧版建站对）、旧版建站隧道一键升级、域名 DNS 预检、同节点多隧道合并导出 TOML、官方快捷启动配置（`/auth/easyStartup`）。
- **账户与体验**：客户端内找回账户（邮箱验证码重置密码）、操作日志分类筛选、节假日提示、关于页版本与更新检查（GitHub Release）、mefrpc 版本管理与指定版本切换。
- **人机验证自动化**：登录 / 签到 / 重置访问密钥 / 找回账户验证码不再弹出中间验证码弹窗，自动打开验证窗口，完成后自动填入验证码并自动提交（剪贴板读取作为兜底）。
- **修复**：应用内外部链接统一交系统浏览器打开，托盘新增「重新加载主界面」，修复应用内网页跳转后无法退出的问题。

## 相比 V1 的核心修复

| 类别 | V1 问题 | V2 方案 |
| --- | --- | --- |
| API 路径 | 部分接口仍按旧版路径调用（`/system/status`、`/proxy/config/single` 等） | 全部对齐 ME Frp 5.0 文档，集中封装在 `internal/mefrp` |
| 公告 | 重要公告/系统公告硬编码在 HTML | 动态请求 `/auth/notice`、`/auth/popupNotice`（携带用户 Token），Markdown 渲染 + DOMPurify 清洗；重要公告同一内容只弹一次 |
| 创建隧道 | 字段缺失/格式错误（`domain` 需 JSON 数组字符串、HTTP 无 `remotePort`、缺 `headerXFromWhere`/`proxyProtocolVersion`、未带 `isDisabled`） | `buildCreatePayload` 统一规整，创建后调用 `toggle` 启用 |
| 编辑隧道 | 前端没有编辑入口 | 隧道列表新增编辑按钮 + 编辑弹窗，调用 `/auth/proxy/update` |
| 会话安全 | Token 写入浏览器 Cookie（Base64，明文可解），明文密码缓存 | Token 由 Go 端持有，AES-GCM 加密存盘（`session.dat`），无明文密码 |
| 刷新 Token | 调用了 tokenReset，直接作废访问密钥 | 不再调用上游，提示令牌长期有效 |
| 人机验证 | 验证码格式与 v5 不匹配；打开浏览器后剪贴板自动读取时机不对导致提交旧内容/失效 | 应用内新窗口打开官方验证页面 `/3rdparty/captcha?client=MeFrp-GR-Client`（失败回退系统浏览器）；v2.1.0 起自动捕获验证码并通过回环回调返回，完成验证后自动填入并自动提交，无需手动复制或中间验证码弹窗；剪贴板监听作为兜底；后端容错解码 Base64（换行/空格/URL-safe/无填充/裸 token）后传 `captchaToken` |
| 抽奖 | 按旧接口连抽 8 次（线上 5.21 已下线该接口） | 按要求整体移除抽奖模块（导航、页面、脚本与后端路由），不再请求 `/auth/user/luckydraw` |
| 流量趋势 | 依赖不存在的接口 | 每 5 分钟采样 `/auth/user/info` 的剩余流量，本地按天记录并绘图 |
| frpc 管理 | 全局单例、无守护、配置写在程序目录（只读安装目录会失败）、插件段导致崩溃 | 配置写用户数据目录（0600 + `.bak`）、TOML 结构化合并并剔除 `plugin`、异常退出自动重启（指数退避，最多 3 次）；修复启动时 `logf` 重入锁导致的死锁（启动后状态/日志接口卡死） |
| 客户端获取 | 依赖随包/预留的旧版 mefrpc，无校验 | **不再内置客户端**：每次启动隧道/点击下载时通过官方 `/public/downloads/resolve` 查询最新 `MEFrp-Core` 版本，与本地 `client.json` 比较后按需下载 ZIP、校验大小与 SHA-256、解压并原子替换；旧版保留为 `.old`；启动前自动停止旧进程以允许替换 |
| 外部依赖 | 依赖 jsDelivr/CDN，离线不可用 | Bootstrap/FontAwesome/Prism/marked/DOMPurify 全部本地 `vendor/` |
| 节点监控地图 | 内嵌的粗略多边形占位轮廓，中国/世界地图严重失真 | 改用本地矢量标准地图：`frontend/vendor/gr-map-data.js` 由标准 GeoJSON（DataV 中国分省，含台湾/港澳/九段线 + Natural Earth 世界陆地）预投影生成；中国页签带南海诸岛附图；节点按 `region` 分「中国/海外」，同城多节点聚合为 `城市 ×N`，标签自动避让并带引导线，点击多节点城市弹出节点列表 |
| 创建隧道界面 | 简单表单（名称/类型/本地地址端口/远程端口），缺少建站与高级选项 | 仿 ME Frp 官网 CreateProxy 页面重做：节点头（`#ID 名称`、简介、协议/带宽/端口范围标签、更换节点）、穿透类型 `TCP / UDP / 建站`、回源地址与对外协议（启用 SSL / 强制 HTTPS）、证书来源（自动 / 证书库与本次上传 / 服务器路径）、绑定域名、高级配置（传输协议 TCP/QUIC、Proxy Protocol、加密/压缩开关、HTTP Basic Auth / 访问密钥、访问授权、TOTP 动态码与免验证、HTTP 规则与请求头、Locations）、`获取空闲端口`；后端透传官网字段并新增 `/api/cert/list`、`/api/cert/create` |
| 用户中心 | 账户与安全为单列长列表；流量图图例固定写「MB」但坐标轴按 TB 显示；只画剩余流量 | 账户与安全改为通栏双列卡片；流量历史同时绘制「使用流量」（蓝）与「剩余流量」（橙）两条曲线；新增「单位」下拉（自动 / TB / GB / MB），Y 轴刻度、图例随之切换并动态留白避免裁切；范围与单位选择均为自定义圆角下拉菜单；后端按采样差值估算每日使用量（签到/充值导致的余额上升不计为使用） |
| 创建隧道入口 | 在节点监控页内嵌表单，点击节点后需向下滚动 | 独立「创建隧道」页面（侧边栏入口）：第一步按区域折叠选择节点（进入页面时三个区域默认全部折叠，按需展开），第二步填写表单；节点卡片/地图圆点点击直接跳转到表单页；「更换节点」回到选择步骤，「取消」返回节点监控 |
| 节点监控列表 | 所有节点平铺为一个长列表 | 卡片视图按 `中国大陆 / 中国香港/澳门/台湾地区 / 海外` 三组折叠（组头显示节点数与在线数，折叠状态记忆在本地；`region` 缺失的节点按名称/坐标推断归属） |
| 签到提示 | 仅显示上游返回的文案 | 解析签到文案中的流量（支持 `10 + 10 GB` 叠加形式），提示「签到成功！共获得 X 流量」 |
| 界面主题 | 默认极光紫渐变，观感偏艳丽；提供 8 套配色与大量自定义项 | 仅保留一套「Apple 风格」主题（参考 Apple HIG：SF/苹方字体栈、毛玻璃侧边栏、18px 圆角分组卡片、发丝分隔线、系统蓝 `#0071e3` / 深色 `#0a84ff`、胶囊/10px 圆角控件、聚焦光环）；支持右上角浅色 / 深色切换，登录页与主界面共用主题状态；侧边栏品牌改为客户端名称 `MeFrp-GR-Client` |
| 帮助中心 | 内置旧版链接与「企业微信群不可用」占位卡片 | 同步 ME Frp 官网「联系我们」最新内容：QQ 一群 / 二群 / 飞牛群（新链接 + 群号复制 + 加群须知确认）、用户支持邮箱、企业微信群（二维码弹窗 + 立即加入）、飞书群、官方文档（docs.mefrp.com）、第三方客户端与开放文档（apidoc.mefrp.com） |
| 节点监控 / 隧道管理 | 节点卡片与地图节点可跳转创建隧道；隧道列表带批量勾选与「批量导出图片」 | 节点监控仅展示节点状态（移除「创建隧道」按钮与地图节点创建入口，创建统一走侧边栏「创建隧道」）；移除隧道管理的批量导出图片按钮、勾选列与 html2canvas 依赖 |
| 系统公告 | 公告内图片无尺寸限制，长图会撑破卡片 | `.announcement-content img` 限制最大高度 300px / 最大宽度 100%、圆角与阴影，点击可弹出原图查看器（右上角悬浮关闭 + Esc/遮罩关闭） |
| 节点用户组标签 | 直接显示 `admin / sponsor / vip / default` 等英文 ID | `grGroupLabel()` 映射为中文：管理员 / 贡献者 / 高级会员 / 正式用户 / 未实名，并带悬停提示 |
| 关于面板 / 登录页 | 关于面板无 TPCA 项目入口；登录页「立即注册」指向旧地址 `console.mefrp.com/register` | 关于面板新增「ME-Frp TPCA 项目」链接 `https://mefrp-tpca.yealqp.cn`（走系统浏览器打开）；登录页「立即注册」改为 `https://www.mefrp.com/auth/register` 并通过 `openExternalLink` 打开 |
| 动效 | 切换生硬、缺少过渡 | 页面切换淡入上移、卡片/节点卡片/帮助卡片悬停轻抬、列表交错入场、按钮轻抬回弹、下拉菜单缩放淡入、弹窗/Toast 弹性动效、流量图渐进绘制，全部遵循 `prefers-reduced-motion` |
| 界面与交互 | 无托盘；退出登录无确认；创建隧道不显示节点负载；应用图标 / 登录页 / 侧边栏图标不一致；侧边栏固定宽度；登录页固定深色；系统原生标题栏 | 启动即有系统托盘（关闭窗口隐藏到托盘，托盘菜单可显示/隐藏/退出）；退出登录有 Apple 风格二次确认；创建隧道页与节点卡片/选择列表显示节点大概负载（`loadPercent`，缺失时按连接数估算）；统一使用应用图标（`build/appicon.png` → favicon / 登录页 / 侧边栏 / 托盘）；顶栏可折叠侧边栏为图标栏并记忆状态；登录页随浅色 / 深色同步切换；**自绘标题栏**（`Frameless: true` + `.gr-titlebar`：图标/客户端名/当前页面、拖拽区 `--wails-draggable: drag`、双击最大化、右侧最小化/最大化还原/关闭到托盘，浅/深色与登录页共用） |
| 运行方式 | Python 启动本地服务 + 跳转浏览器 | Go + Wails v3 原生窗口，前端资源内嵌进单个 exe，无本地监听端口 |

## 目录结构

```
MeFrp-GR-Client-V2.0.0/
├── main.go                 # Wails 应用入口：内嵌前端 + 挂载 /api + 窗口
├── main_test.go            # 内嵌资源与前端静态检查测试
├── wails.yaml              # Wails v3 (Wake) 构建配置
├── frontend/               # V1 前端（样式/主题保留，少量 JS 适配 v5）
│   ├── index.html
│   ├── diagnostic.html
│   ├── vendor/             # 本地化的 CSS/JS/字体
│   └── webfonts/
├── internal/
│   ├── api/                # 本地 HTTP 服务层（Wails 内部 /api 路由）
│   ├── config/             # 常量与数据目录 / mefrpc 路径解析
│   ├── frpc/               # mefrpc 进程守护、配置读写、官方客户端解析/下载/更新
│   ├── mefrp/              # ME Frp 5.0 API 客户端（UA/鉴权/WAF/401/429）
│   └── store/              # 加密 Token 存储、本地流量采样
├── build/appicon.png
├── docs/mefrp-v5-apidoc/   # ME Frp 5.0 官方 API 文档（离线副本）
└── V2.0.0-开发思路.md
```

## 运行

构建产物为单个 `bin/MeFrp-GR-Client.exe`，无需附带 `mefrpc.exe`：首次启动隧道时会自动从 ME Frp 官方接口下载当前平台的最新客户端到数据目录 `mefrp/`，之后每次启动都会检查更新。

- 系统要求：Windows 10/11 + WebView2 Runtime（Win11 自带，Win10 一般随 Edge 安装）。
- 双击 `bin/MeFrp-GR-Client.exe` 即可打开原生窗口。
- **账号密码登录**：输入 ME Frp 用户名/邮箱与密码，点击「登录」会自动打开人机验证窗口，完成验证后自动填入验证码并继续登录（也可点击右侧「自动验证」）。
- **Token 登录**：在 ME Frp 控制台获取访问令牌后粘贴登录。

### 数据目录

默认 `%APPDATA%\MeFrp-GR-Client\`（不写入安装目录）：

- `session.dat`：AES-GCM 加密的访问令牌（密钥 `key.bin`，权限 0600）
- `mefrp/mefrpc.exe` 与 `mefrp/client.json`：自动下载的最新官方客户端及其版本/哈希记录（旧版保留为 `.old`）
- `frpc.toml`（及 `.bak`）：生成的 frpc 配置
- `frpc.out.log`：mefrpc 子进程的 stdout/stderr 捕获文件（应用内「FRPC 日志」实时跟随该文件；超过 4 MB 自动重建）
- `traffic.json`：每日剩余流量采样（用于用户中心流量图）
- `wails.log`：Wails 运行日志（仅错误/警告级别，超过 1 MB 自动清理）

### 环境变量

| 变量 | 作用 |
| --- | --- |
| `MEFRP_DATA_DIR` | 覆盖数据目录 |
| `MEFRP_MEFRPC_DIR` | 指定客户端下载/安装目录（默认 `<数据目录>/mefrp`） |
| `MEFRP_MEFRPC_URL` | 跳过官方版本解析，直接从该地址下载（测试/私有镜像；支持直连二进制或 ZIP） |
| `MEFRP_MEFRPC_SHA256` | 配合 `MEFRP_MEFRPC_URL` 使用的期望 SHA-256（也可放在二进制旁的 `.sha256` 文件） |
| `MEFRP_WEBVIEW_ARGS` | 追加 WebView2 启动参数（空格分隔） |

> **窗口空白/黑屏？** 在受限沙箱、部分虚拟机或远程桌面环境中，Chromium 沙箱可能无法启动，导致 WebView2 渲染进程退出、窗口只显示背景色。此时设置 `MEFRP_WEBVIEW_ARGS=--no-sandbox` 后再启动即可；详情见 `wails.log` 中的 `webview2: process failed` 日志。
>
> **启动后立刻「已崩溃 (exit: 5)」且 `frpc.out.log` 为空？** 子进程在约 20 ms 内退出、没有任何输出，通常是运行环境（如自动化沙箱注入的 `tsbx.dll` 等钩子）拦截了本进程创建的子进程，而非隧道或配置问题。请直接在资源管理器里双击 `bin/MeFrp-GR-Client.exe` 运行；若仍复现，查看 `frpc.out.log` 与 `wails.log`。

## 从源码构建

需要 Go 1.26+ 与 Wails v3 CLI（`go install github.com/wailsapp/wails/v3/cmd/wails3@v3.1.0`）：

```bash
export WAILS_EXP_USE_WAKE=1
wails3 build
```

本地工具链位于仓库上级目录 `.tools/`（Go 1.27.5、wails3、GOPATH/GOCACHE），构建前可执行：

```bash
export PATH="$PWD/../.tools/go/bin:$PWD/../.tools/gopath/bin:$PATH"
export GOPATH="$PWD/../.tools/gopath" GOMODCACHE="$PWD/../.tools/gopath/pkg/mod" \
       GOCACHE="$PWD/../.tools/gocache" GOPROXY="https://goproxy.cn,direct"
```

> 也可以直接用系统安装的 Go 1.26+ 与 `wails3`，无需 `.tools` 目录。

## 测试

```bash
go vet ./...
go test ./...
```

- `internal/mefrp`：成功信封/请求头、WAF HTML 拦截、HTTP 401/信封 401、429 重试、GET 网络重试与 POST 不重试
- `internal/store`：Token 加密落盘/篡改失效、流量序列与持久化
- `internal/frpc`：配置原子写入与备份、启动前置校验、官方客户端解析/ZIP 解压/大小与 SHA-256 校验/版本缓存与更新、启动无死锁回归测试、日志环形缓冲与 ANSI 清理
- `internal/api`：基于 httptest 模拟 v5 上游，覆盖账号密码登录与验证码解码、创建/编辑/删除/启停/踢出隧道（含官网创建字段 `httpPlugin`/`transportProtocol`/`certId`/TOTP 等透传）、证书库列表与上传（`/cert/list`、`/cert/create`）、签到流量解析（`parseSignGain`，含 `10 + 10 GB` 叠加）、配置合并去 `plugin`、节点合并、公告（需 Token）/系统状态、应用内验证窗口与回退、外部链接校验、关闭回调、抽奖路由已移除等
- 根包：内嵌前端资源可访问、无外部 CDN 引用

## 已知限制

- **抽奖**：ME Frp 5.21 线上 `/auth/user/luckydraw` 返回 404，v2.0.0 已按要求移除抽奖模块。
- **人机验证**：官方第三方验证页输出 `Base64(token||client)`，有效期仅 3 分钟；应用内验证窗口需 WebView2 能访问 `www.mefrp.com` 与 `captcha.mefrp.com`。验证码通过注入脚本读取页面 `.token-input` 并上报本地回环地址自动填入；若页面改版导致捕获失败，可点击「复制验证码」由剪贴板监听兜底；应用内窗口加载失败时会回退到系统浏览器。
- **公告**：`/auth/notice`、`/auth/popupNotice` 线上要求登录 Token，未登录时客户端显示「暂无公告」，登录后自动加载。
- **Magic Link**：v5 文档标注暂未开放，前端保留入口并给出提示。
- **流量历史**：v5 没有用户流量历史接口，用户中心的曲线是本地每 5 分钟采样一次「剩余流量」得到的每日记录，首次运行只有当天数据。「使用流量」由同一天相邻采样差值累计得到（余额上升视为签到/充值，不计入使用）；旧记录则用相邻两天的余额下降量估算。
- **系统托盘**：关闭主窗口（含自绘标题栏的关闭按钮）只是隐藏到托盘（`Windows.DisableQuitOnLastWindowClosed=true` + `WindowClosing` 同步钩子拦截），请通过托盘菜单「退出 MeFrp-GR-Client」或控制面板「关闭程序」真正退出。
- **自绘标题栏**：主窗口为无边框窗口（保留系统阴影/圆角与边缘缩放），顶部 44px 标题栏由前端绘制，调用 `/api/window/minimise`、`/api/window/toggle_maximise`、`/api/window/close`、`/api/window/state` 控制窗口；拖拽区域依赖 Wails 运行时的 `--wails-draggable: drag`，双击拖拽区由 Wails 原生切换最大化。
- **节点负载**：创建隧道页显示的负载来自节点状态接口的 `loadPercent`（0-100），缺失时按 `curConns`/`onlineClient` 粗略估算；仅作参考。
- **节点地图**：离线本地矢量示意图（标准中国分省轮廓 + 世界陆地轮廓，含台湾、港澳、南海诸岛与九段线），不依赖在线瓦片或地图 SDK；仅用于展示节点大致位置与快捷创建隧道。
- **TOTP 访问策略**：客户端生成并展示 Base32 密钥（可复制/重新生成），不绘制二维码；请在认证器 App 中手动添加该密钥。需节点 Core ≥ 0.72.0。
- **证书库 / 本次上传**：通过官方 `/auth/cert/list`、`/auth/cert/create` 读写账号证书库，仅在「建站」且对外协议为 HTTPS 时可用。
- **mefrpc 下载**：客户端从官方接口 `/public/downloads/resolve` 获取（当前为 `MEFrp-Core` ZIP，约 7.9 MB），校验 `size`、`sha256` 与可执行文件魔数后安装；下载失败时启动接口会返回明确错误（不会退回旧的内置客户端）。
- 目前仅构建了 Windows 版本；`internal/frpc/proc_unix.go` 已为 Linux/macOS 预留进程组处理，但未做打包验证。
