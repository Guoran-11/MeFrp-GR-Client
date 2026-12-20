# MeFrp-GR-Client v2.0.0

基于 **Go + Wails v3** 的 ME Frp 5.0 原生桌面客户端：保留 V1 的前端样式与主题，运行时直接打开原生窗口（不再跳转浏览器、不占用本地端口），并修复了 V1 在 ME Frp v5 API 下的核心问题。

## 相比 V1 的核心修复

| 类别 | V1 问题 | V2 方案 |
| --- | --- | --- |
| API 路径 | 部分接口仍按旧版路径调用（`/system/status`、`/proxy/config/single` 等） | 全部对齐 ME Frp 5.0 文档，集中封装在 `internal/mefrp` |
| 公告 | 重要公告/系统公告硬编码在 HTML | 动态请求 `/auth/notice`、`/auth/popupNotice`（携带用户 Token），Markdown 渲染 + DOMPurify 清洗；重要公告同一内容只弹一次 |
| 创建隧道 | 字段缺失/格式错误（`domain` 需 JSON 数组字符串、HTTP 无 `remotePort`、缺 `headerXFromWhere`/`proxyProtocolVersion`、未带 `isDisabled`） | `buildCreatePayload` 统一规整，创建后调用 `toggle` 启用 |
| 编辑隧道 | 前端没有编辑入口 | 隧道列表新增编辑按钮 + 编辑弹窗，调用 `/auth/proxy/update` |
| 会话安全 | Token 写入浏览器 Cookie（Base64，明文可解），明文密码缓存 | Token 由 Go 端持有，AES-GCM 加密存盘（`session.dat`），无明文密码 |
| 刷新 Token | 调用了 tokenReset，直接作废访问密钥 | 不再调用上游，提示令牌长期有效 |
| 人机验证 | 验证码格式与 v5 不匹配；打开浏览器后剪贴板自动读取时机不对导致提交旧内容/失效 | 应用内新窗口打开官方验证页面 `/3rdparty/captcha?client=MeFrp-GR-Client`（失败回退系统浏览器）；剪贴板监听只接受合法验证码且与打开前内容不同；后端容错解码 Base64（换行/空格/URL-safe/无填充/裸 token）后传 `captchaToken` |
| 抽奖 | 按旧接口连抽 8 次（线上 5.21 已下线该接口） | 按要求整体移除抽奖模块（导航、页面、脚本与后端路由），不再请求 `/auth/user/luckydraw` |
| 流量趋势 | 依赖不存在的接口 | 每 5 分钟采样 `/auth/user/info` 的剩余流量，本地按天记录并绘图 |
| frpc 管理 | 全局单例、无守护、配置写在程序目录（只读安装目录会失败）、插件段导致崩溃 | 配置写用户数据目录（0600 + `.bak`）、TOML 结构化合并并剔除 `plugin`、异常退出自动重启（指数退避，最多 3 次）；修复启动时 `logf` 重入锁导致的死锁（启动后状态/日志接口卡死） |
| 客户端获取 | 依赖随包/预留的旧版 mefrpc，无校验 | **不再内置客户端**：每次启动隧道/点击下载时通过官方 `/public/downloads/resolve` 查询最新 `MEFrp-Core` 版本，与本地 `client.json` 比较后按需下载 ZIP、校验大小与 SHA-256、解压并原子替换；旧版保留为 `.old`；启动前自动停止旧进程以允许替换 |
| 外部依赖 | 依赖 jsDelivr/CDN，离线不可用 | Bootstrap/FontAwesome/Prism/marked/DOMPurify 全部本地 `vendor/` |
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
- **账号密码登录**：输入 ME Frp 用户名/邮箱与密码，点击「打开验证页面」完成人机验证并复制验证码（回到主窗口会自动读取剪贴板填入，也可手动粘贴），提交即可登录。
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
- `internal/api`：基于 httptest 模拟 v5 上游，覆盖账号密码登录与验证码解码、创建/编辑/删除/启停/踢出隧道、配置合并去 `plugin`、节点合并、签到、公告（需 Token）/系统状态、应用内验证窗口与回退、外部链接校验、关闭回调、抽奖路由已移除等
- 根包：内嵌前端资源可访问、无外部 CDN 引用

## 已知限制

- **抽奖**：ME Frp 5.21 线上 `/auth/user/luckydraw` 返回 404，v2.0.0 已按要求移除抽奖模块。
- **人机验证**：官方第三方验证页输出 `Base64(token||client)`，有效期仅 3 分钟；应用内验证窗口需 WebView2 能访问 `www.mefrp.com` 与 `captcha.mefrp.com`，若应用内窗口加载失败会自动回退到系统浏览器。
- **公告**：`/auth/notice`、`/auth/popupNotice` 线上要求登录 Token，未登录时客户端显示「暂无公告」，登录后自动加载。
- **Magic Link**：v5 文档标注暂未开放，前端保留入口并给出提示。
- **流量历史**：v5 没有用户流量历史接口，用户中心的曲线是本地每 5 分钟采样一次「剩余流量」得到的每日记录，首次运行只有当天数据。
- **mefrpc 下载**：客户端从官方接口 `/public/downloads/resolve` 获取（当前为 `MEFrp-Core` ZIP，约 7.9 MB），校验 `size`、`sha256` 与可执行文件魔数后安装；下载失败时启动接口会返回明确错误（不会退回旧的内置客户端）。
- 目前仅构建了 Windows 版本；`internal/frpc/proc_unix.go` 已为 Linux/macOS 预留进程组处理，但未做打包验证。
