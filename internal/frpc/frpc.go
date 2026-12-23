// Package frpc supervises the mefrpc child process and its TOML config.
package frpc

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Status is a snapshot of the supervisor state.
type Status struct {
	Running  bool `json:"running"`
	PID      int  `json:"pid"`
	ExitCode *int `json:"exit_code"`
}

// Manager owns a single mefrpc process.
type Manager struct {
	mu          sync.Mutex
	logMu       sync.Mutex
	dataDir     string
	mefrpcDir   string
	binName     string
	configPath  string
	cmd         *exec.Cmd
	running     bool
	exitCode    *int
	state       string
	stopping    bool
	stopCh      chan struct{}
	restarts    int
	maxRestarts int
	logs        []string
	lastIDs     []int
	httpClient  *http.Client
}

// New creates a manager writing its config into dataDir.
func New(dataDir, mefrpcDir, binName string) *Manager {
	return &Manager{
		dataDir:     dataDir,
		mefrpcDir:   mefrpcDir,
		binName:     binName,
		configPath:  filepath.Join(dataDir, "frpc.toml"),
		state:       "stopped",
		maxRestarts: 3,
		logs:        make([]string, 0, 256),
		httpClient:  &http.Client{Timeout: 180 * time.Second},
	}
}

// MefrpcPath returns the expected binary path.
func (m *Manager) MefrpcPath() string { return filepath.Join(m.mefrpcDir, m.binName) }

// MefrpcDir returns the directory containing mefrpc.
func (m *Manager) MefrpcDir() string { return m.mefrpcDir }

// ConfigPath returns the generated frpc.toml path.
func (m *Manager) ConfigPath() string { return m.configPath }

// Exists reports whether the mefrpc binary is present.
func (m *Manager) Exists() bool {
	st, err := os.Stat(m.MefrpcPath())
	return err == nil && !st.IsDir()
}

func (m *Manager) logf(format string, args ...any) {
	line := time.Now().Format("15:04:05") + " " + fmt.Sprintf(format, args...)
	m.logMu.Lock()
	m.logs = append(m.logs, line)
	if len(m.logs) > 2000 {
		m.logs = m.logs[len(m.logs)-2000:]
	}
	m.logMu.Unlock()
}

// Logs returns the most recent log lines (max 200).
func (m *Manager) Logs() []string {
	m.logMu.Lock()
	defer m.logMu.Unlock()
	n := len(m.logs)
	if n > 200 {
		n = 200
	}
	out := make([]string, n)
	copy(out, m.logs[len(m.logs)-n:])
	return out
}

// WriteConfig atomically replaces frpc.toml, keeping the previous version as .bak.
func (m *Manager) WriteConfig(content string) error {
	if err := os.MkdirAll(m.dataDir, 0o700); err != nil {
		return err
	}
	if old, err := os.ReadFile(m.configPath); err == nil && len(old) > 0 {
		_ = os.WriteFile(m.configPath+".bak", old, 0o600)
	}
	tmp := m.configPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.configPath)
}

// ReadConfig returns the current config file contents.
func (m *Manager) ReadConfig() (string, error) {
	b, err := os.ReadFile(m.configPath)
	return string(b), err
}

// Status returns the current process state.
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := Status{Running: m.running, ExitCode: m.exitCode}
	if m.running && m.cmd != nil && m.cmd.Process != nil {
		st.PID = m.cmd.Process.Pid
	}
	return st
}

// State returns the internal state name (stopped/starting/running/restarting/error).
func (m *Manager) State() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state
}

// Start stops any running instance and launches a new one.
func (m *Manager) Start(proxyIDs []int) (int, error) {
	m.stopInternal()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopping = false
	m.restarts = 0
	m.lastIDs = append([]int(nil), proxyIDs...)
	return m.startLocked()
}

func (m *Manager) startLocked() (int, error) {
	bin := m.MefrpcPath()
	if st, err := os.Stat(bin); err != nil || st.IsDir() {
		return 0, fmt.Errorf("找不到客户端程序: %s，请先下载 mefrpc", bin)
	}
	cfgInfo, err := os.Stat(m.configPath)
	if err != nil || cfgInfo.IsDir() {
		return 0, fmt.Errorf("配置文件不存在: %s，请先生成配置", m.configPath)
	}
	if cfgInfo.Size() == 0 {
		return 0, errors.New("配置文件为空，请检查隧道是否已正确创建并启用")
	}

	cmd := exec.Command(bin, "-c", m.configPath)
	cmd.Dir = m.mefrpcDir
	applySysProcAttr(cmd)

	// Capture stdout/stderr through a plain file instead of an os.Pipe.
	// With pipe-based capture (cmd.Stdout = &logWriter{}) a child started
	// after the previous one exited could die within ~25ms with exit code 5
	// and no output; redirecting to a file avoids the pipe handles entirely,
	// keeps a persistent capture (frpc.out.log) for troubleshooting, and the
	// tailer below feeds the same log lines into the in-app log viewer.
	logPath := m.childLogPath()
	offset := int64(0)
	if st, err := os.Stat(logPath); err == nil {
		if st.Size() > 4<<20 {
			_ = os.Remove(logPath) // keep the capture file bounded
		} else {
			offset = st.Size()
		}
	}
	out, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return 0, fmt.Errorf("创建客户端日志文件失败: %w", err)
	}
	cmd.Stdout = out
	cmd.Stderr = out
	if err := cmd.Start(); err != nil {
		out.Close()
		return 0, fmt.Errorf("启动 mefrpc 失败: %w", err)
	}
	// The child owns its own handle now; close the parent's copy.
	out.Close()

	m.cmd = cmd
	m.running = true
	m.exitCode = nil
	m.state = "running"
	m.stopCh = make(chan struct{})
	stopCh := m.stopCh
	pid := cmd.Process.Pid
	m.logf("[系统] 启动 %s -c %s (%d 个隧道, PID=%d)", bin, m.configPath, len(m.lastIDs), pid)

	done := make(chan struct{})
	finished := make(chan struct{})
	go m.tailChildLog(logPath, offset, done, finished)
	go m.waitLoop(cmd, stopCh, done, finished, time.Now())
	return pid, nil
}

// childLogPath is the file receiving mefrpc's stdout/stderr.
func (m *Manager) childLogPath() string { return filepath.Join(m.dataDir, "frpc.out.log") }

// tailChildLog follows the capture file from offset and turns new bytes into
// manager log lines. It keeps polling until done is closed (process exited),
// drains what is left and then closes finished.
func (m *Manager) tailChildLog(path string, offset int64, done <-chan struct{}, finished chan<- struct{}) {
	defer close(finished)
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return
		}
	}
	w := &logWriter{m: m, prefix: "输出"}
	buf := make([]byte, 32*1024)
	readOnce := func() bool {
		n, _ := f.Read(buf)
		if n > 0 {
			_, _ = w.Write(buf[:n])
			return true
		}
		return false
	}
	for {
		for readOnce() {
		}
		select {
		case <-done:
			// Drain everything the exited child flushed before closing its handles.
			for readOnce() {
			}
			w.flush()
			return
		case <-time.After(120 * time.Millisecond):
		}
	}
}

// logWriter turns a child process output stream into manager log lines.
type logWriter struct {
	m      *Manager
	prefix string
	mu     sync.Mutex
	buf    []byte
}

func (w *logWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf = append(w.buf, p...)
	for {
		i := bytes.IndexByte(w.buf, '\n')
		if i < 0 {
			break
		}
		line := strings.TrimRight(strings.TrimSuffix(string(w.buf[:i]), "\r"), " ")
		line = stripANSI(line)
		if line != "" {
			w.m.logf("[%s] %s", w.prefix, line)
		}
		w.buf = w.buf[i+1:]
	}
	if len(w.buf) > 64*1024 {
		w.flushLocked()
	}
	return len(p), nil
}

// flush emits a trailing line that was not terminated by a newline.
func (w *logWriter) flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.flushLocked()
}

func (w *logWriter) flushLocked() {
	if len(w.buf) == 0 {
		return
	}
	line := stripANSI(strings.TrimRight(string(w.buf), "\r\n "))
	if line != "" {
		w.m.logf("[%s] %s", w.prefix, line)
	}
	w.buf = w.buf[:0]
}

// stripANSI removes terminal color escape sequences (mefrpc prints colored
// log levels) so the in-app log viewer stays clean.
func stripANSI(s string) string {
	if !strings.ContainsRune(s, 0x1b) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			j := i + 2
			for j < len(s) && !(s[j] >= 'A' && s[j] <= 'Z') && !(s[j] >= 'a' && s[j] <= 'z') {
				j++
			}
			i = j
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func (m *Manager) waitLoop(cmd *exec.Cmd, stopCh chan struct{}, done chan struct{}, finished <-chan struct{}, started time.Time) {
	err := cmd.Wait()
	// The child has exited and closed its handles, so the capture file is
	// complete: let the tailer flush the remaining lines before we log the
	// exit itself.
	close(done)
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
	}
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else {
			code = -1
		}
	}

	m.mu.Lock()
	if m.cmd != cmd {
		// A newer process replaced this one; nothing to do.
		m.mu.Unlock()
		return
	}
	m.cmd = nil
	m.running = false
	c := code
	m.exitCode = &c
	stopping := m.stopping
	shouldRestart := !stopping && m.restarts < m.maxRestarts
	delay := time.Duration(0)
	if shouldRestart {
		m.restarts++
		delay = time.Duration(1<<uint(m.restarts)) * time.Second
		m.state = "restarting"
	} else if stopping {
		m.state = "stopped"
	} else {
		m.state = "error"
	}
	m.mu.Unlock()

	m.logf("[系统] mefrpc 已退出 (exit code=%d, 运行 %s)", code, time.Since(started).Round(time.Millisecond))
	if !shouldRestart {
		return
	}
	m.logf("[系统] 检测到异常退出，%s 后自动重启 (%d/%d)", delay, m.restarts, m.maxRestarts)
	select {
	case <-time.After(delay):
	case <-stopCh:
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopping || m.cmd != nil {
		return
	}
	if _, err := m.startLocked(); err != nil {
		m.state = "error"
		m.logf("[系统] 自动重启失败: %v", err)
	}
}

// Stop terminates the running process and disables auto-restart.
func (m *Manager) Stop() {
	m.stopInternal()
	m.mu.Lock()
	m.state = "stopped"
	m.mu.Unlock()
}

func (m *Manager) stopInternal() {
	m.mu.Lock()
	m.stopping = true
	if m.stopCh != nil {
		close(m.stopCh)
		m.stopCh = nil
	}
	cmd := m.cmd
	m.mu.Unlock()

	if cmd == nil || cmd.Process == nil {
		return
	}
	m.logf("[系统] 正在停止 mefrpc (PID=%d)...", cmd.Process.Pid)
	_ = terminateProcess(cmd)
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		m.mu.Lock()
		stillRunning := m.running && m.cmd == cmd
		m.mu.Unlock()
		if !stillRunning {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	m.logf("[系统] mefrpc 已强制停止")
}

// ---- official client download / update ----

// clientProductID is the ME Frp product id of the command-line client (mefrpc).
const clientProductID = "MEFrp-Core"

// ClientInfo describes the managed mefrpc binary after EnsureLatest.
type ClientInfo struct {
	Version string `json:"version"`
	Path    string `json:"path"`
	Size    int64  `json:"size"`
	SHA256  string `json:"sha256"`
	Updated bool   `json:"updated"`
}

type releaseInfo struct {
	Version     string
	DownloadURL string
	FileName    string
	SHA256      string
	Size        int64
}

type clientMeta struct {
	Version       string `json:"version"`
	ArchiveSHA256 string `json:"archive_sha256"` // hash of the downloaded archive, matches the official resolve value
	SHA256        string `json:"sha256"`         // hash of the installed executable
	Size          int64  `json:"size"`           // size of the installed executable
	Source        string `json:"source"`
	Updated       string `json:"updated_at"`
}

func (m *Manager) metaPath() string { return filepath.Join(m.mefrpcDir, "client.json") }

func (m *Manager) readMeta() clientMeta {
	var meta clientMeta
	if b, err := os.ReadFile(m.metaPath()); err == nil {
		_ = json.Unmarshal(b, &meta)
	}
	return meta
}

// LocalVersion returns the recorded version of the installed mefrpc binary
// (empty when the binary or its metadata is missing).
func (m *Manager) LocalVersion() string {
	if !m.Exists() {
		return ""
	}
	return m.readMeta().Version
}

// EnsureLatest installs the newest official ME Frp command-line client for the
// current platform into the managed directory. The release is resolved through
// the official API (or MEFRP_MEFRPC_URL for tests/private mirrors), compared
// with the recorded local version and SHA-256, and only downloaded when the
// binary is missing or outdated. Downloads are verified (size, SHA-256,
// executable magic) before atomically replacing the old binary.
func (m *Manager) EnsureLatest(ctx context.Context, apiBase, token, userAgent string) (ClientInfo, error) {
	if err := os.MkdirAll(m.mefrpcDir, 0o755); err != nil {
		return ClientInfo{}, err
	}
	rel, err := m.resolveRelease(ctx, apiBase, token, userAgent)
	if err != nil {
		return ClientInfo{}, err
	}
	target := m.MefrpcPath()
	if rel.SHA256 == "" {
		rel.SHA256 = expectedSHA256(target)
	}
	meta := m.readMeta()
	if st, err := os.Stat(target); err == nil && !st.IsDir() && st.Size() > 0 &&
		meta.Version != "" && meta.Version == rel.Version &&
		(rel.SHA256 == "" || strings.EqualFold(meta.ArchiveSHA256, rel.SHA256)) {
		return ClientInfo{Version: meta.Version, Path: target, Size: st.Size(), SHA256: meta.SHA256, Updated: false}, nil
	}

	binSize, binSum, archiveSum, err := m.downloadRelease(ctx, rel, target, userAgent)
	if err != nil {
		return ClientInfo{}, err
	}
	newMeta := clientMeta{
		Version:       rel.Version,
		ArchiveSHA256: archiveSum,
		SHA256:        binSum,
		Size:          binSize,
		Source:        rel.DownloadURL,
		Updated:       time.Now().Format(time.RFC3339),
	}
	if b, err := json.MarshalIndent(newMeta, "", "  "); err == nil {
		_ = os.WriteFile(m.metaPath(), b, 0o600)
	}
	m.logf("[系统] mefrpc 客户端已更新到 %s（%d 字节, sha256=%s）", rel.Version, binSize, shortHash(binSum))
	return ClientInfo{Version: rel.Version, Path: target, Size: binSize, SHA256: binSum, Updated: true}, nil
}

// updateInfo is the subset of /public/checkUpdate used by the frpc version
// manager and the "release info" endpoint.
type updateInfo struct {
	CurrentVersion string
	LatestVersion  string
	HasUpdate      bool
	DownloadURL    string
	FileName       string
	FileSize       int64
	Message        string
}

// CheckUpdate queries the official /public/checkUpdate endpoint for the
// MEFrp-Core client.
func (m *Manager) CheckUpdate(ctx context.Context, apiBase, token, userAgent, currentVersion string) (updateInfo, error) {
	currentVersion = strings.TrimSpace(currentVersion)
	if currentVersion == "" {
		currentVersion = "0.0.0"
	}
	if strings.TrimSpace(apiBase) == "" {
		return updateInfo{}, errors.New("未配置 ME Frp API 地址")
	}
	body, err := json.Marshal(map[string]any{
		"productId":      clientProductID,
		"currentVersion": currentVersion,
		"system":         runtime.GOOS,
		"arch":           runtime.GOARCH,
	})
	if err != nil {
		return updateInfo{}, err
	}
	endpoint := strings.TrimRight(apiBase, "/") + "/public/checkUpdate"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return updateInfo{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgent)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return updateInfo{}, fmt.Errorf("检查客户端更新失败: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return updateInfo{}, fmt.Errorf("读取更新信息失败: %w", err)
	}
	var env struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    struct {
			CurrentVersion string `json:"currentVersion"`
			LatestVersion  string `json:"latestVersion"`
			HasUpdate      bool   `json:"hasUpdate"`
			DownloadURL    string `json:"downloadUrl"`
			FileName       string `json:"fileName"`
			FileSize       int64  `json:"fileSize"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return updateInfo{}, fmt.Errorf("解析更新信息失败: HTTP %d %s", resp.StatusCode, shortText(raw))
	}
	if resp.StatusCode != http.StatusOK || env.Code != 200 {
		return updateInfo{}, fmt.Errorf("检查客户端更新失败: %s", defaultIfEmpty(env.Message, fmt.Sprintf("HTTP %d code=%d", resp.StatusCode, env.Code)))
	}
	return updateInfo{
		CurrentVersion: env.Data.CurrentVersion,
		LatestVersion:  env.Data.LatestVersion,
		HasUpdate:      env.Data.HasUpdate,
		DownloadURL:    env.Data.DownloadURL,
		FileName:       env.Data.FileName,
		FileSize:       env.Data.FileSize,
		Message:        env.Message,
	}, nil
}

// EnsureVersion installs a specific MEFrp-Core build ("0.72.0" or a full
// build id such as "0.72.0_20261208_3feb6cd1"). Empty or "latest" delegates
// to EnsureLatest.
func (m *Manager) EnsureVersion(ctx context.Context, apiBase, token, userAgent, version string) (ClientInfo, error) {
	version = strings.TrimSpace(version)
	if version == "" || strings.EqualFold(version, "latest") {
		return m.EnsureLatest(ctx, apiBase, token, userAgent)
	}
	if err := os.MkdirAll(m.mefrpcDir, 0o755); err != nil {
		return ClientInfo{}, err
	}
	if strings.TrimSpace(apiBase) == "" {
		return ClientInfo{}, errors.New("未配置 ME Frp API 地址")
	}
	rel := releaseInfo{Version: version}
	// When the requested version matches the latest release, checkUpdate gives
	// us the exact build id, download URL and expected file size.
	if info, err := m.CheckUpdate(ctx, apiBase, token, userAgent, version); err == nil && info.LatestVersion != "" {
		latest := info.LatestVersion
		if latest == version || strings.HasPrefix(latest, version+"_") || strings.HasPrefix(version, latest+"_") {
			if info.DownloadURL != "" {
				rel.Version = latest
				rel.DownloadURL = info.DownloadURL
				rel.FileName = info.FileName
				rel.Size = info.FileSize
			}
		}
	}
	if rel.DownloadURL == "" {
		q := url.Values{}
		q.Set("productId", clientProductID)
		q.Set("system", runtime.GOOS)
		q.Set("arch", runtime.GOARCH)
		q.Set("version", version)
		rel.DownloadURL = strings.TrimRight(apiBase, "/") + "/public/downloads/file?" + q.Encode()
	}

	target := m.MefrpcPath()
	meta := m.readMeta()
	if st, err := os.Stat(target); err == nil && !st.IsDir() && st.Size() > 0 &&
		meta.Version != "" && meta.Version == rel.Version {
		return ClientInfo{Version: meta.Version, Path: target, Size: st.Size(), SHA256: meta.SHA256, Updated: false}, nil
	}
	binSize, binSum, archiveSum, err := m.downloadRelease(ctx, rel, target, userAgent)
	if err != nil {
		return ClientInfo{}, err
	}
	newMeta := clientMeta{
		Version:       rel.Version,
		ArchiveSHA256: archiveSum,
		SHA256:        binSum,
		Size:          binSize,
		Source:        rel.DownloadURL,
		Updated:       time.Now().Format(time.RFC3339),
	}
	if b, err := json.MarshalIndent(newMeta, "", "  "); err == nil {
		_ = os.WriteFile(m.metaPath(), b, 0o600)
	}
	m.logf("[系统] mefrpc 客户端已切换到 %s（%d 字节, sha256=%s）", rel.Version, binSize, shortHash(binSum))
	return ClientInfo{Version: rel.Version, Path: target, Size: binSize, SHA256: binSum, Updated: true}, nil
}

// resolveRelease asks the official API for the download path of the newest
// MEFrp-Core build for this OS/architecture.
func (m *Manager) resolveRelease(ctx context.Context, apiBase, token, userAgent string) (releaseInfo, error) {
	if u := strings.TrimSpace(os.Getenv("MEFRP_MEFRPC_URL")); u != "" {
		return releaseInfo{
			Version:     "custom",
			DownloadURL: u,
			SHA256:      strings.ToLower(strings.TrimSpace(os.Getenv("MEFRP_MEFRPC_SHA256"))),
		}, nil
	}
	if strings.TrimSpace(apiBase) == "" {
		return releaseInfo{}, errors.New("未配置 ME Frp API 地址")
	}
	q := url.Values{}
	q.Set("productId", clientProductID)
	q.Set("system", runtime.GOOS)
	q.Set("arch", runtime.GOARCH)
	endpoint := strings.TrimRight(apiBase, "/") + "/public/downloads/resolve?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return releaseInfo{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return releaseInfo{}, fmt.Errorf("查询最新客户端版本失败: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return releaseInfo{}, fmt.Errorf("读取客户端版本信息失败: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return releaseInfo{}, fmt.Errorf("查询最新客户端版本失败: HTTP %d %s", resp.StatusCode, shortText(raw))
	}
	var env struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    struct {
			DownloadPath string `json:"downloadPath"`
			FileName     string `json:"fileName"`
			SHA256       string `json:"sha256"`
			Size         int64  `json:"size"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return releaseInfo{}, fmt.Errorf("解析客户端版本信息失败: %w", err)
	}
	if env.Code != 200 {
		return releaseInfo{}, fmt.Errorf("查询最新客户端版本失败: %s", defaultIfEmpty(env.Message, fmt.Sprintf("code=%d", env.Code)))
	}
	if env.Data.DownloadPath == "" {
		return releaseInfo{}, errors.New("官方接口未返回客户端下载地址")
	}
	dl := env.Data.DownloadPath
	if !strings.HasPrefix(dl, "http://") && !strings.HasPrefix(dl, "https://") {
		dl = strings.TrimRight(apiBase, "/") + "/" + strings.TrimLeft(dl, "/")
	}
	return releaseInfo{
		Version:     versionFromRelease(env.Data.FileName, env.Data.DownloadPath),
		DownloadURL: dl,
		FileName:    env.Data.FileName,
		SHA256:      strings.ToLower(strings.TrimSpace(env.Data.SHA256)),
		Size:        env.Data.Size,
	}, nil
}

// versionFromRelease derives the client version from the resolve response,
// e.g. fileName "mefrpc_windows_amd64_0.72.0_20261208_3feb6cd1.zip" or the
// "version" query parameter of downloadPath.
func versionFromRelease(fileName, downloadPath string) string {
	if u, err := url.Parse(downloadPath); err == nil {
		if v := u.Query().Get("version"); v != "" {
			return v
		}
	}
	base := path.Base(strings.ReplaceAll(fileName, "\\", "/"))
	name := strings.TrimSuffix(base, path.Ext(base))
	// e.g. mefrpc_windows_amd64_0.72.0_20261208_3feb6cd1 -> 0.72.0_20261208_3feb6cd1
	parts := strings.Split(name, "_")
	if len(parts) >= 4 && parts[0] == "mefrpc" {
		return strings.Join(parts[3:], "_")
	}
	return "unknown"
}

// downloadRelease fetches, verifies and installs the release. It returns the
// installed binary's size and SHA-256 plus the SHA-256 of the downloaded
// archive (the value published by the resolve API).
func (m *Manager) downloadRelease(ctx context.Context, rel releaseInfo, target, userAgent string) (int64, string, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rel.DownloadURL, nil)
	if err != nil {
		return 0, "", "", err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return 0, "", "", fmt.Errorf("下载 mefrpc 客户端失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg := ""
		if b, err := io.ReadAll(io.LimitReader(resp.Body, 2048)); err == nil {
			var env struct {
				Message string `json:"message"`
			}
			if json.Unmarshal(b, &env) == nil && strings.TrimSpace(env.Message) != "" {
				msg = env.Message
			} else {
				msg = shortText(b)
			}
		}
		if msg != "" {
			return 0, "", "", fmt.Errorf("下载 mefrpc 客户端失败: HTTP %d %s", resp.StatusCode, msg)
		}
		return 0, "", "", fmt.Errorf("下载 mefrpc 客户端失败: HTTP %d", resp.StatusCode)
	}

	download := target + ".download"
	f, err := os.Create(download)
	if err != nil {
		return 0, "", "", err
	}
	written, copyErr := io.Copy(f, io.LimitReader(resp.Body, 256<<20))
	closeErr := f.Close()
	if copyErr != nil || closeErr != nil {
		_ = os.Remove(download)
		return 0, "", "", fmt.Errorf("下载中断: %v", copyErr)
	}
	if resp.ContentLength > 0 && written != resp.ContentLength {
		_ = os.Remove(download)
		return 0, "", "", fmt.Errorf("下载不完整: %d/%d", written, resp.ContentLength)
	}
	if rel.Size > 0 && written != rel.Size {
		_ = os.Remove(download)
		return 0, "", "", fmt.Errorf("下载大小与官方信息不一致: 期望 %d，实际 %d", rel.Size, written)
	}
	archiveSum, err := sha256File(download)
	if err != nil {
		_ = os.Remove(download)
		return 0, "", "", err
	}
	if rel.SHA256 != "" && !strings.EqualFold(archiveSum, rel.SHA256) {
		_ = os.Remove(download)
		return 0, "", "", fmt.Errorf("SHA-256 校验失败：期望 %s，实际 %s", shortHash(rel.SHA256), shortHash(archiveSum))
	}

	staged := target + ".new"
	_ = os.Remove(staged)
	if isZipFile(download) {
		if err := extractBinaryFromZip(download, m.binName, staged); err != nil {
			_ = os.Remove(download)
			return 0, "", "", err
		}
		_ = os.Remove(download)
	} else if err := os.Rename(download, staged); err != nil {
		_ = os.Remove(download)
		return 0, "", "", err
	}
	info, err := os.Stat(staged)
	if err != nil {
		_ = os.Remove(staged)
		return 0, "", "", err
	}
	if err := verifyBinary(staged, info.Size()); err != nil {
		_ = os.Remove(staged)
		return 0, "", "", err
	}
	binSum, err := sha256File(staged)
	if err != nil {
		_ = os.Remove(staged)
		return 0, "", "", err
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(staged, 0o755)
	}
	// Keep the previous binary as .old for troubleshooting.
	if _, err := os.Stat(target); err == nil {
		_ = os.Remove(target + ".old")
		_ = os.Rename(target, target+".old")
	}
	if err := os.Rename(staged, target); err != nil {
		_ = os.Remove(staged)
		return 0, "", "", fmt.Errorf("替换 mefrpc 客户端失败（若旧客户端仍在运行请先停止）: %w", err)
	}
	return info.Size(), binSum, archiveSum, nil
}

func isZipFile(p string) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	magic := make([]byte, 4)
	if _, err := io.ReadFull(f, magic); err != nil {
		return false
	}
	return magic[0] == 'P' && magic[1] == 'K' && magic[2] == 3 && magic[3] == 4
}

func extractBinaryFromZip(zipPath, binName, dest string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return fmt.Errorf("客户端压缩包无法打开: %w", err)
	}
	defer zr.Close()
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		base := path.Base(strings.ReplaceAll(f.Name, "\\", "/"))
		match := base == binName
		if runtime.GOOS == "windows" {
			match = strings.EqualFold(base, binName)
		}
		if !match {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return fmt.Errorf("读取压缩包中的 %s 失败: %w", f.Name, err)
		}
		out, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o700)
		if err != nil {
			rc.Close()
			return err
		}
		_, copyErr := io.Copy(out, io.LimitReader(rc, 256<<20))
		closeErr := out.Close()
		rc.Close()
		if copyErr != nil {
			_ = os.Remove(dest)
			return fmt.Errorf("解压 %s 失败: %w", f.Name, copyErr)
		}
		if closeErr != nil {
			_ = os.Remove(dest)
			return closeErr
		}
		return nil
	}
	return fmt.Errorf("客户端压缩包中未找到 %s", binName)
}

func verifyBinary(p string, size int64) error {
	if size < 512*1024 {
		return fmt.Errorf("体积异常（仅 %d 字节），疑似下载到错误文件", size)
	}
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	magic := make([]byte, 4)
	if _, err := io.ReadFull(f, magic); err != nil {
		return err
	}
	if string(magic[:2]) != "MZ" && string(magic) != "\x7fELF" {
		return fmt.Errorf("不是可执行文件（魔数 %q）", magic)
	}
	return nil
}

func expectedSHA256(target string) string {
	if v := strings.TrimSpace(strings.ToLower(os.Getenv("MEFRP_MEFRPC_SHA256"))); v != "" {
		return v
	}
	b, err := os.ReadFile(target + ".sha256")
	if err != nil {
		return ""
	}
	fields := strings.Fields(string(b))
	if len(fields) == 0 {
		return ""
	}
	return strings.ToLower(fields[0])
}

func sha256File(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func shortHash(s string) string {
	if len(s) > 16 {
		return s[:16]
	}
	return s
}

func shortText(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}

func defaultIfEmpty(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}
