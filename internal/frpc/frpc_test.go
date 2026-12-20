package frpc

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestMain lets the test binary double as a long-running fake mefrpc when the
// MEFRP_FAKE_MEFRPC env var is set (used by TestStartDoesNotDeadlock).
func TestMain(m *testing.M) {
	if os.Getenv("MEFRP_FAKE_MEFRPC") == "1" {
		fmt.Println("fake mefrpc started")
		time.Sleep(60 * time.Second)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestWriteConfigBacksUpPrevious(t *testing.T) {
	dir := t.TempDir()
	m := New(dir, filepath.Join(dir, "mefrp"), "mefrpc")
	if err := m.WriteConfig("v1"); err != nil {
		t.Fatalf("WriteConfig(v1): %v", err)
	}
	if got, _ := m.ReadConfig(); got != "v1" {
		t.Fatalf("ReadConfig = %q", got)
	}
	if err := m.WriteConfig("v2"); err != nil {
		t.Fatalf("WriteConfig(v2): %v", err)
	}
	if got, _ := m.ReadConfig(); got != "v2" {
		t.Fatalf("ReadConfig = %q", got)
	}
	bak, err := os.ReadFile(m.ConfigPath() + ".bak")
	if err != nil {
		t.Fatalf("backup missing: %v", err)
	}
	if string(bak) != "v1" {
		t.Fatalf("backup = %q, want v1", bak)
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(m.ConfigPath())
		if st.Mode().Perm() != 0o600 {
			t.Errorf("config perm = %o, want 600", st.Mode().Perm())
		}
	}
}

func TestStartValidationErrors(t *testing.T) {
	dir := t.TempDir()
	meDir := filepath.Join(dir, "mefrp")
	m := New(filepath.Join(dir, "data"), meDir, "mefrpc.exe")

	if _, err := m.Start([]int{1}); err == nil || !strings.Contains(err.Error(), "找不到客户端程序") {
		t.Fatalf("expected missing binary error, got %v", err)
	}
	if m.Exists() {
		t.Fatal("Exists() should be false")
	}

	if err := os.MkdirAll(meDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.MefrpcPath(), []byte("not a real binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if !m.Exists() {
		t.Fatal("Exists() should be true")
	}
	if _, err := m.Start([]int{1}); err == nil || !strings.Contains(err.Error(), "配置文件不存在") {
		t.Fatalf("expected missing config error, got %v", err)
	}
	if err := m.WriteConfig(""); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start([]int{1}); err == nil || !strings.Contains(err.Error(), "配置文件为空") {
		t.Fatalf("expected empty config error, got %v", err)
	}
	if err := m.WriteConfig("serverAddr = \"127.0.0.1\"\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start([]int{1}); err == nil {
		t.Fatal("expected launch failure with fake binary")
	}
	st := m.Status()
	if st.Running || st.PID != 0 {
		t.Fatalf("status after failed start = %+v", st)
	}
}

// TestStartDoesNotDeadlock guards the regression where Start held m.mu while
// startLocked called logf (which locked m.mu again), freezing every later
// frpc request (start/status/logs) until the app was restarted.
func TestStartDoesNotDeadlock(t *testing.T) {
	if testing.Short() {
		t.Skip("spawns a helper process")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	meDir := filepath.Join(dir, "mefrp")
	if err := os.MkdirAll(meDir, 0o755); err != nil {
		t.Fatal(err)
	}
	binName := "mefrpc.exe"
	if runtime.GOOS != "windows" {
		binName = "mefrpc"
	}
	if err := os.WriteFile(filepath.Join(meDir, binName), raw, 0o755); err != nil {
		t.Fatal(err)
	}
	m := New(filepath.Join(dir, "data"), meDir, binName)
	if err := m.WriteConfig("serverAddr = \"127.0.0.1\"\nserverPort = 1\n"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MEFRP_FAKE_MEFRPC", "1")

	done := make(chan struct{})
	var pid int
	var startErr error
	go func() {
		pid, startErr = m.Start([]int{1, 2})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Start deadlocked")
	}
	if startErr != nil {
		t.Fatalf("Start: %v", startErr)
	}
	if pid <= 0 {
		t.Fatalf("pid = %d", pid)
	}
	defer m.Stop()

	// Status/Logs/State must answer immediately while the process is running.
	answered := make(chan struct{})
	go func() {
		st := m.Status()
		if !st.Running || st.PID != pid {
			t.Errorf("status = %+v, want running pid %d", st, pid)
		}
		logs := m.Logs()
		if len(logs) == 0 || !strings.Contains(strings.Join(logs, "\n"), "启动") {
			t.Errorf("logs missing startup line: %v", logs)
		}
		if s := m.State(); s != "running" {
			t.Errorf("state = %q, want running", s)
		}
		close(answered)
	}()
	select {
	case <-answered:
	case <-time.After(5 * time.Second):
		t.Fatal("Status/Logs deadlocked after Start")
	}

	stopDone := make(chan struct{})
	go func() {
		m.Stop()
		close(stopDone)
	}()
	select {
	case <-stopDone:
	case <-time.After(10 * time.Second):
		t.Fatal("Stop deadlocked")
	}
	if st := m.Status(); st.Running {
		t.Fatalf("still running after Stop: %+v", st)
	}
	if s := m.State(); s != "stopped" {
		t.Errorf("state after Stop = %q", s)
	}
}

// TestRestartAfterStop guards the regression where the first mefrpc child ran
// fine but every child started after it exited died within ~25ms with exit
// code 5. The cause was capturing stdout/stderr through os.Pipe from the
// Wails app; output is now captured through a file that a tailer follows.
func TestRestartAfterStop(t *testing.T) {
	if testing.Short() {
		t.Skip("spawns a helper process")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	meDir := filepath.Join(dir, "mefrp")
	if err := os.MkdirAll(meDir, 0o755); err != nil {
		t.Fatal(err)
	}
	binName := "mefrpc.exe"
	if runtime.GOOS != "windows" {
		binName = "mefrpc"
	}
	if err := os.WriteFile(filepath.Join(meDir, binName), raw, 0o755); err != nil {
		t.Fatal(err)
	}
	m := New(filepath.Join(dir, "data"), meDir, binName)
	if err := m.WriteConfig("serverAddr = \"127.0.0.1\"\nserverPort = 1\n"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MEFRP_FAKE_MEFRPC", "1")

	countLogs := func(sub string) int {
		n := 0
		for _, line := range m.Logs() {
			if strings.Contains(line, sub) {
				n++
			}
		}
		return n
	}
	waitLogs := func(want int) {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if countLogs("fake mefrpc started") >= want {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("child output not captured (want %d lines), logs=%v", want, m.Logs())
	}

	for i := 1; i <= 3; i++ {
		pid, err := m.Start([]int{1})
		if err != nil {
			t.Fatalf("start #%d: %v", i, err)
		}
		if pid <= 0 {
			t.Fatalf("start #%d: pid=%d", i, pid)
		}
		waitLogs(i)
		if st := m.Status(); !st.Running || st.PID != pid {
			t.Fatalf("start #%d: status=%+v", i, st)
		}
		m.Stop()
		if st := m.Status(); st.Running {
			t.Fatalf("stop #%d: still running %+v", i, st)
		}
		if s := m.State(); s != "stopped" {
			t.Fatalf("stop #%d: state=%q", i, s)
		}
	}
}

func TestLogsRingCap(t *testing.T) {
	m := New(t.TempDir(), t.TempDir(), "mefrpc")
	for i := 0; i < 260; i++ {
		m.logf("line %d", i)
	}
	logs := m.Logs()
	if len(logs) != 200 {
		t.Fatalf("len(logs) = %d, want 200", len(logs))
	}
	if !strings.Contains(logs[0], "line 60") || !strings.Contains(logs[199], "line 259") {
		t.Errorf("unexpected window: first=%q last=%q", logs[0], logs[199])
	}
}

// ---- release download tests ----

func fakeBinary(size int, fill byte) []byte {
	b := bytes.Repeat([]byte{fill}, size)
	b[0], b[1] = 'M', 'Z'
	return b
}

func makeZip(name string, content []byte) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create(name)
	if err != nil {
		panic(err)
	}
	if _, err := w.Write(content); err != nil {
		panic(err)
	}
	if err := zw.Close(); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

func platformBinName() string {
	if runtime.GOOS == "windows" {
		return "mefrpc.exe"
	}
	return "mefrpc"
}

type fakeReleaseServer struct {
	server    *httptest.Server
	zipData   []byte
	version   string
	fileName  string
	sha256    string
	size      int64
	fileHits  int32
	resolveN  int32
	lastQuery string
	lastAuth  string
}

func newFakeReleaseServer(t *testing.T, version string, binContent []byte) *fakeReleaseServer {
	t.Helper()
	f := &fakeReleaseServer{}
	f.setRelease(version, binContent)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/public/downloads/resolve", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&f.resolveN, 1)
		f.lastQuery = r.URL.RawQuery
		f.lastAuth = r.Header.Get("Authorization")
		if r.Header.Get("User-Agent") == "" {
			t.Error("resolve request missing User-Agent")
		}
		path := "/public/downloads/file?productId=MEFrp-Core&version=" + f.version
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code":    200,
			"message": "获取下载信息成功",
			"data": map[string]any{
				"downloadPath": path,
				"fileName":     f.fileName,
				"sha256":       f.sha256,
				"size":         f.size,
			},
		})
	})
	mux.HandleFunc("/api/public/downloads/file", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&f.fileHits, 1)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", fmt.Sprint(len(f.zipData)))
		_, _ = w.Write(f.zipData)
	})
	mux.HandleFunc("/api/direct/mefrpc.bin", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&f.fileHits, 1)
		atomic.AddInt32(&f.resolveN, 0)
		w.Header().Set("Content-Length", fmt.Sprint(len(binContent)))
		_, _ = w.Write(binContent)
	})
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeReleaseServer) setRelease(version string, binContent []byte) {
	z := makeZip("mefrpc_"+runtime.GOOS+"_"+runtime.GOARCH+"_"+version+"/"+platformBinName(), binContent)
	sum := sha256.Sum256(z)
	f.zipData = z
	f.version = version
	f.fileName = "mefrpc_" + runtime.GOOS + "_" + runtime.GOARCH + "_" + version + ".zip"
	f.sha256 = hex.EncodeToString(sum[:])
	f.size = int64(len(z))
}

func TestEnsureLatestDownloadsZipAndSkipsWhenCurrent(t *testing.T) {
	t.Setenv("MEFRP_MEFRPC_URL", "")
	t.Setenv("MEFRP_MEFRPC_SHA256", "")
	content := fakeBinary(600*1024, 0x41)
	srv := newFakeReleaseServer(t, "0.72.0_20261208_test", content)

	dir := t.TempDir()
	m := New(filepath.Join(dir, "data"), filepath.Join(dir, "mefrp"), platformBinName())

	info, err := m.EnsureLatest(context.Background(), srv.server.URL+"/api", "tok-123", "TestUA/1.0")
	if err != nil {
		t.Fatalf("EnsureLatest: %v", err)
	}
	if !info.Updated || info.Version != "0.72.0_20261208_test" {
		t.Fatalf("info = %+v", info)
	}
	if info.Path != m.MefrpcPath() || info.Size != int64(len(content)) {
		t.Fatalf("unexpected path/size: %+v", info)
	}
	wantBinSum := sha256.Sum256(content)
	if info.SHA256 != hex.EncodeToString(wantBinSum[:]) {
		t.Errorf("binary sha = %s", info.SHA256)
	}
	got, err := os.ReadFile(m.MefrpcPath())
	if err != nil || !bytes.Equal(got, content) {
		t.Fatalf("installed binary mismatch, err=%v len=%d", err, len(got))
	}
	if _, err := os.Stat(m.MefrpcPath() + ".download"); !os.IsNotExist(err) {
		t.Error("temp download file should be removed")
	}
	if got := m.LocalVersion(); got != "0.72.0_20261208_test" {
		t.Errorf("LocalVersion = %q", got)
	}
	if srv.lastAuth != "Bearer tok-123" {
		t.Errorf("resolve Authorization = %q", srv.lastAuth)
	}
	if !strings.Contains(srv.lastQuery, "productId=MEFrp-Core") ||
		!strings.Contains(srv.lastQuery, "system="+runtime.GOOS) ||
		!strings.Contains(srv.lastQuery, "arch="+runtime.GOARCH) {
		t.Errorf("resolve query = %q", srv.lastQuery)
	}
	if hits := atomic.LoadInt32(&srv.fileHits); hits != 1 {
		t.Errorf("file hits = %d, want 1", hits)
	}

	// Second call: already current, no download.
	info2, err := m.EnsureLatest(context.Background(), srv.server.URL+"/api", "tok-123", "TestUA/1.0")
	if err != nil {
		t.Fatalf("EnsureLatest(2): %v", err)
	}
	if info2.Updated {
		t.Fatalf("expected no update, got %+v", info2)
	}
	if hits := atomic.LoadInt32(&srv.fileHits); hits != 1 {
		t.Errorf("file hits after up-to-date check = %d, want 1", hits)
	}
	if n := atomic.LoadInt32(&srv.resolveN); n != 2 {
		t.Errorf("resolve calls = %d, want 2", n)
	}
}

func TestEnsureLatestUpdatesOutdatedClient(t *testing.T) {
	t.Setenv("MEFRP_MEFRPC_URL", "")
	t.Setenv("MEFRP_MEFRPC_SHA256", "")
	oldContent := fakeBinary(600*1024, 0x41)
	newContent := fakeBinary(650*1024, 0x42)
	srv := newFakeReleaseServer(t, "0.72.0_old", oldContent)

	dir := t.TempDir()
	m := New(filepath.Join(dir, "data"), filepath.Join(dir, "mefrp"), platformBinName())
	if _, err := m.EnsureLatest(context.Background(), srv.server.URL+"/api", "tok", "ua"); err != nil {
		t.Fatalf("first EnsureLatest: %v", err)
	}

	// Server publishes a newer client.
	srv.setRelease("0.72.1_new", newContent)
	info, err := m.EnsureLatest(context.Background(), srv.server.URL+"/api", "tok", "ua")
	if err != nil {
		t.Fatalf("second EnsureLatest: %v", err)
	}
	if !info.Updated || info.Version != "0.72.1_new" {
		t.Fatalf("expected update, got %+v", info)
	}
	got, _ := os.ReadFile(m.MefrpcPath())
	if !bytes.Equal(got, newContent) {
		t.Fatal("binary was not replaced with the new release")
	}
	oldBin, err := os.ReadFile(m.MefrpcPath() + ".old")
	if err != nil || !bytes.Equal(oldBin, oldContent) {
		t.Errorf("expected previous binary in .old, err=%v", err)
	}
	if hits := atomic.LoadInt32(&srv.fileHits); hits != 2 {
		t.Errorf("file hits = %d, want 2", hits)
	}
}

func TestEnsureLatestRejectsBadHashOrSize(t *testing.T) {
	t.Setenv("MEFRP_MEFRPC_URL", "")
	t.Setenv("MEFRP_MEFRPC_SHA256", "")
	content := fakeBinary(600*1024, 0x43)
	srv := newFakeReleaseServer(t, "0.73.0_test", content)

	dir := t.TempDir()
	m := New(filepath.Join(dir, "data"), filepath.Join(dir, "mefrp"), platformBinName())

	// Wrong SHA-256.
	srv.sha256 = strings.Repeat("0", 64)
	if _, err := m.EnsureLatest(context.Background(), srv.server.URL+"/api", "tok", "ua"); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("expected SHA-256 error, got %v", err)
	}
	if m.Exists() {
		t.Fatal("binary must not exist after hash mismatch")
	}

	// Wrong size.
	srv.setRelease("0.73.0_test", content)
	srv.size = 12345
	if _, err := m.EnsureLatest(context.Background(), srv.server.URL+"/api", "tok", "ua"); err == nil || !strings.Contains(err.Error(), "大小") {
		t.Fatalf("expected size error, got %v", err)
	}
	if m.Exists() {
		t.Fatal("binary must not exist after size mismatch")
	}
}

func TestEnsureLatestRejectsNonExecutable(t *testing.T) {
	t.Setenv("MEFRP_MEFRPC_URL", "")
	t.Setenv("MEFRP_MEFRPC_SHA256", "")
	bad := bytes.Repeat([]byte("A"), 600*1024) // no MZ/ELF magic
	srv := newFakeReleaseServer(t, "0.74.0_bad", bad)

	dir := t.TempDir()
	m := New(filepath.Join(dir, "data"), filepath.Join(dir, "mefrp"), platformBinName())
	if _, err := m.EnsureLatest(context.Background(), srv.server.URL+"/api", "tok", "ua"); err == nil || !strings.Contains(err.Error(), "不是可执行文件") {
		t.Fatalf("expected magic error, got %v", err)
	}
	if m.Exists() {
		t.Fatal("binary must not exist after magic failure")
	}
}

func TestEnsureLatestResolveFailure(t *testing.T) {
	t.Setenv("MEFRP_MEFRPC_URL", "")
	t.Setenv("MEFRP_MEFRPC_SHA256", "")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("boom"))
	}))
	defer srv.Close()
	dir := t.TempDir()
	m := New(filepath.Join(dir, "data"), filepath.Join(dir, "mefrp"), platformBinName())
	if _, err := m.EnsureLatest(context.Background(), srv.URL+"/api", "tok", "ua"); err == nil || !strings.Contains(err.Error(), "查询最新客户端版本失败") {
		t.Fatalf("expected resolve error, got %v", err)
	}

	// Envelope error code.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 400, "message": "无效的请求数据", "data": nil})
	}))
	defer srv2.Close()
	if _, err := m.EnsureLatest(context.Background(), srv2.URL+"/api", "tok", "ua"); err == nil || !strings.Contains(err.Error(), "无效的请求数据") {
		t.Fatalf("expected envelope error, got %v", err)
	}
}

func TestEnsureLatestDirectBinaryURLOverride(t *testing.T) {
	content := fakeBinary(620*1024, 0x44)
	sum := sha256.Sum256(content)
	srv := newFakeReleaseServer(t, "unused", content)
	t.Setenv("MEFRP_MEFRPC_URL", srv.server.URL+"/api/direct/mefrpc.bin")
	t.Setenv("MEFRP_MEFRPC_SHA256", hex.EncodeToString(sum[:]))

	dir := t.TempDir()
	m := New(filepath.Join(dir, "data"), filepath.Join(dir, "mefrp"), platformBinName())
	info, err := m.EnsureLatest(context.Background(), srv.server.URL+"/api", "tok", "ua")
	if err != nil {
		t.Fatalf("EnsureLatest override: %v", err)
	}
	if !info.Updated || info.Version != "custom" || info.Size != int64(len(content)) {
		t.Fatalf("info = %+v", info)
	}
	got, _ := os.ReadFile(m.MefrpcPath())
	if !bytes.Equal(got, content) {
		t.Fatal("binary content mismatch")
	}
	if atomic.LoadInt32(&srv.resolveN) != 0 {
		t.Error("resolve endpoint must not be called when MEFRP_MEFRPC_URL is set")
	}

	// Wrong hash via env is rejected.
	t.Setenv("MEFRP_MEFRPC_SHA256", strings.Repeat("f", 64))
	m2 := New(filepath.Join(dir, "data2"), filepath.Join(dir, "mefrp2"), platformBinName())
	if _, err := m2.EnsureLatest(context.Background(), srv.server.URL+"/api", "tok", "ua"); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("expected SHA-256 error, got %v", err)
	}
}

func TestVersionFromRelease(t *testing.T) {
	cases := []struct {
		fileName, downloadPath, want string
	}{
		{"mefrpc_windows_amd64_0.72.0_20261208_3feb6cd1.zip", "/public/downloads/file?x=1", "0.72.0_20261208_3feb6cd1"},
		{"mefrpc_windows_amd64_0.72.0_20261208_3feb6cd1.zip", "/public/downloads/file?version=9.9.9", "9.9.9"},
		{"mefrpc_linux_arm64_0.72.0_abc.zip", "", "0.72.0_abc"},
		{"", "", "unknown"},
	}
	for _, c := range cases {
		if got := versionFromRelease(c.fileName, c.downloadPath); got != c.want {
			t.Errorf("versionFromRelease(%q,%q) = %q, want %q", c.fileName, c.downloadPath, got, c.want)
		}
	}
}

func TestStripANSI(t *testing.T) {
	in := "\x1b[1;34m2026-12-20 23:08:59 [I] 开始启动\x1b[0m"
	if got := stripANSI(in); got != "2026-12-20 23:08:59 [I] 开始启动" {
		t.Errorf("stripANSI = %q", got)
	}
	if got := stripANSI("plain line"); got != "plain line" {
		t.Errorf("stripANSI plain = %q", got)
	}
}
