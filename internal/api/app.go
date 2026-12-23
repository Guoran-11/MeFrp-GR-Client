// Package api implements the local HTTP surface consumed by the embedded
// frontend. Wails mounts it on the internal asset server under /api, so the
// V1 frontend's fetch('/api/...') calls keep working without a network port.
package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"mefrp-gr-client/internal/config"
	"mefrp-gr-client/internal/frpc"
	"mefrp-gr-client/internal/mefrp"
	"mefrp-gr-client/internal/store"
)

// Option customises the App (used by main.go and tests).
type Option func(*App)

// WithOpenURL overrides how external links are opened.
func WithOpenURL(fn func(string) error) Option { return func(a *App) { a.onOpenURL = fn } }

// WithOpenCaptcha overrides how the ME Frp captcha page is opened. When it is
// not provided (or fails), the captcha page falls back to the system browser.
func WithOpenCaptcha(fn func(string) error) Option {
	return func(a *App) { a.onOpenCaptcha = fn }
}

// WithCaptchaWatcher registers a callback that injects the auto-capture script
// into the in-app captcha window. flowID identifies the pending flow and
// callbackURL is the loopback endpoint the page reports the captcha code to.
func WithCaptchaWatcher(fn func(flowID, callbackURL string)) Option {
	return func(a *App) { a.onCaptchaWatcher = fn }
}

// WithCaptchaCaptured registers a callback invoked when a captcha code has been
// captured (e.g. to close the captcha window and refocus the main window).
func WithCaptchaCaptured(fn func(flowID, code string)) Option {
	return func(a *App) { a.onCaptchaCaptured = fn }
}

// WithQuit overrides how the application is closed.
func WithQuit(fn func()) Option { return func(a *App) { a.onQuit = fn } }

// WithAPIBase overrides the upstream API base URL (tests).
func WithAPIBase(base string) Option { return func(a *App) { a.apiBase = base } }

// WithWindowMinimise overrides how the custom title bar minimises the window.
func WithWindowMinimise(fn func()) Option { return func(a *App) { a.onWinMinimise = fn } }

// WithWindowToggleMaximise overrides how the custom title bar toggles maximise
// and returns whether the window is maximised afterwards.
func WithWindowToggleMaximise(fn func() bool) Option {
	return func(a *App) { a.onWinToggleMaximise = fn }
}

// WithWindowClose overrides how the custom title bar's close button behaves
// (hides the window to the tray, matching the native close button).
func WithWindowClose(fn func()) Option { return func(a *App) { a.onWinClose = fn } }

// WithWindowState reports whether the window is currently maximised.
func WithWindowState(fn func() bool) Option { return func(a *App) { a.onWinState = fn } }

// App is both the HTTP handler and the application service container.
type App struct {
	mu            sync.RWMutex
	token         string
	cfg           config.Paths
	store         *store.Store
	frpc          *frpc.Manager
	apiBase       string
	routes        map[string]map[string]http.HandlerFunc
	onOpenURL     func(string) error
	onOpenCaptcha func(string) error
	// Captcha auto-capture: the in-app captcha window reports the solved code
	// back through a short-lived loopback listener.
	onCaptchaWatcher  func(flowID, callbackURL string)
	onCaptchaCaptured func(flowID, code string)
	captchaMu         sync.Mutex
	captchaFlows      map[string]*captchaFlow
	activeCaptchaID   string
	onQuit            func()
	// Custom title bar window controls (wired to Wails in main.go).
	onWinMinimise       func()
	onWinToggleMaximise func() bool
	onWinClose          func()
	onWinState          func() bool
	logMu               sync.Mutex
	logs                []string
	stopOnce            sync.Once
	stopCh              chan struct{}
	passkeyMu           sync.Mutex
	passkeyFlows        map[string]*passkeyFlow
}

// New builds the API application.
func New(cfg config.Paths, st *store.Store, fm *frpc.Manager, opts ...Option) *App {
	a := &App{
		cfg:          cfg,
		store:        st,
		frpc:         fm,
		apiBase:      config.APIBase,
		logs:         make([]string, 0, 256),
		stopCh:       make(chan struct{}),
		passkeyFlows: map[string]*passkeyFlow{},
		captchaFlows: map[string]*captchaFlow{},
	}
	for _, o := range opts {
		o(a)
	}
	if st != nil {
		a.token = st.LoadToken()
	}
	a.routes = map[string]map[string]http.HandlerFunc{}
	a.registerRoutes()
	return a
}

func (a *App) handle(method, path string, h http.HandlerFunc) {
	if a.routes[path] == nil {
		a.routes[path] = map[string]http.HandlerFunc{}
	}
	a.routes[path][method] = h
}

// ServeHTTP dispatches /api/* requests (the /api prefix is stripped by Wails).
func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if path == "" {
		path = "/"
	}
	methods := a.routes[path]
	if methods == nil {
		writeErr(w, http.StatusNotFound, "接口不存在: "+path)
		return
	}
	h := methods[r.Method]
	if h == nil {
		if r.Method == http.MethodHead {
			if get := methods[http.MethodGet]; get != nil {
				get(w, r)
				return
			}
		}
		writeErr(w, http.StatusMethodNotAllowed, "不支持的请求方法: "+r.Method)
		return
	}
	h(w, r)
}

// Close stops background goroutines.
func (a *App) Close() {
	a.stopOnce.Do(func() { close(a.stopCh) })
	a.frpc.Stop()
}

// StartSampler periodically records the account traffic for the local history
// chart. It takes one sample right away when a saved token is already loaded.
func (a *App) StartSampler() {
	go func() {
		a.sampleTraffic()
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-a.stopCh:
				return
			case <-ticker.C:
				a.sampleTraffic()
			}
		}
	}()
}

// sampleTraffic records the account's current traffic (MB) once per sample so
// the user centre can chart how the remaining traffic changes over days.
func (a *App) sampleTraffic() {
	token := a.currentToken()
	if token == "" {
		return
	}
	ctx, cancel := contextWithTimeout(15 * time.Second)
	defer cancel()
	resp, err := a.clientWith(token).Do(ctx, http.MethodGet, "/auth/user/info", nil)
	if err != nil {
		return
	}
	d := mefrp.DataMap(resp)
	total, ok := d["traffic"].(float64)
	if !ok {
		return
	}
	if a.store != nil {
		a.store.RecordTrafficTotal(time.Now().Format("2006-01-02"), total)
	}
}

// ---- auth helpers ----

func (a *App) currentToken() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.token
}

func (a *App) setToken(token string) {
	a.mu.Lock()
	a.token = token
	a.mu.Unlock()
	if a.store != nil {
		if err := a.store.SaveToken(token); err != nil {
			a.logf("保存登录凭据失败: %v", err)
		}
	}
}

func (a *App) clearToken() {
	a.mu.Lock()
	a.token = ""
	a.mu.Unlock()
	if a.store != nil {
		a.store.ClearToken()
	}
}

func (a *App) client() *mefrp.Client {
	return a.clientWith(a.currentToken())
}

func (a *App) clientWith(token string) *mefrp.Client {
	return mefrp.New(a.apiBase, token, config.UserAgent)
}

func (a *App) requireAuth(w http.ResponseWriter) (string, bool) {
	token := a.currentToken()
	if token == "" {
		writeErr(w, http.StatusUnauthorized, "未登录，请先登录")
		return "", false
	}
	return token, true
}

func (a *App) logf(format string, args ...any) {
	line := time.Now().Format("15:04:05") + " " + fmt.Sprintf(format, args...)
	a.logMu.Lock()
	a.logs = append(a.logs, line)
	if len(a.logs) > 2000 {
		a.logs = a.logs[len(a.logs)-2000:]
	}
	a.logMu.Unlock()
}

// ---- JSON helpers ----

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}

func (a *App) ok(w http.ResponseWriter, data any, msg string) {
	body := map[string]any{"code": 200}
	if data != nil {
		body["data"] = data
	}
	if msg != "" {
		body["message"] = msg
	}
	writeJSON(w, http.StatusOK, body)
}

func (a *App) upstreamErr(w http.ResponseWriter, err error) {
	var me *mefrp.Error
	if asError(err, &me) {
		switch me.Kind {
		case mefrp.KindUnauthorized:
			a.clearToken()
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "登录已过期，请重新登录", "code": 401})
			return
		case mefrp.KindWAF:
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": me.Message, "code": 502})
			return
		case mefrp.KindRateLimit:
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": me.Message, "code": 429})
			return
		case mefrp.KindNetwork:
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": me.Message, "code": 502})
			return
		default:
			status := http.StatusBadRequest
			if me.Code >= 500 {
				status = http.StatusBadGateway
			}
			writeJSON(w, status, map[string]any{"error": me.Message, "code": me.Code, "message": me.Message})
			return
		}
	}
	writeErr(w, http.StatusInternalServerError, err.Error())
}

func readJSON(r *http.Request, out any) error {
	if r.Body == nil {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	return json.Unmarshal(raw, out)
}

func isHTTPURL(u string) bool {
	u = strings.TrimSpace(u)
	return strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://")
}
