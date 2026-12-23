package main

import (
	"embed"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"

	"mefrp-gr-client/internal/api"
	"mefrp-gr-client/internal/config"
	"mefrp-gr-client/internal/frpc"
	"mefrp-gr-client/internal/store"
)

// The V1 frontend (styles, themes, pages) is embedded as-is. Wails serves it
// from the internal asset server, so the app opens a native window and never
// touches a browser or a local network port.
//
//go:embed all:frontend
var assets embed.FS

// The app icon is shared by the executable, the login page, the sidebar logo
// and the system tray, so every place shows the same brand mark.
//
//go:embed build/appicon.png
var appIcon []byte

func main() {
	paths := config.Resolve()
	st, err := store.New(paths.DataDir)
	if err != nil {
		log.Fatalf("初始化本地存储失败: %v", err)
	}
	fm := frpc.New(paths.DataDir, paths.MefrpcDir, paths.MefrpcBin)

	var wailsApp *application.App
	var win *application.WebviewWindow
	var svc *api.App
	var quitting atomic.Bool
	svc = api.New(paths, st, fm,
		api.WithOpenURL(func(u string) error { return wailsApp.Browser.OpenURL(u) }),
		api.WithOpenCaptcha(func(u string) error {
			if wailsApp == nil {
				return errors.New("应用尚未就绪")
			}
			// Reuse the captcha window when it is already open: navigate it back
			// to the captcha page so a fresh challenge is shown for the new flow.
			if cw, ok := wailsApp.Window.GetByName("captcha"); ok {
				cw.SetURL(u)
				cw.Restore()
				cw.Focus()
				return nil
			}
			cw := wailsApp.Window.NewWithOptions(application.WebviewWindowOptions{
				Name:             "captcha",
				Title:            "ME Frp 人机验证",
				URL:              u,
				Width:            560,
				Height:           760,
				MinWidth:         420,
				MinHeight:        560,
				BackgroundColour: application.NewRGB(255, 255, 255),
			})
			// If the user closes the captcha window manually, mark the flow as
			// cancelled after a short grace period (allowing a clipboard-based
			// fallback to win first).
			cw.RegisterHook(events.Common.WindowClosing, func(e *application.WindowEvent) {
				go func() {
					time.Sleep(1500 * time.Millisecond)
					if svc != nil {
						svc.CancelActiveCaptchaFlow()
					}
				}()
			})
			return nil
		}),
		// Inject the auto-capture watcher into the captcha window until the flow
		// finishes. The script polls the solved token and reports it to the
		// loopback listener created by /api/open_captcha.
		api.WithCaptchaWatcher(func(flowID, callbackURL string) {
			if wailsApp == nil {
				return
			}
			go func() {
				js := captchaWatcherJS(flowID, callbackURL)
				for i := 0; i < 240; i++ {
					if svc == nil || !svc.CaptchaFlowPending(flowID) {
						return
					}
					cw, ok := wailsApp.Window.GetByName("captcha")
					if !ok {
						return
					}
					cw.ExecJS(js)
					time.Sleep(400 * time.Millisecond)
				}
			}()
		}),
		// When the code is captured, close the captcha window and bring the
		// main window back to the foreground.
		api.WithCaptchaCaptured(func(flowID, code string) {
			if wailsApp != nil {
				if cw, ok := wailsApp.Window.GetByName("captcha"); ok {
					cw.Close()
				}
			}
			if win != nil {
				win.Show()
				win.Restore()
				win.Focus()
			}
		}),
		api.WithQuit(func() {
			quitting.Store(true)
			if wailsApp != nil {
				wailsApp.Quit()
			}
		}),
		// Custom title bar controls (the native frame is hidden, see Frameless below).
		api.WithWindowMinimise(func() {
			if win != nil {
				win.Minimise()
			}
		}),
		api.WithWindowToggleMaximise(func() bool {
			if win == nil {
				return false
			}
			win.ToggleMaximise()
			return win.IsMaximised()
		}),
		api.WithWindowClose(func() {
			if win != nil {
				win.Hide() // same as the native close button: hide to tray
			}
		}),
		api.WithWindowState(func() bool {
			return win != nil && win.IsMaximised()
		}),
	)
	svc.StartSampler()

	var logger *slog.Logger
	logPath := filepath.Join(paths.DataDir, "wails.log")
	if st, err := os.Stat(logPath); err == nil && st.Size() > 1<<20 {
		_ = os.Remove(logPath) // keep the diagnostic log bounded
	}
	if lf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
		logger = slog.New(slog.NewTextHandler(lf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	}

	wailsApp = application.New(application.Options{
		Name:        config.AppName,
		Description: "MeFrp-GR-Client v" + config.Version,
		Logger:      logger,
		LogLevel:    slog.LevelInfo,
		Services: []application.Service{
			// Mounted on the internal asset server under /api, so the V1
			// frontend's fetch('/api/...') calls keep working unchanged.
			application.NewServiceWithOptions(svc, application.ServiceOptions{
				Route: "/api",
				Name:  "api",
			}),
		},
		Assets: application.AssetOptions{
			Handler: application.BundledAssetFileServer(assets),
		},
		Mac: application.MacOptions{
			// Closing the window hides it to the tray; quitting goes through the tray menu.
			ApplicationShouldTerminateAfterLastWindowClosed: false,
		},
		Windows: application.WindowsOptions{
			// Extra WebView2 flags, e.g. MEFRP_WEBVIEW_ARGS="--no-sandbox" when
			// running inside a restricted sandbox/VM where Chromium's sandbox
			// cannot start and the window would stay blank.
			AdditionalBrowserArgs: webviewArgs(),
			// The tray keeps the app alive; closing the window hides it instead of quitting.
			DisableQuitOnLastWindowClosed: true,
		},
		OnShutdown: func() { svc.Close() },
	})

	win = wailsApp.Window.NewWithOptions(application.WebviewWindowOptions{
		Name:             "main",
		Title:            "MeFrp-GR-Client v" + config.Version,
		Width:            1360,
		Height:           860,
		MinWidth:         1024,
		MinHeight:        640,
		BackgroundColour: application.NewRGB(245, 245, 247),
		// The window uses a custom-drawn title bar (see .gr-titlebar in index.html);
		// Wails keeps resize borders / shadow and handles --wails-draggable regions.
		Frameless: true,
		URL:       "/",
	})

	// System tray: available from startup. Closing the window hides it to the
	// tray; use the tray menu (or the in-app shutdown button) to quit.
	showMain := func() {
		if win == nil {
			return
		}
		win.Show()
		win.Restore()
		win.Focus()
	}
	tray := wailsApp.SystemTray.New()
	tray.SetIcon(appIcon)
	tray.SetTooltip("MeFrp-GR-Client")
	trayMenu := application.NewMenu()
	trayMenu.Add("显示主窗口").OnClick(func(*application.Context) { showMain() })
	trayMenu.Add("重新加载主界面").OnClick(func(*application.Context) {
		if win != nil {
			win.SetURL("/")
			win.Show()
			win.Restore()
			win.Focus()
		}
	})
	trayMenu.Add("隐藏到托盘").OnClick(func(*application.Context) {
		if win != nil {
			win.Hide()
		}
	})
	trayMenu.AddSeparator()
	trayMenu.Add("退出 MeFrp-GR-Client").OnClick(func(*application.Context) {
		quitting.Store(true)
		wailsApp.Quit()
	})
	tray.SetMenu(trayMenu)
	tray.OnClick(showMain)
	tray.OnDoubleClick(showMain)

	// Use a synchronous hook so the close event can be cancelled before the
	// window is torn down; hiding happens on a goroutine to keep the UI thread free.
	win.RegisterHook(events.Common.WindowClosing, func(e *application.WindowEvent) {
		if quitting.Load() {
			return
		}
		e.Cancel()
		go win.Hide()
	})

	if err := wailsApp.Run(); err != nil {
		log.Printf("应用退出: %v", err)
		os.Exit(1)
	}
}

// captchaWatcherJS builds the script injected into the in-app captcha window.
// The official page renders the solved code into input.token-input; once it
// appears the script reports it to the loopback listener (no-cors fetch with a
// top-level navigation fallback) so the main window can auto-fill and submit.
func captchaWatcherJS(flowID, callbackURL string) string {
	return fmt.Sprintf(`(function(){
  var flow = %q;
  var cb = %q;
  if (window.__grCaptchaFlow === flow) return;
  window.__grCaptchaFlow = flow;
  if (window.__grCaptchaTimer) { clearInterval(window.__grCaptchaTimer); window.__grCaptchaTimer = null; }
  var sent = false;
  function report(code) {
    if (sent) return;
    sent = true;
    if (window.__grCaptchaTimer) { clearInterval(window.__grCaptchaTimer); window.__grCaptchaTimer = null; }
    var url = cb + "&token=" + encodeURIComponent(code);
    try {
      fetch(url, { mode: "no-cors", keepalive: true }).catch(function(){ try { location.href = url; } catch(e) {} });
    } catch (e) { try { location.href = url; } catch(e2) {} }
  }
  window.__grCaptchaTimer = setInterval(function(){
    var el = document.querySelector(".token-input");
    if (!el) return;
    var v = (el.value || "").trim();
    if (v && v.length >= 12) report(v);
  }, 250);
})();`, flowID, callbackURL)
}

// webviewArgs reads optional extra WebView2 flags from MEFRP_WEBVIEW_ARGS.
func webviewArgs() []string {
	raw := strings.TrimSpace(os.Getenv("MEFRP_WEBVIEW_ARGS"))
	if raw == "" {
		return nil
	}
	return strings.Fields(raw)
}
