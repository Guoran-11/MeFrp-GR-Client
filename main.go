package main

import (
	"embed"
	"errors"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/wailsapp/wails/v3/pkg/application"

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

func main() {
	paths := config.Resolve()
	st, err := store.New(paths.DataDir)
	if err != nil {
		log.Fatalf("初始化本地存储失败: %v", err)
	}
	fm := frpc.New(paths.DataDir, paths.MefrpcDir, paths.MefrpcBin)

	var wailsApp *application.App
	svc := api.New(paths, st, fm,
		api.WithOpenURL(func(u string) error { return wailsApp.Browser.OpenURL(u) }),
		api.WithOpenCaptcha(func(u string) error {
			if wailsApp == nil {
				return errors.New("应用尚未就绪")
			}
			// Reuse the captcha window when it is already open.
			if win, ok := wailsApp.Window.GetByName("captcha"); ok {
				win.Restore()
				win.Focus()
				return nil
			}
			wailsApp.Window.NewWithOptions(application.WebviewWindowOptions{
				Name:             "captcha",
				Title:            "ME Frp 人机验证",
				URL:              u,
				Width:            560,
				Height:           760,
				MinWidth:         420,
				MinHeight:        560,
				BackgroundColour: application.NewRGB(255, 255, 255),
			})
			return nil
		}),
		api.WithQuit(func() {
			if wailsApp != nil {
				wailsApp.Quit()
			}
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
		Description: "ME Frp 5.0 原生桌面客户端",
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
			ApplicationShouldTerminateAfterLastWindowClosed: true,
		},
		Windows: application.WindowsOptions{
			// Extra WebView2 flags, e.g. MEFRP_WEBVIEW_ARGS="--no-sandbox" when
			// running inside a restricted sandbox/VM where Chromium's sandbox
			// cannot start and the window would stay blank.
			AdditionalBrowserArgs: webviewArgs(),
		},
		OnShutdown: func() { svc.Close() },
	})

	wailsApp.Window.NewWithOptions(application.WebviewWindowOptions{
		Name:             "main",
		Title:            "MeFrp-GR-Client v" + config.Version,
		Width:            1360,
		Height:           860,
		MinWidth:         1024,
		MinHeight:        640,
		BackgroundColour: application.NewRGB(15, 23, 42),
		URL:              "/",
	})

	if err := wailsApp.Run(); err != nil {
		log.Printf("应用退出: %v", err)
		os.Exit(1)
	}
}

// webviewArgs reads optional extra WebView2 flags from MEFRP_WEBVIEW_ARGS.
func webviewArgs() []string {
	raw := strings.TrimSpace(os.Getenv("MEFRP_WEBVIEW_ARGS"))
	if raw == "" {
		return nil
	}
	return strings.Fields(raw)
}
