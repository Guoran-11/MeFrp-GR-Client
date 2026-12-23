package api

import "net/http"

// Custom title bar window controls. The desktop shell wires these callbacks to
// the Wails window; in tests (and the mock server) they are optional.

func (a *App) handleWindowMinimise(w http.ResponseWriter, r *http.Request) {
	if a.onWinMinimise != nil {
		a.onWinMinimise()
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *App) handleWindowToggleMaximise(w http.ResponseWriter, r *http.Request) {
	maximised := false
	if a.onWinToggleMaximise != nil {
		maximised = a.onWinToggleMaximise()
	} else if a.onWinState != nil {
		maximised = a.onWinState()
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "maximised": maximised})
}

func (a *App) handleWindowClose(w http.ResponseWriter, r *http.Request) {
	if a.onWinClose != nil {
		a.onWinClose()
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "hidden": true})
}

func (a *App) handleWindowState(w http.ResponseWriter, r *http.Request) {
	maximised := false
	if a.onWinState != nil {
		maximised = a.onWinState()
	}
	writeJSON(w, http.StatusOK, map[string]any{"maximised": maximised})
}
