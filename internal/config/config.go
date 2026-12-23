// Package config holds build-time constants and runtime path resolution.
package config

import (
	"os"
	"path/filepath"
	"runtime"
)

const (
	AppName   = "MeFrp-GR-Client"
	Version   = "2.1.0"
	UserAgent = "MeFrp-GR-Client/" + Version + " (+https://openlist.guo-ran.top:5244/MeFrp-GR-Client)"
	APIBase   = "https://api.mefrp.com/api"
)

// Paths describes the writable data directory and the mefrpc binary location.
type Paths struct {
	DataDir   string
	MefrpcDir string
	MefrpcBin string // file name, e.g. mefrpc.exe
}

// BinaryName returns the mefrpc executable name for the current OS.
func BinaryName() string {
	if runtime.GOOS == "windows" {
		return "mefrpc.exe"
	}
	return "mefrpc"
}

// Resolve determines the data directory and the managed mefrpc directory.
//
// The data directory defaults to the OS user config directory (nothing is ever
// written into the installation directory) and can be overridden with
// MEFRP_DATA_DIR.
//
// mefrpc is NOT bundled with the app: it is downloaded on demand from the
// official API into <DataDir>/mefrp so updates are picked up automatically.
// MEFRP_MEFRPC_DIR can override that directory (e.g. for an offline mirror).
func Resolve() Paths {
	cwd, _ := os.Getwd()

	dataDir := os.Getenv("MEFRP_DATA_DIR")
	if dataDir == "" {
		if base, err := os.UserConfigDir(); err == nil && base != "" {
			dataDir = filepath.Join(base, AppName)
		} else {
			dataDir = filepath.Join(cwd, "data")
		}
	}
	dataDir = absPath(dataDir)
	_ = os.MkdirAll(dataDir, 0o700)

	bin := BinaryName()
	mefrpcDir := os.Getenv("MEFRP_MEFRPC_DIR")
	if mefrpcDir != "" {
		mefrpcDir = absPath(mefrpcDir)
	} else {
		mefrpcDir = filepath.Join(dataDir, "mefrp")
	}
	return Paths{DataDir: dataDir, MefrpcDir: mefrpcDir, MefrpcBin: bin}
}

func absPath(p string) string {
	if a, err := filepath.Abs(p); err == nil {
		return a
	}
	return p
}
