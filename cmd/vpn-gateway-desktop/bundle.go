//go:build desktop

package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/nsgo-dev/nsgo/core"
)

// bundleName is what the server's administrator is told to call the file, and
// so what somebody given it with the application has.
const bundleName = "client.json"

// maxBundle bounds reading a file that may be anything.
const maxBundle = 4 << 20

// besideApp is the folder the application was opened from. On macOS that is
// the one holding the .app, whose inside nobody puts a file in.
func besideApp() []string {
	exe, err := os.Executable()
	if err != nil {
		return nil
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	dir := filepath.Dir(exe)
	if runtime.GOOS == "darwin" {
		if i := strings.Index(dir, ".app/Contents/"); i >= 0 {
			return []string{filepath.Dir(dir[:i])}
		}
	}
	return []string{dir}
}

// findBundle is the first client.json in dirs, empty when there is none.
func findBundle(dirs []string) string {
	for _, dir := range dirs {
		path := filepath.Join(dir, bundleName)
		if st, err := os.Stat(path); err == nil && st.Mode().IsRegular() {
			return path
		}
	}
	return ""
}

func readBundle(open func() (io.ReadCloser, error)) ([]byte, error) {
	r, err := open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	raw, err := io.ReadAll(io.LimitReader(r, maxBundle))
	if err == nil && len(strings.TrimSpace(string(raw))) == 0 {
		err = errors.New("the file is empty")
	}
	return raw, err
}

func openPath(path string) func() (io.ReadCloser, error) {
	return func() (io.ReadCloser, error) { return os.Open(path) }
}

// importBeside imports a client.json found beside the application when there
// is no gateway yet. With one configured the file is only offered, on the
// gateway pane: replacing a gateway in use is somebody's decision.
func importBeside(cx *core.Scope, k *ctl) {
	missing := core.NewMemo(cx, func() bool { return k.state.Get().ready() && !k.st().Session.Gateway.Configured })
	cx.Effect(func() {
		if !missing.Get() || k.conn.imported {
			return
		}
		k.conn.imported = true
		dirs := k.conn.bundleDirs
		go func() {
			path := findBundle(dirs)
			if path == "" {
				return
			}
			raw, err := readBundle(openPath(path))
			if err == nil {
				err = errNoService
				if _, a := k.conn.current(); a != nil {
					err = a.ImportBundle(context.Background(), raw)
				}
			}
			k.app.Post(func() {
				if err != nil {
					k.alert.Set(note{Text: k.t("setup.autoFailed", path, k.errText(err)), Kind: "bad"})
					return
				}
				k.alert.Set(note{Text: k.t("setup.autoDone", path), Kind: "good"})
			})
		}()
	})
}
