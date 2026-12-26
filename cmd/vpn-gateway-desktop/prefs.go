//go:build desktop

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync/atomic"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/i18n"
)

// Without a word on which languages the application has, nsgo says everything
// of its own in English.
func init() { i18n.SetApp(i18n.NewCatalog("zh-Hans", "en")) }

// uiPrefs are the window's language and theme: chosen from its bar, followed
// by the window and the tray as they change, and kept beside the
// configuration for the next launch.
type uiPrefs struct {
	lang  *core.Signal[string]
	theme *core.Signal[string]
	path  string
	// shown is the language, for what reads it off the graph goroutine:
	// the tray's menu as it opens.
	shown atomic.Value
}

type savedPrefs struct {
	Lang  string `json:"lang,omitempty"`
	Theme string `json:"theme,omitempty"`
}

// prefsPath is where the choices are kept: beside the configuration, which
// is the user's own.
func prefsPath(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), "desktop.json")
}

func readPrefs(path string) savedPrefs {
	var p savedPrefs
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &p)
	}
	return p
}

// newUIPrefs starts from what was kept. An explicit -lang wins over it, for
// that launch.
func newUIPrefs(cx *core.Scope, path, explicitLang string) *uiPrefs {
	saved := readPrefs(path)
	lang := pickLanguage(explicitLang)
	if explicitLang == "" && (saved.Lang == "zh" || saved.Lang == "en") {
		lang = saved.Lang
	}
	theme := saved.Theme
	if theme != themeLight && theme != themeDark {
		theme = themeAuto
	}
	u := &uiPrefs{lang: core.NewSignal(cx, lang), theme: core.NewSignal(cx, theme), path: path}
	u.shown.Store(lang)
	cx.SetAppearance(appearanceOf(theme))
	cx.SetLocale(localeOf(lang))
	return u
}

// localeOf has what nsgo says itself, such as the offer of an update, be in
// the window's language rather than the system's.
func localeOf(lang string) string {
	if lang == "en" {
		return "en"
	}
	return "zh-Hans"
}

// t is the translator in the language showing. Text that calls it follows a
// change of language.
func (u *uiPrefs) t(key string, args ...any) string {
	return translator(u.lang.Get())(key, args...)
}

// tAny is the translator for code off the graph goroutine. It follows a
// change of language from its next call, not as it happens.
func (u *uiPrefs) tAny(key string, args ...any) string {
	return translator(u.shown.Load().(string))(key, args...)
}

func (u *uiPrefs) toggleLang(cx *core.Scope) {
	next := "zh"
	if u.lang.GetUntracked() == "zh" {
		next = "en"
	}
	u.lang.Set(next)
	u.shown.Store(next)
	cx.SetLocale(localeOf(next))
	u.save()
}

// cycleTheme goes auto → light → dark.
func (u *uiPrefs) cycleTheme(cx *core.Scope) {
	next := map[string]string{themeAuto: themeLight, themeLight: themeDark, themeDark: themeAuto}[u.theme.GetUntracked()]
	u.theme.Set(next)
	cx.SetAppearance(appearanceOf(next))
	u.save()
}

func (u *uiPrefs) save() {
	if u.path == "" {
		return
	}
	raw, _ := json.Marshal(savedPrefs{Lang: u.lang.GetUntracked(), Theme: u.theme.GetUntracked()})
	_ = os.MkdirAll(filepath.Dir(u.path), 0o755)
	_ = os.WriteFile(u.path, raw, 0o644)
}
