//go:build desktop

package main

import (
	"strings"
	"sync"

	"github.com/nsgo-dev/nsgo/core"
)

// palette is the console's colors: the web interface's CSS variables, which
// the window has always been drawn in, light and dark.
type palette struct {
	bg, surface, cardHover, hair, hairFirm, ink, dim, faint       core.Color
	primary, primaryHover, primaryActive                          core.Color
	primaryBg, primaryBorder, primaryLight                        core.Color
	live, liveBg, liveBorder, down, downBg, downBorder            core.Color
	amber, amberBg, amberBorder                                   core.Color
	heroFrom, heroTo, heroBorder, heroLine, modeActive, modeLine  core.Color
	railCurrent, railCount, railCountText, veil, shadow, onAccent core.Color
}

var lightPalette = palette{
	bg: rgb(0xf5f7fa), surface: rgb(0xffffff), cardHover: rgb(0xf8fafc),
	hair: rgb(0xe5e9f0), hairFirm: rgb(0xcbd5e1),
	ink: rgb(0x1e293b), dim: rgb(0x64748b), faint: rgb(0x94a3b8),
	primary: rgb(0x2080f0), primaryHover: rgb(0x4098fc), primaryActive: rgb(0x1060c9),
	primaryBg: rgb(0xeff6ff), primaryBorder: rgb(0xbfdbfe), primaryLight: rgb(0xdbeafe),
	live: rgb(0x10b981), liveBg: rgb(0xecfdf5), liveBorder: rgb(0xa7f3d0),
	down: rgb(0xef4444), downBg: rgb(0xfef2f2), downBorder: rgb(0xfecaca),
	amber: rgb(0xf59e0b), amberBg: rgb(0xfffbeb), amberBorder: rgb(0xfde68a),
	heroFrom: rgb(0xffffff), heroTo: rgb(0xeff6ff), heroBorder: rgb(0xbfdbfe),
	heroLine: core.RGBA(0xbfdbfe, 0.6), modeActive: rgb(0x2080f0), modeLine: rgb(0xeff6ff),
	railCurrent: rgb(0x2080f0), railCount: rgb(0xdbeafe), railCountText: rgb(0x1060c9),
	veil: core.RGBA(0x0f172a, 0.6), shadow: core.RGBA(0x000000, 0.06), onAccent: rgb(0xffffff),
}

var darkPalette = palette{
	bg: rgb(0x0f172a), surface: rgb(0x1e293b), cardHover: rgb(0x283548),
	hair: rgb(0x334155), hairFirm: rgb(0x475569),
	ink: rgb(0xf1f5f9), dim: rgb(0x94a3b8), faint: rgb(0x64748b),
	primary: rgb(0x38bdf8), primaryHover: rgb(0x60a5fa), primaryActive: rgb(0x2563eb),
	primaryBg: rgb(0x172554), primaryBorder: rgb(0x1e40af), primaryLight: rgb(0x1e3a8a),
	live: rgb(0x34d399), liveBg: rgb(0x064e3b), liveBorder: rgb(0x065f46),
	down: rgb(0xf87171), downBg: rgb(0x450a0a), downBorder: rgb(0x7f1d1d),
	amber: rgb(0xfbbf24), amberBg: rgb(0x451a03), amberBorder: rgb(0x78350f),
	heroFrom: rgb(0x1e293b), heroTo: rgb(0x172554), heroBorder: rgb(0x1e3a8a),
	heroLine: core.RGBA(0x1e3a8a, 0.6), modeActive: rgb(0x38bdf8), modeLine: rgb(0x172554),
	railCurrent: rgb(0x38bdf8), railCount: rgb(0x1e40af), railCountText: rgb(0xe0f2fe),
	veil: core.RGBA(0x0f172a, 0.6), shadow: core.RGBA(0x000000, 0.3), onAccent: rgb(0xffffff),
}

func rgb(v uint32) core.Color { return core.RGB(v) }

// pal is the palette showing, read where a style is computed so the style
// follows the theme as it changes.
func pal(cx *core.Scope) palette {
	if cx.Env().Dark() {
		return darkPalette
	}
	return lightPalette
}

// Radii and the monospace face, as the web interface's variables had them.
const (
	radiusSm core.Points = 6
	radius   core.Points = 8
	radiusLg core.Points = 12
	radiusXl core.Points = 16
	mono                 = "monospace"
)

// shadowSm is the faint lift every card has.
func shadowSm(p palette) []core.BoxShadow {
	return []core.BoxShadow{{Offset: core.Point{Y: 1}, Blur: 2, Color: p.shadow}}
}

// Themes, as the bar's button cycles through them.
const (
	themeAuto  = "auto"
	themeLight = "light"
	themeDark  = "dark"
)

func appearanceOf(theme string) core.Appearance {
	switch theme {
	case themeLight:
		return core.AppearanceLight
	case themeDark:
		return core.AppearanceDark
	}
	return core.AppearanceSystem
}

// webIcon is one of the web interface's Material icons, filled in the color
// of the text around it.
func webIcon(name string) *core.SVG {
	iconMu.Lock()
	defer iconMu.Unlock()
	if s, ok := iconCache[name]; ok {
		return s
	}
	d := webIconPaths[name]
	s, err := core.ParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path fill="currentColor" d="` +
		strings.ReplaceAll(d, `"`, "") + `"/></svg>`))
	if err != nil {
		panic("icon " + name + ": " + err.Error())
	}
	iconCache[name] = s
	return s
}

var (
	iconMu    sync.Mutex
	iconCache = map[string]*core.SVG{}
)
