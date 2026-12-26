//go:build desktop

package main

import (
	"strings"
	"sync"

	"github.com/nsgo-dev/nsgo/core"
)

// palette is the console's colors, light and dark: the blue on slate the
// client has had since build 0052, over neutral cards with hairlines between
// them. Blue is what is chosen or can be pressed first; green, amber and red
// say up, waiting and down.
type palette struct {
	// bg is the page, chrome the bar and the rail around it, surface a card
	// on the page, raised what floats over cards, inset a well in a card,
	// hover a row of a list the pointer is on.
	bg, chrome, surface, raised, inset, hover core.Color
	// hair is the line around a card, hairFirm the one around a control.
	hair, hairFirm  core.Color
	ink, dim, faint core.Color
	pressed         core.Color
	// accent fills the one action a page is for, onAccent is drawn on it.
	accent, accentPressed, onAccent core.Color
	// tint is behind what is chosen but not filled, with accent drawn on it,
	// tintBorder around it, and tintFirm and onTintFirm a count's on it.
	tint, tintBorder, tintFirm, onTintFirm core.Color
	halo                                   core.Color
	live, liveBg, liveBorder               core.Color
	down, downBg, downBorder               core.Color
	amber, amberBg, amberBorder            core.Color
	veil                                   core.Color
	shadow, shadowDrop, floatA, floatB     core.Color
}

var lightPalette = palette{
	bg: rgb(0xf5f7fa), chrome: rgb(0xffffff), surface: rgb(0xffffff), raised: rgb(0xffffff), inset: rgb(0xf5f7fa), hover: rgb(0xf8fafc),
	hair: rgb(0xe5e9f0), hairFirm: rgb(0xcbd5e1),
	ink: rgb(0x1e293b), dim: rgb(0x64748b), faint: rgb(0x94a3b8),
	pressed: rgb(0xe5e9f0),
	accent:  rgb(0x2080f0), accentPressed: rgb(0x1060c9), onAccent: rgb(0xffffff),
	tint: rgb(0xeff6ff), tintBorder: rgb(0xbfdbfe), tintFirm: rgb(0xdbeafe), onTintFirm: rgb(0x1060c9),
	halo: core.RGBA(0x2080f0, 0.18),
	live: rgb(0x10b981), liveBg: rgb(0xecfdf5), liveBorder: rgb(0xa7f3d0),
	down: rgb(0xef4444), downBg: rgb(0xfef2f2), downBorder: rgb(0xfecaca),
	amber: rgb(0xf59e0b), amberBg: rgb(0xfffbeb), amberBorder: rgb(0xfde68a),
	veil:   core.RGBA(0x0f172a, 0.45),
	shadow: core.RGBA(0x000000, 0.05), shadowDrop: core.RGBA(0x000000, 0.06),
	floatA: core.RGBA(0x000000, 0.05), floatB: core.RGBA(0x000000, 0.12),
}

var darkPalette = palette{
	bg: rgb(0x0f172a), chrome: rgb(0x1e293b), surface: rgb(0x1e293b), raised: rgb(0x243248), inset: rgb(0x0f172a), hover: rgb(0x283548),
	hair: rgb(0x334155), hairFirm: rgb(0x475569),
	ink: rgb(0xf1f5f9), dim: rgb(0x94a3b8), faint: rgb(0x64748b),
	pressed: rgb(0x334155),
	// The sky blue is too light to read white on.
	accent: rgb(0x38bdf8), accentPressed: rgb(0x60a5fa), onAccent: rgb(0x0f172a),
	tint: rgb(0x172554), tintBorder: rgb(0x1e40af), tintFirm: rgb(0x1e40af), onTintFirm: rgb(0xe0f2fe),
	halo: core.RGBA(0x38bdf8, 0.25),
	live: rgb(0x34d399), liveBg: rgb(0x064e3b), liveBorder: rgb(0x065f46),
	down: rgb(0xf87171), downBg: rgb(0x450a0a), downBorder: rgb(0x7f1d1d),
	amber: rgb(0xfbbf24), amberBg: rgb(0x451a03), amberBorder: rgb(0x78350f),
	veil:   core.RGBA(0x020617, 0.65),
	shadow: core.RGBA(0x000000, 0.30), shadowDrop: core.RGBA(0x000000, 0.25),
	floatA: core.RGBA(0x000000, 0.35), floatB: core.RGBA(0x000000, 0.45),
}

// logPalette is a terminal's, the same in both themes.
var logPalette = struct{ bg, border, ink core.Color }{rgb(0x0f172a), rgb(0x1e293b), rgb(0xcbd5e1)}

func rgb(v uint32) core.Color { return core.RGB(v) }

// pal is the palette showing, read where a style is computed so the style
// follows the theme as it changes.
func pal(cx *core.Scope) palette {
	if cx.Env().Dark() {
		return darkPalette
	}
	return lightPalette
}

// Radii, control heights and the monospace face.
const (
	radiusSm core.Points = 6  // badges, small marks
	radius   core.Points = 8  // controls
	radiusLg core.Points = 12 // cards and what floats
	heightSm core.Points = 24
	heightMd core.Points = 32
	heightLg core.Points = 38
	mono                 = "monospace"
)

// shadowSm is the faint lift every card has.
func shadowSm(p palette) []core.BoxShadow {
	return []core.BoxShadow{{Offset: core.Point{Y: 1}, Blur: 3, Color: p.shadow}}
}

// shadowControl is the fainter one under a control's edge.
func shadowControl(p palette) []core.BoxShadow {
	return []core.BoxShadow{{Offset: core.Point{Y: 1}, Blur: 2, Color: p.shadowDrop}}
}

// shadowFloat is under what floats over the page.
func shadowFloat(p palette) []core.BoxShadow {
	return []core.BoxShadow{
		{Offset: core.Point{Y: 2}, Blur: 6, Spread: -1, Color: p.floatA},
		{Offset: core.Point{Y: 12}, Blur: 28, Spread: -6, Color: p.floatB},
	}
}

// focusRing is around what the keyboard is on, and only then.
func focusRing(p palette) *core.Style {
	return &core.Style{OutlineWidth: 3, OutlineOffset: 2, OutlineColor: p.halo}
}

// consoleTheme is the palette as nsgo's own controls -- selects and their
// lists, scroll bars, spinners -- read it, so they match what is drawn here.
func consoleTheme() *core.Theme {
	th := core.DefaultTheme().Clone()
	th.Radius = radius
	apply := func(to *core.Palette, p palette, track, knob core.Color) {
		to.Background, to.Surface, to.SurfaceHover, to.SurfacePressed = p.bg, p.surface, p.hover, p.pressed
		to.Border, to.Text, to.TextMuted = p.hairFirm, p.ink, p.dim
		to.Accent, to.AccentHover, to.AccentPressed, to.AccentText = p.accent, p.accent, p.accentPressed, p.onAccent
		to.Danger, to.Warning, to.Success = p.down, p.amber, p.live
		to.Selection, to.Focus, to.Scrollbar = p.halo, p.halo, p.ink.Faded(0.26)
		for name, c := range map[string]core.Color{
			"chrome": p.chrome, "inset": p.inset, "raised": p.raised, "field": p.surface, "fieldBorder": p.hairFirm,
			"line": p.hair, "faint": p.faint, "accentFill": p.accent, "light": p.ink, "onLight": p.bg,
			"track": track, "knob": knob, "code": p.ink, "down": p.down,
		} {
			to.SetColor(name, c)
		}
	}
	apply(&th.Light, lightPalette, lightPalette.hairFirm, lightPalette.surface)
	apply(&th.Dark, darkPalette, darkPalette.hairFirm, darkPalette.surface)
	return th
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

// materialIcon is one of the console's Material icons, filled in the color
// of the text around it.
func materialIcon(name string) *core.SVG {
	iconMu.Lock()
	defer iconMu.Unlock()
	if s, ok := iconCache[name]; ok {
		return s
	}
	d := materialPaths[name]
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
