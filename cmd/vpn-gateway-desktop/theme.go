//go:build desktop

package main

import (
	"strings"
	"sync"

	"github.com/nsgo-dev/nsgo/core"
)

// palette is the console's colors, light and dark: neutral surfaces in
// layers, hairlines between them, and ink for what is pressed, chosen or
// filled. Color is left for what it says -- up, waiting, down -- so a state
// is the only thing on a page that is colored. The neutral values are
// nsgo-ui's (its playground theme).
type palette struct {
	// bg is the page, chrome the bar and the rail around it, surface a card
	// on the page, raised what floats over cards, inset a well in a card.
	bg, chrome, surface, raised, inset core.Color
	// hair is the line around a card, hairFirm the one around a control.
	hair, hairFirm  core.Color
	ink, dim, faint core.Color
	// tint is behind what is chosen but not filled, pressed what is held.
	tint, pressed core.Color
	// accent fills the one action a page is for, onAccent is drawn on it.
	accent, accentPressed, onAccent    core.Color
	halo                               core.Color
	live, liveBg, liveBorder           core.Color
	down, downBg, downBorder           core.Color
	amber, amberBg, amberBorder        core.Color
	veil                               core.Color
	shadow, shadowDrop, floatA, floatB core.Color
}

var lightPalette = palette{
	bg: rgb(0xf6f6f8), chrome: rgb(0xf0f0f4), surface: rgb(0xffffff), raised: rgb(0xffffff), inset: rgb(0xf2f2f6),
	hair: rgb(0xe6e6ec), hairFirm: rgb(0xd4d4dc),
	ink: rgb(0x111114), dim: rgb(0x666672), faint: rgb(0x8a8a97),
	tint: rgb(0xeeeef3), pressed: rgb(0xe4e4ec),
	accent: rgb(0x111114), accentPressed: rgb(0x3a3a40), onAccent: rgb(0xf6f6f8),
	halo: core.RGBA(0x111114, 0.20),
	live: rgb(0x0f7b52), liveBg: rgb(0xecf7f1), liveBorder: rgb(0xc5e6d6),
	down: rgb(0xd92638), downBg: rgb(0xfcf0f1), downBorder: rgb(0xf3cdd1),
	amber: rgb(0x9a5b00), amberBg: rgb(0xfdf5e6), amberBorder: rgb(0xf0dcb4),
	veil:   core.RGBA(0x111114, 0.36),
	shadow: core.RGBA(0x111114, 0.04), shadowDrop: core.RGBA(0x111114, 0.06),
	floatA: core.RGBA(0x111114, 0.06), floatB: core.RGBA(0x111114, 0.12),
}

var darkPalette = palette{
	bg: rgb(0x0e0e11), chrome: rgb(0x131317), surface: rgb(0x17171c), raised: rgb(0x1f1f26), inset: rgb(0x25252e),
	hair: rgb(0x24242d), hairFirm: rgb(0x343440),
	ink: rgb(0xf2f2f6), dim: rgb(0x90909e), faint: rgb(0x71717f),
	tint: rgb(0x23232c), pressed: rgb(0x2d2d38),
	accent: rgb(0xf2f2f6), accentPressed: rgb(0xc4c4c9), onAccent: rgb(0x0e0e11),
	halo: core.RGBA(0xf2f2f6, 0.24),
	live: rgb(0x4cc38a), liveBg: rgb(0x14251e), liveBorder: rgb(0x20402f),
	down: rgb(0xf26b6b), downBg: rgb(0x2b181b), downBorder: rgb(0x4b2529),
	amber: rgb(0xe9b04a), amberBg: rgb(0x292113), amberBorder: rgb(0x473718),
	veil:   core.RGBA(0x050508, 0.68),
	shadow: core.RGBA(0x000000, 0.24), shadowDrop: core.RGBA(0x000000, 0.28),
	floatA: core.RGBA(0x000000, 0.36), floatB: core.RGBA(0x000000, 0.56),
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
		to.Background, to.Surface, to.SurfaceHover, to.SurfacePressed = p.bg, p.surface, p.tint, p.pressed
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
	apply(&th.Dark, darkPalette, rgb(0x4c4c53), darkPalette.surface)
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
