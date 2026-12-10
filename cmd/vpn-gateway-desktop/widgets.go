//go:build desktop

package main

import (
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"
)

// The console's controls, drawn as the web interface drew them: the same
// buttons, switches, badges, cards and fields, in the same palette.

// textStyle is a line of text's style, built from the palette showing.
type textStyle func(p palette) core.Style

// label is a line of text that follows content and the theme.
func label(cx *core.Scope, content func() string, style textStyle) core.Text {
	return core.Text{ContentFunc: content, StyleFunc: func() core.Style { return style(pal(cx)) }}
}

// fixed is content that does not change.
func fixed(s string) func() string { return func() string { return s } }

func inkText(size core.Points, weight core.FontWeight) textStyle {
	return func(p palette) core.Style { return core.Style{FontSize: size, FontWeight: weight, Color: p.ink} }
}

func dimText(size core.Points) textStyle {
	return func(p palette) core.Style { return core.Style{FontSize: size, Color: p.dim} }
}

func monoText(size core.Points, color func(palette) core.Color) textStyle {
	return func(p palette) core.Style { return core.Style{FontSize: size, FontFamily: mono, Color: color(p)} }
}

// growing lets a line take what its row has left, and wrap there.
func growing(t core.Text) core.Text {
	inner := t.StyleFunc
	t.StyleFunc = func() core.Style {
		s := inner()
		s.FlexGrow = 1
		s.FlexShrink = core.Shrink(1)
		s.MinWidth = core.Pt(0)
		return s
	}
	return t
}

// oneLine keeps a text on one line, ellipsized.
func oneLine(t core.Text) core.Text {
	t.MaxLines = 1
	t.EllipsizeMode = core.EllipsizeTail
	return t
}

// row lays nodes out side by side, centred on one line.
func row(gap core.Points, children ...core.Node) core.Node {
	return core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: gap}, Children: children}
}

// wrapRow is a row that wraps, as the web interface's toolbars do.
func wrapRow(gap core.Points, children ...core.Node) core.Node {
	return core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: gap, Wrap: core.Wrap}, Children: children}
}

func column(gap core.Points, children ...core.Node) core.Node {
	return core.View{Style: core.Style{Gap: gap}, Children: children}
}

// spacer takes the room a row has left.
func spacer() core.Node { return core.View{Style: core.Style{FlexGrow: 1}} }

// icon is a web icon at a size, in a color from the palette.
func icon(cx *core.Scope, name string, size core.Points, color func(palette) core.Color) core.Node {
	return core.Icon{SVG: webIcon(name), StyleFunc: func() core.Style {
		return core.Style{Width: core.Pt(size), Height: core.Pt(size), Color: color(pal(cx)), FlexShrink: core.Shrink(0)}
	}}
}

// btnKind is a button's look: .act, .act.primary, .act.danger, .act.quiet.
type btnKind uint8

const (
	btnDefault btnKind = iota
	btnPrimary
	btnDanger
	btnQuiet
)

// act is the web interface's button.act.
type act struct {
	Text     func() string
	Kind     btnKind
	Small    bool
	Disabled func() bool
	OnPress  func()
	TestID   string
}

func (b act) Render(cx *core.Scope) core.Node {
	off := func() bool { return b.Disabled != nil && b.Disabled() }
	return core.View{
		Role:      core.RoleButton,
		LabelFunc: b.Text,
		TestID:    b.TestID,
		Disabled:  off,
		Focusable: func() bool { return !off() },
		OnPress: func(core.PressEvent) {
			if !off() && b.OnPress != nil {
				b.OnPress()
			}
		},
		OnKeyDown: func(e core.KeyEvent) bool {
			if (e.Key == "Enter" || e.Key == " ") && !off() && b.OnPress != nil {
				b.OnPress()
				return true
			}
			return false
		},
		StyleFunc: func() core.Style {
			p := pal(cx)
			s := core.Style{
				Direction: core.Row, AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter, Gap: 6,
				Padding:      core.Edges{Top: 6, Bottom: 6, Left: 14, Right: 14},
				CornerRadius: radius, BorderWidth: 1, BorderColor: p.hairFirm, Background: p.surface,
				Cursor: core.CursorPointer, FlexShrink: core.Shrink(0),
				Transition: core.Transition{Duration: 150 * time.Millisecond},
				Hover:      &core.Style{BorderColor: p.primary, Background: p.primaryBg},
				Active:     &core.Style{Transform: core.Transform{Scale: 0.98}},
			}
			if b.Small {
				s.Padding = core.Edges{Top: 3, Bottom: 3, Left: 8, Right: 8}
			}
			switch b.Kind {
			case btnPrimary:
				s.Background, s.BorderColor = p.primary, p.primary
				s.Shadows = []core.BoxShadow{{Offset: core.Point{Y: 1}, Blur: 3, Color: core.RGBA(0x2080f0, 0.3)}}
				s.Hover = &core.Style{Background: p.primaryHover, BorderColor: p.primaryHover}
				s.Active = &core.Style{Background: p.primaryActive}
			case btnDanger:
				s.Background, s.BorderColor = p.downBg, p.downBorder
				s.Hover = &core.Style{Background: p.down, BorderColor: p.down}
			case btnQuiet:
				s.Background, s.BorderColor = core.RGBA(0, 0), core.RGBA(0, 0)
				if !b.Small {
					s.Padding = core.Edges{Top: 5, Bottom: 5, Left: 10, Right: 10}
				}
				s.Hover = &core.Style{Background: p.hair}
			}
			if off() {
				s.Opacity = core.Alpha(0.45)
				s.Cursor = core.CursorNotAllowed
				s.Hover, s.Active = nil, nil
			}
			return s
		},
		Children: []core.Node{
			core.Text{ContentFunc: b.Text, StyleFunc: func() core.Style {
				p := pal(cx)
				s := core.Style{FontSize: 12, FontWeight: core.FontWeightMedium, Color: p.ink}
				if b.Small {
					s.FontSize = 11
				}
				switch b.Kind {
				case btnPrimary:
					s.Color, s.FontWeight = p.onAccent, core.FontWeightSemibold
				case btnDanger:
					s.Color = p.down
				case btnQuiet:
					s.Color = p.dim
				}
				return s
			}},
		},
	}
}

// onOff is the web interface's .switch: a track and a sliding knob.
type onOff struct {
	Checked  func() bool
	OnChange func(bool)
	Disabled func() bool
	Big      bool
	Label    func() string
	TestID   string
}

func (s onOff) Render(cx *core.Scope) core.Node {
	scale := core.Points(1)
	if s.Big {
		scale = 1.25
	}
	off := func() bool { return s.Disabled != nil && s.Disabled() }
	flip := func() {
		if !off() && s.OnChange != nil {
			s.OnChange(!s.Checked())
		}
	}
	return core.View{
		Role: core.RoleSwitch, Checked: s.Checked, Disabled: off, LabelFunc: s.Label, TestID: s.TestID,
		Focusable: func() bool { return !off() },
		OnPress:   func(core.PressEvent) { flip() },
		OnKeyDown: func(e core.KeyEvent) bool {
			if e.Key == " " || e.Key == "Enter" {
				flip()
				return true
			}
			return false
		},
		StyleFunc: func() core.Style {
			p := pal(cx)
			bg := p.hairFirm
			if s.Checked() {
				bg = p.primary
			}
			st := core.Style{
				Width: core.Pt(40 * scale), Height: core.Pt(22 * scale), CornerRadius: 11 * scale,
				Background: bg, Cursor: core.CursorPointer, FlexShrink: core.Shrink(0),
				Transition: core.Transition{Duration: 220 * time.Millisecond},
			}
			if off() {
				st.Opacity, st.Cursor = core.Alpha(0.45), core.CursorNotAllowed
			}
			return st
		},
		Children: []core.Node{core.View{StyleFunc: func() core.Style {
			left := 3 * scale
			if s.Checked() {
				left += 18 * scale
			}
			return core.Style{
				Position: core.Absolute, Top: core.Pt(3 * scale), Left: core.Pt(left),
				Width: core.Pt(16 * scale), Height: core.Pt(16 * scale), CornerRadius: 8 * scale,
				Background: rgb(0xffffff),
				Shadows:    []core.BoxShadow{{Offset: core.Point{Y: 1}, Blur: 3, Color: core.RGBA(0, 0.25)}},
				Transition: core.Transition{Duration: 220 * time.Millisecond},
			}
		}}},
	}
}

// Badge kinds, as the web interface's .badge classes.
const (
	tagPlain   = ""
	tagPrimary = "primary"
	tagLive    = "live"
	tagDown    = "down"
	tagAmber   = "amber"
)

// badge is the web interface's .badge.
func badge(cx *core.Scope, text func() string, kind func() string, isMono bool) core.Node {
	return core.View{
		StyleFunc: func() core.Style {
			p := pal(cx)
			s := core.Style{Padding: core.Edges{Top: 2, Bottom: 2, Left: 7, Right: 7}, CornerRadius: 4,
				Background: p.hair, AlignSelf: core.AlignCenter, FlexShrink: core.Shrink(0)}
			switch kind() {
			case tagPrimary:
				s.Background, s.BorderWidth, s.BorderColor = p.primaryBg, 1, p.primaryBorder
			case tagLive:
				s.Background, s.BorderWidth, s.BorderColor = p.liveBg, 1, p.liveBorder
			case tagDown:
				s.Background, s.BorderWidth, s.BorderColor = p.downBg, 1, p.downBorder
			case tagAmber:
				s.Background, s.BorderWidth, s.BorderColor = p.amberBg, 1, p.amberBorder
			}
			return s
		},
		Children: []core.Node{core.Text{ContentFunc: text, StyleFunc: func() core.Style {
			p := pal(cx)
			c := p.dim
			switch kind() {
			case tagPrimary:
				c = p.primary
			case tagLive:
				c = p.live
			case tagDown:
				c = p.down
			case tagAmber:
				c = p.amber
			}
			s := core.Style{FontSize: 10.5, FontWeight: core.FontWeightSemibold, Color: c}
			if isMono {
				s.FontFamily = mono
			}
			return s
		}}},
	}
}

// cardStyle is the web interface's .card.
func cardStyle(p palette) core.Style {
	return core.Style{
		Background: p.surface, BorderWidth: 1, BorderColor: p.hair, CornerRadius: radiusLg,
		Padding: core.Edges{Top: 18, Bottom: 18, Left: 20, Right: 20}, Shadows: shadowSm(p),
		Hover: &core.Style{BorderColor: p.hairFirm},
	}
}

func card(cx *core.Scope, children ...core.Node) core.Node {
	return core.View{StyleFunc: func() core.Style { return cardStyle(pal(cx)) }, Children: children}
}

// cardTitle is .card-title.
func cardTitle(cx *core.Scope, text func() string) core.Text {
	return label(cx, text, inkText(13.5, core.FontWeightBold))
}

// paneHeader is a pane's h2 and the line under it.
func paneHeader(cx *core.Scope, title, sub func() string) core.Node {
	return core.View{Style: core.Style{Gap: 5, Margin: core.Edges{Bottom: 6}}, Children: []core.Node{
		label(cx, title, inkText(18, core.FontWeightBold)),
		label(cx, sub, func(p palette) core.Style {
			return core.Style{FontSize: 12.5, Color: p.dim, MaxWidth: core.Pt(620)}
		}),
	}}
}

// sectionLabel is the small upper-case heading over a list.
func sectionLabel(cx *core.Scope, text func() string) core.Text {
	return label(cx, text, func(p palette) core.Style {
		return core.Style{FontSize: 12, FontWeight: core.FontWeightSemibold, Color: p.dim,
			TextTransform: core.TextTransformUppercase, LetterSpacingEm: 0.06}
	})
}

// field is a text field in the web interface's look.
type field struct {
	Value       func() string
	OnChange    func(string)
	OnSubmit    func(string)
	Placeholder func() string
	Masked      bool
	Multiline   bool
	Mono        bool
	Center      bool
	Big         bool
	Rows        int
	Width       core.Points
	AutoFocus   bool
	Label       func() string
	TestID      string
}

func (f field) Render(cx *core.Scope) core.Node {
	return core.Input{
		Value: f.Value, OnChange: f.OnChange, OnSubmit: f.OnSubmit, PlaceholderFunc: f.Placeholder,
		Masked: f.Masked, Multiline: f.Multiline, AutoFocus: f.AutoFocus, LabelFunc: f.Label, TestID: f.TestID,
		NoAutoCorrect: true, AutoCapitalize: core.AutoCapitalizeNone,
		StyleFunc: func() core.Style {
			p := pal(cx)
			s := core.Style{
				FontSize: 12.5, Color: p.ink, Background: p.surface, PlaceholderColor: p.faint,
				BorderWidth: 1, BorderColor: p.hairFirm, CornerRadius: radius,
				Padding: core.Edges{Top: 7, Bottom: 7, Left: 11, Right: 11}, MinWidth: core.Pt(0), FlexGrow: 1, FlexShrink: core.Shrink(1),
				Focus: &core.Style{BorderColor: p.primary,
					Shadows: []core.BoxShadow{{Spread: 3, Color: core.RGBA(0x2080f0, 0.18)}}},
			}
			if f.Mono {
				s.FontFamily, s.FontSize = mono, 12
			}
			if f.Center {
				s.TextAlign = core.TextAlignCenter
			}
			if f.Big {
				s.FontSize, s.Padding = 16, core.All(10)
			}
			if f.Multiline {
				rows := f.Rows
				if rows == 0 {
					rows = 3
				}
				s.Height = core.Pt(core.Points(rows)*18 + 16)
			}
			if f.Width > 0 {
				s.Width, s.FlexGrow = core.Pt(f.Width), 0
			}
			return s
		},
	}
}

// choice is a select in the web interface's look.
func choice[T comparable](cx *core.Scope, options func() []ui.Option[T], value func() T, onChange func(T), width core.Points, testID string, name func() string) core.Node {
	s := ui.Select[T]{OptionsFunc: options, Value: value, OnChange: onChange, TestID: testID, LabelFunc: name}
	if width > 0 {
		s.Style = core.Style{Width: core.Pt(width)}
	} else {
		s.Style = core.Style{FlexGrow: 1, MinWidth: core.Pt(0)}
	}
	return s
}

// opt is an option of a choice.
func opt[T comparable](v T, text string) ui.Option[T] { return ui.Option[T]{Value: v, Label: text} }

// note is the line beside a toolbar's buttons that says how its last action
// went, as the web interface's .note.
type note struct {
	Text string
	Kind string // "", "good" or "bad"
}

func noteView(cx *core.Scope, n *core.Signal[note]) core.Text {
	return core.Text{ContentFunc: func() string { return n.Get().Text }, StyleFunc: func() core.Style {
		p := pal(cx)
		s := core.Style{FontSize: 12, Color: p.dim, FlexShrink: core.Shrink(1)}
		switch n.Get().Kind {
		case "good":
			s.Color, s.FontWeight = p.live, core.FontWeightMedium
		case "bad":
			s.Color, s.FontWeight = p.down, core.FontWeightMedium
		}
		return s
	}}
}

// banner is the web interface's .alert-banner, shown while when holds.
func banner(cx *core.Scope, kind string, when func() bool, text func() string) core.Node {
	return core.Show{When: when, Then: func(cx *core.Scope) core.Node {
		return core.View{StyleFunc: func() core.Style {
			p := pal(cx)
			bg, border := p.amberBg, p.amberBorder
			switch kind {
			case "danger":
				bg, border = p.downBg, p.downBorder
			case "info":
				bg, border = p.primaryBg, p.primaryBorder
			}
			return core.Style{Padding: core.Edges{Top: 10, Bottom: 10, Left: 14, Right: 14}, CornerRadius: radius,
				Background: bg, BorderWidth: 1, BorderColor: border}
		}, Children: []core.Node{label(cx, text, func(p palette) core.Style {
			c := p.amber
			switch kind {
			case "danger":
				c = p.down
			case "info":
				c = p.primary
			}
			return core.Style{FontSize: 12, Color: c}
		})}}
	}}
}

// emptyState is the dashed box a list shows when it has nothing in it.
func emptyState(cx *core.Scope, text func() string) core.Node {
	return core.View{StyleFunc: func() core.Style {
		p := pal(cx)
		return core.Style{BorderWidth: 2, BorderStyle: core.BorderDashed, BorderColor: p.hairFirm, CornerRadius: radiusLg,
			Padding: core.Edges{Top: 36, Bottom: 36, Left: 20, Right: 20}, AlignItems: core.AlignCenter}
	}, Children: []core.Node{label(cx, text, func(p palette) core.Style {
		return core.Style{FontSize: 13, Color: p.dim, TextAlign: core.TextAlignCenter}
	})}}
}

// checkRow is the web interface's .check-row: a title and a hint beside a
// switch, on the page's background.
func checkRow(cx *core.Scope, title, hint func() string, control core.Node) core.Node {
	return core.View{StyleFunc: func() core.Style {
		p := pal(cx)
		return core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 12,
			Padding: core.Edges{Top: 10, Bottom: 10, Left: 14, Right: 14}, Background: p.bg,
			CornerRadius: radius, BorderWidth: 1, BorderColor: p.hair}
	}, Children: []core.Node{
		core.View{Style: core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1), Gap: 2}, Children: []core.Node{
			label(cx, title, inkText(12.5, core.FontWeightBold)),
			label(cx, hint, dimText(11)),
		}},
		control,
	}}
}

// formField is .field: a label over a control, a hint under it.
func formField(cx *core.Scope, title func() string, hint func() string, control core.Node) core.Node {
	children := []core.Node{}
	if title != nil {
		children = append(children, label(cx, title, inkText(12, core.FontWeightSemibold)))
	}
	children = append(children, control)
	if hint != nil {
		children = append(children, label(cx, hint, func(p palette) core.Style {
			return core.Style{FontSize: 11.5, Color: p.dim}
		}))
	}
	return core.View{Style: core.Style{Gap: 6, MaxWidth: core.Pt(640)}, Children: children}
}

// modal is the web interface's .veil and .prompt-box: a box over the dimmed
// window, shown while open holds.
func modal(cx *core.Scope, open func() bool, width core.Points, testID string, children func(cx *core.Scope) []core.Node) core.Node {
	return core.Show{When: open, Then: func(cx *core.Scope) core.Node {
		return core.View{
			StyleFunc: func() core.Style {
				return core.Style{Position: core.Fixed, Top: core.Pt(0), Left: core.Pt(0), Right: core.Pt(0), Bottom: core.Pt(0),
					ZIndex: 80, Background: pal(cx).veil, AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter,
					Padding: core.All(20)}
			},
			Children: []core.Node{ui.ScrollView{Children: []core.Node{core.View{
				Role: core.RoleDialog, TestID: testID,
				// Presses inside the box stay inside it.
				OnPress: func(core.PressEvent) {},
				StyleFunc: func() core.Style {
					p := pal(cx)
					return core.Style{Width: core.Pt(width), MaxWidth: core.Pct(100), Background: p.surface,
						BorderWidth: 1, BorderColor: p.hairFirm, CornerRadius: radiusXl, Padding: core.All(24), Gap: 14,
						Shadows: []core.BoxShadow{{Offset: core.Point{Y: 12}, Blur: 24, Spread: -4, Color: core.RGBA(0, 0.25)}}}
				},
				Children: children(cx),
			}}}},
		}
	}}
}

// modalTitle is a modal's heading.
func modalTitle(cx *core.Scope, text func() string) core.Text {
	return label(cx, text, inkText(16, core.FontWeightBold))
}

// smallLabel is the label over a field in a modal's form.
func smallLabel(cx *core.Scope, text func() string) core.Text {
	return label(cx, text, func(p palette) core.Style {
		return core.Style{FontSize: 11.5, FontWeight: core.FontWeightSemibold, Color: p.dim}
	})
}
