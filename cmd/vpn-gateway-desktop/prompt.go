//go:build desktop

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"strconv"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo/core"

	vgui "github.com/vpn-gateway/vpn-gateway/internal/client/ui"
)

// promptKinds are the questions this dialog knows how to ask; anything else
// is asked as plain text.
var promptKinds = map[string]bool{"sms": true, "totp": true, "captcha": true, "url": true, "password": true, "vnc": true}

// askable is the first question a person can answer here. A sign-on that
// ends in a cookie is the sign-on window's: only a view this application
// opened itself can read the cookie, so it is not asked twice.
func askable(prompts []vgui.PromptView) (vgui.PromptView, bool) {
	for _, p := range prompts {
		if p.Type == "url" && p.CookieName != "" && p.URL != "" {
			continue
		}
		return p, true
	}
	return vgui.PromptView{}, false
}

// captchaImage is a captcha's picture and its size in pixels, which is what
// the clicks on it are measured in.
type captchaImage struct {
	data          []byte
	width, height int
}

// decodeCaptcha reads a captcha's picture from the data URI, or bare base64,
// the service sends.
func decodeCaptcha(raw string) (captchaImage, bool) {
	if i := strings.Index(raw, ","); strings.HasPrefix(raw, "data:") && i >= 0 {
		raw = raw[i+1:]
	}
	data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw))
	if err != nil {
		return captchaImage{}, false
	}
	cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || cfg.Width == 0 || cfg.Height == 0 {
		return captchaImage{}, false
	}
	return captchaImage{data, cfg.Width, cfg.Height}, true
}

// click is a press on a captcha, in the picture's own pixels.
type click struct{ X, Y int }

// captchaAnswer is what the gateway expects for clicks on a picture.
func captchaAnswer(clicks []click, img captchaImage) string {
	coords := make([][2]int, len(clicks))
	for i, c := range clicks {
		coords[i] = [2]int{c.X, c.Y}
	}
	b, _ := json.Marshal(struct {
		Coordinates [][2]int `json:"coordinates"`
		Width       int      `json:"width"`
		Height      int      `json:"height"`
	}{coords, img.width, img.height})
	return string(b)
}

// promptDialog asks the questions a gateway's login raised -- a code, a
// password, clicks on a picture -- in the web interface's prompt box, and
// posts the answer back to the service.
func promptDialog(cx *core.Scope, k *ctl) core.Node {
	t := k.t

	current := core.NewMemo(cx, func() *vgui.PromptView {
		p, ok := askable(k.st().Prompts)
		if !ok {
			return nil
		}
		return &p
	})
	// id is what the box is showing; it changes only when the question does,
	// so a state arriving mid-answer keeps what was typed.
	id := core.NewMemo(cx, func() string {
		if p := current.Get(); p != nil {
			return p.ID
		}
		return ""
	})
	// dismissed is a question somebody deferred here, which stays hidden
	// until the service drops it, so it does not flash back in between.
	dismissed := core.NewSignal(cx, "")
	open := func() bool { return id.Get() != "" && id.Get() != dismissed.Get() }

	value := core.NewSignal(cx, "")
	clicks := core.NewSignalFunc(cx, []click(nil), func(a, b []click) bool { return false })
	shown := core.NewSignal(cx, core.Size{})
	sending := core.NewSignal(cx, false)
	why := core.NewSignal(cx, note{})
	cx.Effect(func() {
		id.Get()
		value.Set("")
		clicks.Set(nil)
		why.Set(note{})
	})

	prompt := func() vgui.PromptView {
		if p := current.Get(); p != nil {
			return *p
		}
		return vgui.PromptView{}
	}
	captcha := core.NewMemo(cx, func() *captchaImage {
		p := prompt()
		if p.Type != "captcha" || p.Image == "" {
			return nil
		}
		img, ok := decodeCaptcha(p.Image)
		if !ok {
			return nil
		}
		return &img
	})
	answer := func() string {
		if img := captcha.Get(); img != nil {
			if len(clicks.Get()) == 0 {
				return ""
			}
			return captchaAnswer(clicks.Get(), *img)
		}
		return strings.TrimSpace(value.Get())
	}
	cookieSignOn := func() bool { p := prompt(); return p.Type == "url" && p.CookieName != "" }

	send := func() {
		pid, v := id.GetUntracked(), answer()
		if pid == "" || v == "" {
			return
		}
		k.run(sending, why, "", func(ctx context.Context, a *api) error {
			if err := a.Answer(ctx, pid, v); err != nil {
				return err
			}
			k.app.Post(func() { dismissed.Set(pid) })
			return nil
		})
	}
	skip := func() {
		pid := id.GetUntracked()
		dismissed.Set(pid)
		// Tell the service, or the question sits in its queue until it
		// expires and is raised again, past its deadline.
		k.run(nil, nil, "", func(ctx context.Context, a *api) error { return a.Defer(ctx, pid) })
	}

	// The countdown ticks once a second while a question with a deadline is
	// showing.
	now := core.NewSignal(cx, time.Now())
	tick := time.NewTicker(time.Second)
	done := make(chan struct{})
	cx.Cleanup(func() { tick.Stop(); close(done) })
	go func() {
		for {
			select {
			case <-done:
				return
			case at := <-tick.C:
				cx.Post(func() {
					if open() && !prompt().ExpiresAt.IsZero() {
						now.Set(at)
					}
				})
			}
		}
	}()

	title := func() string {
		p := prompt()
		switch {
		case cookieSignOn():
			return t("k.sso.t")
		case promptKinds[p.Type]:
			return t("k." + p.Type + ".t")
		}
		return t("auth.generic")
	}
	explain := func() string {
		p := prompt()
		if w := why.Get(); w.Kind == "bad" {
			return w.Text
		}
		if cookieSignOn() {
			lead := ""
			if p.Prompt != "" {
				lead = p.Prompt + " "
			}
			return lead + t("k.sso.w", p.CookieName)
		}
		if p.Prompt != "" {
			return p.Prompt
		}
		if promptKinds[p.Type] {
			return t("k." + p.Type + ".w")
		}
		return t("prompt.fallback")
	}

	captchaView := func(cx *core.Scope) core.Node {
		img := captcha.Get()
		return core.View{Style: core.Style{AlignItems: core.AlignCenter, Gap: 8}, Children: []core.Node{
			core.View{Style: core.Style{Cursor: core.CursorCrosshair}, Children: []core.Node{
				core.Image{
					Source: core.ImageSource{Data: img.data, Size: core.Size{Width: core.Points(img.width), Height: core.Points(img.height)}},
					StyleFunc: func() core.Style {
						p := pal(cx)
						return core.Style{Width: core.Pt(core.Points(min(img.width, 470))), AspectRatio: float32(img.width) / float32(img.height),
							CornerRadius: radius, BorderWidth: 1, BorderColor: p.hair}
					},
					Label:    t("k.captcha.t"),
					TestID:   "prompt-captcha",
					OnLayout: func(b core.Bounds) { shown.Set(b.Size) },
					OnPress: func(e core.PressEvent) {
						s := shown.GetUntracked()
						if s.Width <= 0 || s.Height <= 0 {
							return
						}
						c := click{
							X: int(float32(e.Position.X) * float32(img.width) / float32(s.Width)),
							Y: int(float32(e.Position.Y) * float32(img.height) / float32(s.Height)),
						}
						clicks.Set(append(clicks.GetUntracked(), c))
					},
				},
				core.Each(func() []click { return clicks.Get() }, func(c click) click { return c },
					func(cx *core.Scope, item func() click, index func() int) core.Node {
						const d = 22
						return core.View{
							StyleFunc: func() core.Style {
								c, s := item(), shown.Get()
								x := core.Points(c.X) * s.Width / core.Points(img.width)
								y := core.Points(c.Y) * s.Height / core.Points(img.height)
								return core.Style{
									Position: core.Absolute, Left: core.Pt(x - d/2), Top: core.Pt(y - d/2),
									Width: core.Pt(d), Height: core.Pt(d), CornerRadius: d / 2, PointerEvents: core.PointerEventsNone,
									Background: rgb(0x111114), BorderWidth: 1, BorderColor: rgb(0xffffff), AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter,
									Shadows: shadowFloat(lightPalette),
								}
							},
							Children: []core.Node{
								label(cx, func() string { return strconv.Itoa(index() + 1) }, func(p palette) core.Style {
									return core.Style{FontSize: 12, FontWeight: core.FontWeightBold, Color: rgb(0xffffff)}
								}),
							},
						}
					}),
			}},
			act{Kind: btnQuiet, Small: true, Text: func() string { return t("prompt.clear") },
				Disabled: func() bool { return len(clicks.Get()) == 0 }, OnPress: func() { clicks.Set(nil) }},
		}}
	}

	link := core.Show{
		When: func() bool { p := prompt(); return p.URL != "" || p.VNCPort != 0 },
		Then: func(cx *core.Scope) core.Node {
			return core.View{
				Role: core.RoleLink, TestID: "prompt-link",
				LabelFunc: func() string { return prompt().URL },
				OnPress: func(core.PressEvent) {
					if u := prompt().URL; u != "" {
						openOutside(k.app, u)
					}
				},
				StyleFunc: func() core.Style {
					p := pal(cx)
					s := core.Style{Padding: core.Edges{Top: 8, Bottom: 8, Left: 12, Right: 12}, Background: p.inset, CornerRadius: radius}
					if prompt().URL != "" {
						s.Cursor = core.CursorPointer
					}
					return s
				},
				Children: []core.Node{label(cx, func() string {
					if u := prompt().URL; u != "" {
						return u
					}
					return t("prompt.vnc")
				}, func(p palette) core.Style {
					return core.Style{FontSize: 12, Color: p.ink, TextDecoration: core.TextDecorationUnderline}
				})},
			}
		},
	}

	expiry := label(cx, func() string {
		p := prompt()
		if p.ExpiresAt.IsZero() {
			return ""
		}
		left := p.ExpiresAt.Sub(now.Get())
		if left <= 0 {
			return t("prompt.expired")
		}
		return t("prompt.expires", duration(t, left))
	}, func(p palette) core.Style {
		c := p.dim
		if at := prompt().ExpiresAt; !at.IsZero() && at.Sub(now.Get()) < 30*time.Second {
			c = p.down
		}
		return core.Style{FontSize: 12, Color: c}
	})

	return modal(cx, open, 520, "prompt", func(cx *core.Scope) []core.Node {
		return []core.Node{
			row(8,
				badge(cx, func() string { p := prompt(); return p.Tunnel + " · " + p.Type }, fixed(tagAmber), false),
				growing(label(cx, title, inkText(16, core.FontWeightSemibold))),
			),
			label(cx, explain, func(p palette) core.Style {
				c := p.dim
				if why.Get().Kind == "bad" {
					c = p.down
				}
				return core.Style{FontSize: 12.5, Color: c}
			}),
			link,
			core.Show{
				When: func() bool { return captcha.Get() != nil },
				Then: captchaView,
				Else: func(cx *core.Scope) core.Node {
					return core.Show{
						// A person on the gateway's own desktop answers this
						// one; there is nothing to type here.
						When: func() bool { return prompt().VNCPort == 0 },
						Then: func(cx *core.Scope) core.Node {
							return field{
								Value: value.Get, OnChange: value.Set, OnSubmit: func(string) { send() },
								Masked: prompt().Type == "password", AutoFocus: true, Center: true, Big: true,
								Placeholder: func() string {
									p := prompt()
									switch {
									case cookieSignOn():
										return p.CookieName
									case p.Type == "url":
										return "https://…"
									}
									return ""
								},
								Label: title, TestID: "prompt-value",
							}
						},
					}
				},
			},
			row(8,
				growing(expiry),
				act{TestID: "prompt-skip", Kind: btnQuiet, Text: func() string { return t("prompt.later") }, OnPress: skip},
				act{TestID: "prompt-send", Kind: btnPrimary, Text: func() string { return t("prompt.send") },
					Disabled: func() bool { return sending.Get() || answer() == "" }, OnPress: send},
			),
		}
	})
}
