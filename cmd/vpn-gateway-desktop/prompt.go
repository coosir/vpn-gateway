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
	"github.com/nsgo-dev/nsgo/ui"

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
// password, clicks on a picture -- and posts the answer back to the service.
func promptDialog(cx *core.Scope, k *ctl) core.Node {
	t := k.t
	colors := ui.ColorsOf(cx)

	current := core.NewMemo(cx, func() *vgui.PromptView {
		p, ok := askable(k.st().Prompts)
		if !ok {
			return nil
		}
		return &p
	})
	// id is what the dialog is showing; it changes only when the question
	// does, so a state arriving mid-answer keeps what was typed.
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
	cx.Effect(func() {
		id.Get()
		value.Set("")
		clicks.Set(nil)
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
		k.run(sending, "", func(ctx context.Context, a *api) error {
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
		k.run(nil, "", func(ctx context.Context, a *api) error { return a.Defer(ctx, pid) })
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
			return t("prompt.sso.title")
		case promptKinds[p.Type]:
			return t("prompt." + p.Type + ".title")
		}
		return t("prompt.generic.title")
	}
	why := func() string {
		p := prompt()
		if p.Prompt != "" {
			return p.Prompt
		}
		if promptKinds[p.Type] {
			return t("prompt." + p.Type + ".detail")
		}
		return t("prompt.generic.detail")
	}

	captchaView := core.Show{
		When: func() bool { return captcha.Get() != nil },
		Then: func(cx *core.Scope) core.Node {
			img := captcha.Get()
			return core.View{Style: core.Style{Gap: 6}, Children: []core.Node{
				core.View{Style: core.Style{AlignSelf: core.AlignStart}, Children: []core.Node{
					core.Image{
						Source: core.ImageSource{Data: img.data, Size: core.Size{Width: core.Points(img.width), Height: core.Points(img.height)}},
						Style: core.Style{
							Width:       core.Pt(core.Points(min(img.width, 360))),
							AspectRatio: float32(img.width) / float32(img.height),
						},
						Label:    t("prompt.captcha.title"),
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
										Width: core.Pt(d), Height: core.Pt(d), CornerRadius: d / 2,
										Background: colors.Accent(), AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter,
									}
								},
								Children: []core.Node{
									ui.Textf(func() string { return strconv.Itoa(index() + 1) }, 12, core.FontWeightSemibold, colors.OnAccent),
								},
							}
						}),
				}},
				row(8,
					grow(mutedOf(cx, 12, func() string { return t("prompt.captcha.clicks", len(clicks.Get())) })),
					ui.Button{Text: t("prompt.captcha.reset"), Variant: ui.ButtonGhost, Size: ui.SizeSmall,
						Disabled: func() bool { return len(clicks.Get()) == 0 },
						OnPress:  func() { clicks.Set(nil) }},
				),
			}}
		},
		Else: func(cx *core.Scope) core.Node {
			return core.Show{
				// A person on the gateway's own desktop answers this one;
				// there is nothing to type here.
				When: func() bool { return prompt().VNCPort == 0 },
				Then: func(cx *core.Scope) core.Node {
					return ui.Input{
						Value: value.Get, OnChange: value.Set, OnSubmit: func(string) { send() },
						Masked: prompt().Type == "password", AutoFocus: true,
						PlaceholderFunc: func() string {
							p := prompt()
							switch {
							case cookieSignOn():
								return p.CookieName
							case p.Type == "url":
								return "https://…"
							}
							return ""
						},
						Label: title(), TestID: "prompt-value",
					}
				},
			}
		},
	}

	link := core.Show{
		When: func() bool { return prompt().URL != "" },
		Then: func(cx *core.Scope) core.Node {
			return ui.Button{TextFunc: func() string { return t("prompt.open") }, Variant: ui.ButtonOutline, Size: ui.SizeSmall,
				OnPress: func() { cx.OpenURL(prompt().URL, nil) }}
		},
	}

	expiry := ui.Textf(func() string {
		p := prompt()
		if p.ExpiresAt.IsZero() {
			return ""
		}
		left := p.ExpiresAt.Sub(now.Get())
		if left <= 0 {
			return t("prompt.expired")
		}
		return t("prompt.expires", left.Round(time.Second).String())
	}, 12, core.FontWeightNormal, colors.Muted)

	return ui.Dialog{
		Open:      open,
		OnClose:   skip,
		OnConfirm: send,
		// Clicking beside the box is too easy a way to lose a code that
		// was on its way.
		NoCloseOnBackdropPress: true,
		TitleFunc:              title,
		DescriptionFunc:        why,
		TestID:                 "prompt",
		Children: []core.Node{
			mutedOf(cx, 12, func() string { p := prompt(); return p.Tunnel + " · " + p.Type }),
			captchaView,
			link,
			expiry,
		},
		Footer: []core.Node{
			ui.Button{TestID: "prompt-skip", Text: t("prompt.skip"), Variant: ui.ButtonOutline, OnPress: skip},
			ui.Button{TestID: "prompt-send", Text: t("prompt.send"), Variant: ui.ButtonPrimary, Busy: sending.Get,
				Disabled: func() bool { return answer() == "" }, OnPress: send},
		},
	}
}
