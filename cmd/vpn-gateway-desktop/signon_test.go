//go:build desktop

package main

import (
	"strings"
	"testing"
)

// The gateway names the cookie and this application builds a regular
// expression out of that name. Both go into the page as JavaScript literals,
// so a quote in either would end the string it sits in and leave a broken
// script in a window somebody is signing into.
func TestTheCaptureScriptQuotesWhatCameFromTheGateway(t *testing.T) {
	js := captureScript(`acSaml"v2'Token`, `http://127.0.0.1:1/a"b`)

	if strings.Contains(js, `"acSaml"v2`) {
		t.Errorf("the cookie name was not quoted:\n%s", js)
	}
	if !strings.Contains(js, `"acSaml\"v2'Token"`) {
		t.Errorf("the cookie name is not a JavaScript literal:\n%s", js)
	}
	if !strings.Contains(js, `"http://127.0.0.1:1/a\"b"`) {
		t.Errorf("the callback address is not a JavaScript literal:\n%s", js)
	}
}

// It has to do nothing at all until the cookie appears. Identity provider
// pages come and go underneath it, and one that reached for anything else on
// them would be reading a corporate login rather than the one value it is
// there for.
func TestTheCaptureScriptOnlyReadsTheOneCookie(t *testing.T) {
	js := captureScript("acSamlv2Token", "http://127.0.0.1:1/abc")

	if !strings.Contains(js, "document.cookie.match(re)") {
		t.Errorf("it does not read the cookie by name:\n%s", js)
	}
	if !strings.Contains(js, "if(!m||!m[1])return;") {
		t.Errorf("it acts before the cookie is there:\n%s", js)
	}
	for _, reach := range []string{"document.forms", "querySelector", "innerHTML", "localStorage"} {
		if strings.Contains(js, reach) {
			t.Errorf("it touches %q, which is not the value it is here for:\n%s", reach, js)
		}
	}
}

// A navigation, not a request: a page on the gateway's origin is not allowed
// to make requests to loopback and does not need to be.
func TestTheAnswerGoesBackAsANavigation(t *testing.T) {
	js := captureScript("acSamlv2Token", "http://127.0.0.1:1/abc")
	if !strings.Contains(js, "location.replace(") {
		t.Errorf("the answer is not sent by navigating:\n%s", js)
	}
	if strings.Contains(js, "fetch(") || strings.Contains(js, "XMLHttpRequest") {
		t.Errorf("the answer is sent by a request, which loopback will refuse:\n%s", js)
	}
	if !strings.Contains(js, "encodeURIComponent(m[1])") {
		t.Errorf("the value is not escaped into the address:\n%s", js)
	}
}
