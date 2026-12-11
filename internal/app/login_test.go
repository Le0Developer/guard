package app

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestLoginAutomaticallySelectsOnlyUpstream(t *testing.T) {
	f := newUpstreamFixture(t)
	for _, passwordDisabled := range []bool{false, true} {
		f.a.Config.PasswordDisabled = passwordDisabled
		r := httptest.NewRequest("GET", "/login?r=%2Faccount&prompt=login&max_age=60", nil)
		w := httptest.NewRecorder()
		f.a.login(w, r)
		if !passwordDisabled {
			if w.Code != 200 || !strings.Contains(w.Body.String(), "Choose a sign-in method.") {
				t.Fatalf("multiple methods: %d %s", w.Code, w.Body.String())
			}
			continue
		}
		if w.Code != 303 {
			t.Fatalf("single upstream: %d %s", w.Code, w.Body.String())
		}
		u, err := url.Parse(w.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		if u.Scheme+"://"+u.Host+u.Path != f.p.AuthorizeUrl || q.Get("prompt") != "login" || q.Get("max_age") != "0" || q.Get("nonce") == "" || q.Get("state") == "" || q.Get("code_challenge") == "" {
			t.Fatalf("unexpected upstream redirect: %s", u)
		}
		for _, c := range w.Result().Cookies() {
			if c.Name == "login_session" {
				r.AddCookie(c)
			}
		}
		login, err := f.a.loginSession(r)
		if err != nil {
			t.Fatal(err)
		}
		if login.Provider != f.p.Slug || login.RedirectUri != "/account" {
			t.Fatalf("unexpected login session: provider=%q redirect=%q", login.Provider, login.RedirectUri)
		}
	}
}
