package app

import (
	"context"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/le0developer/guard/internal/db"
	"github.com/le0developer/guard/internal/security"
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

func TestSuspendedPasswordLoginReason(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	hash, err := security.HashPassword("correct-password")
	if err != nil {
		t.Fatal(err)
	}
	user, err := a.Q.CreateUser(ctx, db.CreateUserParams{Username: "suspended", Password: hash, Role: "User", WebauthnUserID: []byte(security.Token())})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Pool.Exec(ctx, "UPDATE users SET disabled=true WHERE id=$1", user.ID); err != nil {
		t.Fatal(err)
	}
	h := a.Handler()
	for _, check := range []struct{ username, password, message string }{
		{"suspended", "wrong-password", "Invalid username or password."},
		{"missing", "correct-password", "Invalid username or password."},
		{"suspended", "correct-password", "This account has been suspended. Contact your administrator."},
	} {
		t.Run(check.username+"/"+check.password, func(t *testing.T) {
			get := httptest.NewRecorder()
			h.ServeHTTP(get, httptest.NewRequest("GET", "/login/password", nil))
			cookies := get.Result().Cookies()
			var raw, csrf string
			for _, cookie := range cookies {
				if cookie.Name == "login_session" {
					raw = cookie.Value
				}
				if cookie.Name == "csrf_token" {
					csrf = cookie.Value
				}
			}
			login, err := a.Q.LoginSessionByTokenHash(ctx, security.Hash(raw))
			if err != nil {
				t.Fatal(err)
			}
			form := url.Values{"email": {check.username}, "password": {check.password}, "csrf_token": {csrf}, "login_token": {login.InternalToken}}
			req := httptest.NewRequest("POST", "/login/password", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			for _, cookie := range cookies {
				req.AddCookie(cookie)
			}
			out := httptest.NewRecorder()
			h.ServeHTTP(out, req)
			if out.Code != 401 || !strings.Contains(out.Body.String(), check.message) {
				t.Fatalf("login: %d %s", out.Code, out.Body.String())
			}
			if check.message == "Invalid username or password." && strings.Contains(out.Body.String(), "suspended.") {
				t.Fatal("account status disclosed without valid credentials")
			}
			sessions, err := a.Q.SessionsByUserId(ctx, user.ID)
			if err != nil || len(sessions) != 0 {
				t.Fatalf("sessions=%d err=%v", len(sessions), err)
			}
		})
	}
}
