package app

import (
	"context"
	"encoding/json"
	"github.com/le0developer/guard/internal/db"
	"github.com/le0developer/guard/internal/security"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestForwardAuthenticatedRequestsBypassRateLimit(t *testing.T) {
	a, c, u, s := forwardFixture(t)
	ctx := context.Background()
	if _, err := a.Q.CreateForwardAuthSession(ctx, db.CreateForwardAuthSessionParams{ClientID: c.ID, UserID: u.ID, SessionID: s.ID, TokenHash: security.Hash("authenticated-app"), Origin: "https://app.example.com", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	public, forward := a.Handler(), a.ForwardHandler()
	for range 59 {
		w := httptest.NewRecorder()
		public.ServeHTTP(w, httptest.NewRequest("GET", "/missing", nil))
		if w.Code != http.StatusNotFound {
			t.Fatalf("initial API admission: %d", w.Code)
		}
	}
	checkAuthenticated := func(path, original string) {
		t.Helper()
		r := forwardRequest(path, original)
		r.AddCookie(&http.Cookie{Name: forwardCookie(c.ID, "https://app.example.com"), Value: "authenticated-app"})
		w := httptest.NewRecorder()
		forward.ServeHTTP(w, r)
		if w.Code != http.StatusOK || w.Header().Get("X-Guard-Username") != u.Username {
			t.Fatalf("authenticated check limited: %d %s", w.Code, w.Body.String())
		}
	}
	checkAuthenticated("/auth_request", "/private")
	checkAuthenticated("/", "/static/app.js")
	last := httptest.NewRecorder()
	public.ServeHTTP(last, httptest.NewRequest("GET", "/missing", nil))
	if last.Code != http.StatusNotFound {
		t.Fatalf("authenticated checks consumed the shared quota: %d", last.Code)
	}
	checkAuthenticated("/auth_request", "/static/app.css")
	limited := httptest.NewRecorder()
	public.ServeHTTP(limited, httptest.NewRequest("GET", "/missing", nil))
	if limited.Code != http.StatusTooManyRequests {
		t.Fatalf("public API no longer limited: %d", limited.Code)
	}

	if _, err := a.Q.CreateForwardAuthSession(ctx, db.CreateForwardAuthSessionParams{ClientID: c.ID, UserID: u.ID, SessionID: s.ID, TokenHash: security.Hash("expired-app"), Origin: "https://app.example.com", ExpiresAt: time.Now().Add(-time.Minute)}); err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{"", "invalid-app", "expired-app"} {
		r := forwardRequest("/auth_request", "/private")
		if token != "" {
			r.AddCookie(&http.Cookie{Name: forwardCookie(c.ID, "https://app.example.com"), Value: token})
		}
		w := httptest.NewRecorder()
		forward.ServeHTTP(w, r)
		if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" || w.Header().Get("Location") != "" || len(w.Result().Cookies()) != 0 {
			t.Fatalf("unauthenticated check bypassed quota: %q %d", token, w.Code)
		}
	}
	if _, err := a.Pool.Exec(ctx, "UPDATE users SET disabled=true WHERE id=$1", u.ID); err != nil {
		t.Fatal(err)
	}
	r := forwardRequest("/auth_request", "/private")
	r.AddCookie(&http.Cookie{Name: forwardCookie(c.ID, "https://app.example.com"), Value: "authenticated-app"})
	w := httptest.NewRecorder()
	forward.ServeHTTP(w, r)
	if w.Code != http.StatusTooManyRequests || w.Header().Get("X-Guard-User-Id") != "" {
		t.Fatalf("revoked identity bypassed unauthenticated quota: %d", w.Code)
	}
	var flows int
	if err := a.Pool.QueryRow(ctx, "SELECT count(*) FROM forward_auth_requests").Scan(&flows); err != nil || flows != 0 {
		t.Fatalf("limited checks allocated login flows: %d %v", flows, err)
	}
}

func TestForwardUnauthenticatedCallbacksAreLimited(t *testing.T) {
	a := &App{}
	h := a.Handler()
	for range 60 {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/missing", nil))
	}
	r := forwardRequest(forwardCallback, forwardCallback+"?state=invalid")
	w := httptest.NewRecorder()
	a.ForwardHandler().ServeHTTP(w, r)
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Fatalf("unauthenticated callback bypassed quota: %d", w.Code)
	}
}

func TestForwardOriginalRejectsAmbiguousHeaders(t *testing.T) {
	r := httptest.NewRequest("GET", "/auth_request", nil)
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Forwarded-Host", "app.example.com")
	r.Header.Set("X-Forwarded-Uri", "//evil.example/")
	if _, _, err := forwardOriginal(r); err == nil {
		t.Fatal("accepted scheme-relative URI")
	}
	r.Header.Set("X-Forwarded-Uri", "/private")
	r.Header.Add("X-Forwarded-Host", "evil.example")
	if _, _, err := forwardOriginal(r); err == nil {
		t.Fatal("accepted duplicate host")
	}
}
func TestForwardBrowserBindingAndReplay(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	u, err := a.Q.CreateUser(ctx, db.CreateUserParams{Username: "forward", Role: "User", WebauthnUserID: []byte{1}})
	if err != nil {
		t.Fatal(err)
	}
	s, err := a.Q.CreateSession(ctx, db.CreateSessionParams{UserID: u.ID, TokenHash: security.Hash("guard"), ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	c, err := a.Q.CreateClient(ctx, db.CreateClientParams{Name: "App", Slug: "app", ClientType: "ForwardAuth", ClientID: "forward-client", ClientSecret: "secret", SessionLifetimeS: 600})
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.Q.CreateClientRedirect(ctx, db.CreateClientRedirectParams{ClientID: c.ID, RedirectUri: "https://app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	state, browser, authorize, err := a.forwardStart(ctx, c, "https://app.example.com/private")
	if err != nil {
		t.Fatal(err)
	}
	if authorize == "" {
		t.Fatal("no auth URL")
	}
	rawCode := security.Token()
	codeHash := security.Hash(rawCode)
	f, err := a.Q.ForwardAuthRequestByStateHash(ctx, security.Hash(state))
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.Q.UpdateForwardAuthRequest(ctx, db.UpdateForwardAuthRequestParams{ID: f.ID, StateHash: f.StateHash, BrowserHash: f.BrowserHash, CodeHash: &codeHash, ClientID: c.ID, Origin: f.Origin, ReturnUri: f.ReturnUri, UserID: &u.ID, SessionID: &s.ID, ExpiresAt: f.ExpiresAt})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = a.forwardFinish(ctx, "https://app.example.com", state, rawCode, "wrong"); err == nil {
		t.Fatal("accepted unbound browser")
	}
	token, redirect, _, err := a.forwardFinish(ctx, "https://app.example.com", state, rawCode, browser)
	if err != nil || token == "" || redirect != "https://app.example.com/private" {
		t.Fatalf("finish %q %q %v", token, redirect, err)
	}
	if _, _, _, err = a.forwardFinish(ctx, "https://app.example.com", state, rawCode, browser); err == nil {
		t.Fatal("accepted replay")
	}
}

func TestForwardAccessRecordsClientIP(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	a.Config.TrustedProxies = []string{"127.0.0.1"}
	c, err := a.Q.CreateClient(ctx, db.CreateClientParams{Name: "IP log", Slug: "ip-log", ClientType: "ForwardAuth", ClientID: "ip-log", ClientSecret: "secret", SessionLifetimeS: 600, DetailedLogging: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Q.CreateClientRedirect(ctx, db.CreateClientRedirectParams{ClientID: c.ID, RedirectUri: "https://app.example.com"}); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:1234"
	r.Header.Set("X-Forwarded-For", "203.0.113.7")
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Forwarded-Host", "app.example.com")
	r.Header.Set("X-Forwarded-Uri", "/private")
	w := httptest.NewRecorder()
	a.ForwardHandler().ServeHTTP(w, r)
	if w.Code != 303 {
		t.Fatalf("status = %d: %s", w.Code, w.Body.String())
	}
	logs, err := a.Q.ListAccessLogs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 1 {
		t.Fatalf("got %d logs", len(logs))
	}
	var data map[string]any
	if err := json.Unmarshal(logs[0].Data, &data); err != nil {
		t.Fatal(err)
	}
	if data["client_ip"] != "203.0.113.7" {
		t.Fatalf("client_ip = %v", data["client_ip"])
	}
}
