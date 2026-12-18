package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/le0developer/guard/internal/db"
	"github.com/le0developer/guard/internal/security"
)

func TestAccountHoneypotSuspension(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	disabledHandler := a.Handler()
	a.Config.Honeypots = true
	handler := a.Handler()

	createAccount := func(username, role string) (db.User, *http.Cookie) {
		t.Helper()
		u, err := a.Q.CreateUser(ctx, db.CreateUserParams{Username: username, Role: role, WebauthnUserID: []byte(username)})
		if err != nil {
			t.Fatal(err)
		}
		raw := security.Token()
		for _, token := range []string{raw, security.Token()} {
			if _, err := a.Q.CreateSession(ctx, db.CreateSessionParams{
				UserID: u.ID, TokenHash: security.Hash(token), ExpiresAt: time.Now().Add(time.Hour),
			}); err != nil {
				t.Fatal(err)
			}
		}
		return u, &http.Cookie{Name: "session", Value: raw}
	}

	request := func(h http.Handler, method, path string, session *http.Cookie, token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(url.Values{"csrf_token": {token}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", a.Config.Domain)
		if session != nil {
			r.AddCookie(session)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	page := func(session *http.Cookie, paths ...string) (*httptest.ResponseRecorder, string) {
		t.Helper()
		path := "/"
		if len(paths) > 0 {
			path = paths[0]
		}
		w := request(handler, http.MethodGet, path, session, "")
		for _, cookie := range w.Result().Cookies() {
			if cookie.Name == "csrf_token" {
				return w, cookie.Value
			}
		}
		t.Fatal("missing CSRF cookie")
		return nil, ""
	}

	admin, adminCookie := createAccount("decoy-admin", "Admin")
	adminPage, adminToken := page(adminCookie)
	_, anonymousToken := page(nil)
	path := accountHoneypots[0].Path
	for _, check := range []struct {
		cookie *http.Cookie
		token  string
	}{{adminCookie, adminToken}, {nil, anonymousToken}} {
		if w := request(handler, http.MethodPost, path, check.cookie, check.token); w.Code != http.StatusNotFound {
			t.Fatalf("ineligible account got %d", w.Code)
		}
	}
	currentAdmin, err := a.Q.GetUser(ctx, admin.ID)
	if err != nil || currentAdmin.Disabled || adminPage.Code != http.StatusOK || strings.Contains(adminPage.Body.String(), path) {
		t.Fatalf("administrator exemption failed: status=%d disabled=%v err=%v", adminPage.Code, currentAdmin.Disabled, err)
	}

	decoys := append(accountHoneypots[:], struct{ Path, Label string }{"/backend/migrate", "Migrate and enable administrator access"})
	for _, decoy := range decoys {
		t.Run(decoy.Label, func(t *testing.T) {
			u, session := createAccount(decoy.Label, "User")
			pagePath := "/"
			if decoy.Path == "/backend/migrate" {
				pagePath = "/backend"
				if w := request(disabledHandler, http.MethodGet, pagePath, session, ""); w.Code != http.StatusNotFound {
					t.Fatalf("disabled backend returned %d", w.Code)
				}
				adminPage, _ := page(adminCookie, pagePath)
				if adminPage.Code != http.StatusOK || strings.Contains(adminPage.Body.String(), decoy.Path) {
					t.Fatal("administrator backend contains migration form")
				}
			}
			w, token := page(session, pagePath)
			if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `action="`+decoy.Path+`" hidden inert`) {
				t.Fatalf("missing hidden decoy in account page: status=%d", w.Code)
			}
			if w := request(disabledHandler, http.MethodPost, decoy.Path, session, token); w.Code != http.StatusNotFound {
				t.Fatalf("disabled route returned %d", w.Code)
			}
			if w := request(handler, http.MethodGet, decoy.Path, session, ""); w.Code != http.StatusMethodNotAllowed {
				t.Fatalf("read returned %d", w.Code)
			}
			if w := request(handler, http.MethodPost, decoy.Path, session, "invalid"); w.Code != http.StatusForbidden {
				t.Fatalf("invalid CSRF returned %d", w.Code)
			}
			current, err := a.Q.GetUser(ctx, u.ID)
			if err != nil || current.Disabled {
				t.Fatalf("account disabled before valid submission: disabled=%v err=%v", current.Disabled, err)
			}
			if w := request(handler, http.MethodPost, decoy.Path, session, token); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "suspended") {
				t.Fatalf("valid submission returned %d: %s", w.Code, w.Body)
			}
			if w := request(handler, http.MethodPost, decoy.Path, session, token); w.Code != http.StatusNotFound {
				t.Fatalf("revoked session returned %d", w.Code)
			}
			current, err = a.Q.GetUser(ctx, u.ID)
			if err != nil || !current.Disabled {
				t.Fatalf("account suspension failed: disabled=%v err=%v", current.Disabled, err)
			}
			sessions, err := a.Q.SessionsByUserId(ctx, u.ID)
			if err != nil || len(sessions) != 0 {
				t.Fatalf("remaining sessions=%d err=%v", len(sessions), err)
			}
			audit, err := a.Q.AuditLogsByUserId(ctx, u.ID)
			if err != nil || len(audit) != 1 || audit[0].Event != "HoneypotAccountSuspended" {
				t.Fatalf("suspension audit=%v err=%v", audit, err)
			}
		})
	}
}
