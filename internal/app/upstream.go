package app

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/jackc/pgx/v5"
	"github.com/le0developer/guard/internal/db"
	"github.com/le0developer/guard/internal/ids"
	"github.com/le0developer/guard/internal/security"
	"mime"
	"net/http"
	"strings"
	"time"
)

var errUpstreamAccount = errors.New("no unique active account matches the upstream email address")

var errUpstreamSessionChanged = errors.New("upstream sign-in is no longer valid")

type upstreamLoginState struct {
	SAMLRequestHash string                 `json:"saml_request_hash,omitempty"`
	Exchanged       bool                   `json:"exchanged"`
	Nonce           string                 `json:"nonce"`
	ProviderID      ids.UpstreamProviderID `json:"provider_id"`
	Revision        int64                  `json:"revision"`
	ForceLogin      bool                   `json:"force_login,omitempty"`
	MaxAge          *uint64                `json:"max_age,omitempty"`
	AuthTime        int64                  `json:"auth_time,omitempty"`
}

func (a *App) provider(ctx context.Context, slug string) (db.UpstreamProvider, error) {
	p, err := a.Q.UpstreamProviderBySlug(ctx, slug)
	if err == nil && (!p.Enabled || p.DeletedAt != nil) {
		err = pgx.ErrNoRows
	}
	return p, err
}
func isUpstreamLogoutPath(path string) bool {
	parts := strings.Split(path, "/")
	return len(parts) == 4 && parts[1] == "login" && parts[2] != "" && parts[3] == "backchannel-logout"
}
func checkUpstreamBinding(ctx context.Context, q *db.Queries, p db.UpstreamProvider, b db.UpstreamPendingLogin) error {
	if !p.Enabled || p.DeletedAt != nil || p.Revision != b.ProviderRevision {
		return errUpstreamSessionChanged
	}
	ended, err := q.HasUpstreamLogout(ctx, db.HasUpstreamLogoutParams{ProviderID: p.ID, ProviderRevision: p.Revision, TokenIssuedAt: b.TokenIssuedAt, Subject: b.Subject, Sid: b.Sid})
	if err != nil {
		return err
	}
	if ended {
		return errUpstreamSessionChanged
	}
	return nil
}

// Lock the provider before user/login rows, consistently with configuration and
// back-channel logout. Keep the lock through session creation to prevent revival.
func lockUpstreamPending(ctx context.Context, q *db.Queries, login db.LoginSession) (*db.UpstreamPendingLogin, error) {
	b, err := q.GetUpstreamPendingLogin(ctx, login.ID)
	if notFound(err) {
		if login.Provider != "" && login.Provider != "password" {
			return nil, errUpstreamSessionChanged
		}
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	p, err := q.LockUpstreamProvider(ctx, b.ProviderID)
	if err != nil {
		return nil, err
	}
	if err = checkUpstreamBinding(ctx, q, p, b); err != nil {
		return nil, err
	}
	return &b, nil
}
func (a *App) saveUpstreamBinding(ctx context.Context, p db.UpstreamProvider, profile upstreamProfile, login db.LoginSession, c upstreamClaims) (db.User, error) {
	email := profile.Email
	var user db.User
	err := transaction(ctx, a.Pool, func(q *db.Queries) error {
		current, err := q.LockUpstreamProvider(ctx, p.ID)
		if err != nil {
			return err
		}
		b := db.UpstreamPendingLogin{LoginSessionID: login.ID, ProviderID: p.ID, Subject: c.Subject, Sid: c.SessionID, ProviderRevision: p.Revision, TokenIssuedAt: c.IssuedAt}
		if err = checkUpstreamBinding(ctx, q, current, b); err != nil {
			return err
		}
		locked, err := q.LockLoginSession(ctx, login.ID)
		if err != nil {
			return err
		}
		if !locked.ExpiresAt.After(time.Now()) {
			return errUpstreamSessionChanged
		}
		var state upstreamLoginState
		if err = json.Unmarshal(locked.State, &state); err != nil {
			return err
		}
		state.AuthTime = c.AuthTime
		encoded, err := json.Marshal(state)
		if err != nil {
			return err
		}
		if err = q.LockUpstreamEmail(ctx, email); err != nil {
			return err
		}
		users, err := q.UpstreamUsersByEmail(ctx, email)
		if err != nil {
			return err
		}
		switch {
		case len(users) == 1 && !users[0].Disabled && users[0].DeletedAt == nil && strings.EqualFold(users[0].Email, email):
			user = users[0]
		case len(users) == 0 && current.AutoCreateAccounts:
			candidates := []string{profile.PreferredUsername, profile.Username, profile.Name, email}
			for {
				username := "upstream-" + security.Token()
				if len(candidates) > 0 {
					username, candidates = strings.TrimSpace(candidates[0]), candidates[1:]
					if username == "" || len(username) > 128 || strings.ContainsAny(username, "\r\n\t\x00") {
						continue
					}
				}
				user, err = q.TryCreateUpstreamUser(ctx, db.TryCreateUpstreamUserParams{Username: username, Email: email, Role: "User", WebauthnUserID: []byte(security.Token())})
				if notFound(err) {
					continue
				}
				break
			}
			if err != nil {
				return err
			}
			if err = a.audit(ctx, q, user.ID, "UpstreamAccountCreated", map[string]any{"provider_id": p.ID}); err != nil {
				return err
			}
		default:
			return errUpstreamAccount
		}
		if _, err = q.UpdateLoginSession(ctx, db.UpdateLoginSessionParams{ID: locked.ID, TokenHash: locked.TokenHash, InternalToken: locked.InternalToken, RedirectUri: locked.RedirectUri, Provider: locked.Provider, State: encoded, ExpiresAt: locked.ExpiresAt}); err != nil {
			return err
		}
		if err = q.BindUpstreamPendingLogin(ctx, db.BindUpstreamPendingLoginParams{LoginSessionID: login.ID, ProviderID: p.ID, UserID: user.ID, MatchedEmail: user.Email, Subject: c.Subject, Sid: c.SessionID, ProviderRevision: p.Revision, TokenIssuedAt: c.IssuedAt}); err != nil {
			return err
		}
		return nil
	})
	return user, err
}
func (a *App) upstreamBackchannelLogout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	p, err := a.provider(r.Context(), r.PathValue("method"))
	if err != nil {
		if notFound(err) {
			a.fail(w, r, 404, "Unknown upstream provider.")
		} else {
			a.serverError(w, r, err)
		}
		return
	}
	if p.ConfigurationMode == "oauth2" || !p.BackchannelLogoutEnabled {
		a.fail(w, r, 400, "Upstream logout is disabled.")
		return
	}
	content, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || content != "application/x-www-form-urlencoded" {
		oauthError(w, "invalid_request")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	if r.URL.RawQuery != "" || r.ParseForm() != nil || !oauthUnique(r.PostForm) || r.PostForm.Get("logout_token") == "" {
		oauthError(w, "invalid_request")
		return
	}
	claims, err := a.verifyUpstreamJWT(r.Context(), p, r.PostForm.Get("logout_token"), upstreamLogoutToken, "")
	if err != nil {
		if errors.Is(err, errUpstreamJWKSUnavailable) {
			jsonResponse(w, 503, map[string]string{"error": "temporarily_unavailable"})
		} else {
			oauthError(w, "invalid_request")
		}
		return
	}
	err = transaction(r.Context(), a.Pool, func(q *db.Queries) error {
		current, err := q.LockUpstreamProvider(r.Context(), p.ID)
		if err != nil {
			return err
		}
		if current.Revision != p.Revision || !current.Enabled || current.DeletedAt != nil || !current.BackchannelLogoutEnabled {
			return errUpstreamSessionChanged
		}
		retain := time.Now().Add(15 * time.Minute)
		expires := time.Unix(claims.ExpiresAt, 0)
		if expires.After(retain) {
			retain = expires
		}
		_, err = q.RecordUpstreamLogout(r.Context(), db.RecordUpstreamLogoutParams{ProviderID: p.ID, ProviderRevision: p.Revision, Jti: claims.JWTID, Subject: claims.Subject, Sid: claims.SessionID, IssuedAt: claims.IssuedAt, ExpiresAt: expires, RetainUntil: retain})
		if notFound(err) {
			return nil
		}
		if err != nil {
			return err
		}
		subjects, err := q.UpstreamLogoutSessionSubjects(r.Context(), db.UpstreamLogoutSessionSubjectsParams{ProviderID: p.ID, ProviderRevision: p.Revision, IssuedAt: claims.IssuedAt, Sid: claims.SessionID, Subject: claims.Subject})
		if err != nil {
			return err
		}
		if err = q.DeleteUpstreamLogoutPending(r.Context(), db.DeleteUpstreamLogoutPendingParams{ProviderID: p.ID, ProviderRevision: p.Revision, IssuedAt: claims.IssuedAt, Sid: claims.SessionID, Subject: claims.Subject}); err != nil {
			return err
		}
		if err = q.DeleteUpstreamLogoutSessions(r.Context(), db.DeleteUpstreamLogoutSessionsParams{ProviderID: p.ID, ProviderRevision: p.Revision, IssuedAt: claims.IssuedAt, Sid: claims.SessionID, Subject: claims.Subject}); err != nil {
			return err
		}
		for _, s := range subjects {
			if err = a.audit(r.Context(), q, s.UserID, "UpstreamLoggedOut", map[string]any{"provider_id": p.ID, "session_id": s.ID}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, errUpstreamSessionChanged) {
			oauthError(w, "invalid_request")
		} else {
			a.serverError(w, r, err)
		}
		return
	}
	w.WriteHeader(200)
}
