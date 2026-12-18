package app

import (
	_ "embed"
	"net/http"
	"time"

	"github.com/le0developer/guard/internal/db"
)

//go:embed honeypots/README.md
var honeypotReadme string

func (a *App) readmeHoneypot(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	_, _ = w.Write([]byte(honeypotReadme))
}

var accountHoneypots = [...]struct{ Path, Label string }{
	{"/account/api-keys/export-all", "Export all API keys"},
	{"/account/access/elevate", "Elevate account privileges"},
}

func (a *App) backendHoneypot(w http.ResponseWriter, r *http.Request) {
	_, ok := a.requireUser(w, r)
	if !ok {
		return
	}
	a.page(w, r, "Backend", backendHoneypotTemplate, nil)
}

func (a *App) suspendHoneypotAccount(w http.ResponseWriter, r *http.Request) {
	actor, ok := a.user(r)
	if !ok {
		http.NotFound(w, r)
		return
	}

	ctx := r.Context()
	suspended := false
	err := transaction(ctx, a.Pool, func(q *db.Queries) error {
		user, err := q.LockUser(ctx, actor.User.ID)
		if notFound(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if user.Disabled || user.DeletedAt != nil || user.ForcePasswordReset {
			return nil
		}
		session, err := q.LockSession(ctx, actor.Session.ID)
		if notFound(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if session.UserID != user.ID || !session.ExpiresAt.After(time.Now()) {
			return nil
		}
		params := adminUserParams(user)
		params.Disabled = true
		if _, err := q.UpdateUser(ctx, params); err != nil {
			return err
		}
		if err := adminRevokeUser(ctx, q, user.ID); err != nil {
			return err
		}
		if err := a.audit(ctx, q, user.ID, "HoneypotAccountSuspended", map[string]any{
			"path": r.URL.Path, "session_id": session.ID,
		}); err != nil {
			return err
		}
		suspended = true
		return nil
	})
	if err != nil {
		a.serverError(w, r, err)
		return
	}
	if !suspended {
		http.NotFound(w, r)
		return
	}
	a.setCookie(w, "session", "", -1)
	a.fail(w, r, http.StatusForbidden, "This account has been suspended. Contact your administrator.")
}
