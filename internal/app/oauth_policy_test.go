package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/le0developer/guard/internal/db"
)

func TestOAuthIssuanceUsesLockedPolicy(t *testing.T) {
	for _, change := range []string{"require PKCE", "remove callback"} {
		t.Run(change, func(t *testing.T) {
			f := newOAuthFixture(t)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if _, err := f.a.Pool.Exec(ctx, "UPDATE clients SET require_pkce=false WHERE id=$1", f.client.ID); err != nil {
				t.Fatal(err)
			}
			tx, err := f.a.Pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			if _, err = db.New(tx).LockClient(ctx, f.client.ID); err != nil {
				t.Fatal(err)
			}
			var blocker int
			if err = tx.QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&blocker); err != nil {
				t.Fatal(err)
			}
			fields := url.Values{"client_id": {f.client.ClientID}, "redirect_uri": {"https://client.example/callback"}, "response_type": {"code"}, "scope": {"openid"}}
			r := httptest.NewRequest("GET", "/oauth2/authorize?"+fields.Encode(), nil)
			r = r.WithContext(context.WithValue(ctx, identityKey{}, f.who))
			w := httptest.NewRecorder()
			done := make(chan struct{})
			go func() { defer close(done); f.h.ServeHTTP(w, r) }()
			defer func() { cancel(); tx.Rollback(context.Background()); <-done }()
			// Wait for the real issuance transaction after its initial policy reads.
			ticker := time.NewTicker(time.Millisecond)
			defer ticker.Stop()
			for {
				var waiting bool
				err = f.a.Pool.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)) AND query LIKE '%LockClientByClientId%')", blocker).Scan(&waiting)
				if err != nil {
					t.Fatal(err)
				}
				if waiting {
					break
				}
				select {
				case <-done:
					t.Fatal("authorization did not acquire the client lock")
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				case <-ticker.C:
				}
			}
			if change == "require PKCE" {
				_, err = tx.Exec(ctx, "UPDATE clients SET require_pkce=true WHERE id=$1", f.client.ID)
			} else {
				_, err = tx.Exec(ctx, "DELETE FROM client_redirects WHERE client_id=$1", f.client.ID)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			<-done
			if w.Code != http.StatusBadRequest || w.Header().Get("Location") != "" {
				t.Fatalf("changed policy issued a redirect: %d %s", w.Code, w.Header().Get("Location"))
			}
			var count int
			if err = f.a.Pool.QueryRow(ctx, "SELECT count(*) FROM authorization_codes WHERE client_id=$1", f.client.ID).Scan(&count); err != nil || count != 0 {
				t.Fatalf("code persisted after policy change: %d %v", count, err)
			}
		})
	}
}
