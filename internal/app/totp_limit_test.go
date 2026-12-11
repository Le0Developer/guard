package app

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/le0developer/guard/internal/db"
)

func TestTOTPEnrollmentAccountLimit(t *testing.T) {
	for _, existing := range []int{4, 5, 6} {
		t.Run(fmt.Sprint(existing), func(t *testing.T) {
			a := testApp(t)
			ctx := context.Background()
			u := mfaTestUser(t, a)
			session, err := a.Q.CreateSession(ctx, db.CreateSessionParams{UserID: u.ID, TokenHash: mfaHash(mfaRandom()), ExpiresAt: time.Now().Add(time.Hour)})
			if err != nil {
				t.Fatal(err)
			}
			secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
			sealed, err := a.mfaSeal(u.ID, secret)
			if err != nil {
				t.Fatal(err)
			}
			for i := range existing {
				if _, err = a.Q.CreateTotpAuthenticator(ctx, db.CreateTotpAuthenticatorParams{UserID: u.ID, Name: fmt.Sprint(i), Secret: sealed, LastStep: -1}); err != nil {
					t.Fatal(err)
				}
			}
			request := func(path string, form url.Values) *httptest.ResponseRecorder {
				r := httptest.NewRequest("POST", path, strings.NewReader(form.Encode()))
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				r = r.WithContext(context.WithValue(ctx, identityKey{}, &identity{User: u, Session: session}))
				w := httptest.NewRecorder()
				a.mfaManage(w, r)
				return w
			}
			start := request("/security/totp", url.Values{"name": {"new phone"}})
			wantStart, wantConfirm, wantCount := http.StatusOK, http.StatusSeeOther, 5
			if existing >= 5 {
				wantStart, wantConfirm, wantCount = http.StatusBadRequest, http.StatusBadRequest, existing
			}
			if start.Code != wantStart {
				t.Errorf("start with %d factors: %d, want %d", existing, start.Code, wantStart)
			}
			// A valid pending ticket must not bypass the confirmation-side cap.
			ticket, err := a.mfaTicket(ctx, a.Q, u, u.ID, &session.ID, nil, "totp-enroll", mfaState{Name: "pending phone", Secret: sealed})
			if err != nil {
				t.Fatal(err)
			}
			confirm := request("/security/totp/confirm", url.Values{"ceremony": {ticket}, "code": {mfaTOTP(secret, time.Now().Unix()/30)}})
			if confirm.Code != wantConfirm {
				t.Errorf("confirmation with %d factors: %d, want %d", existing, confirm.Code, wantConfirm)
			}
			factors, err := a.Q.TotpAuthenticatorsByUserId(ctx, u.ID)
			if err != nil || len(factors) != wantCount {
				t.Fatalf("factor count after confirmation: %d, want %d: %v", len(factors), wantCount, err)
			}
		})
	}
}
