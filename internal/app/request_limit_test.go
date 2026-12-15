package app

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestPasswordLoginRefundRestoresOneAttempt(t *testing.T) {
	a := &App{}
	ip := "192.0.2.1"
	for i := 0; i < 5; i++ {
		if wait := a.allowLogin(ip); wait != 0 {
			t.Fatalf("attempt %d rejected with retry after %d seconds", i+1, wait)
		}
	}
	if a.allowLogin(ip) == 0 {
		t.Fatal("exhausted bucket allowed an attempt")
	}
	a.refundLogin(ip)
	if a.allowLogin(ip) != 0 {
		t.Fatal("refunded attempt was rejected")
	}
	if a.allowLogin(ip) == 0 {
		t.Fatal("refund restored more than one attempt")
	}
}

func TestRequestLimitSharesRoutesAndListeners(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &App{}
		public, forward := a.Handler(), a.ForwardHandler()
		for i := range 60 {
			h := public
			if i%2 == 1 {
				h = forward
			}
			r := httptest.NewRequest("GET", fmt.Sprintf("/missing/%d", i), nil)
			r.RemoteAddr = fmt.Sprintf("198.51.100.1:%d", 1000+i)
			r.Header.Set("X-Forwarded-For", fmt.Sprintf("203.0.113.%d", i))
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code == http.StatusTooManyRequests {
				t.Fatalf("request %d was rejected before the limit", i+1)
			}
		}
		for _, h := range []http.Handler{public, forward} {
			r := httptest.NewRequest("GET", "/security", nil)
			r.RemoteAddr = "198.51.100.1:9999"
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			wait, err := strconv.Atoi(w.Header().Get("Retry-After"))
			if w.Code != http.StatusTooManyRequests || err != nil || wait != 10 {
				t.Fatalf("request after shared limit: %d retry=%q", w.Code, w.Header().Get("Retry-After"))
			}
			if w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("rate-limit response may be cached")
			}
		}
	})
}

func TestRequestLimitRollingWindowAndTrustedProxy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &App{Config: Config{TrustedProxies: []string{"127.0.0.1"}}}
		h := a.Handler()
		request := func(ip string) int {
			r := httptest.NewRequest("GET", "/missing", nil)
			r.RemoteAddr = "127.0.0.1:1234"
			r.Header.Set("X-Forwarded-For", ip)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			return w.Code
		}
		admit := func() {
			for range 30 {
				if got := request("198.51.100.1"); got != http.StatusNotFound {
					t.Fatalf("admission: %d", got)
				}
			}
		}
		admit()
		time.Sleep(5 * time.Second)
		admit()
		if got := request("198.51.100.1"); got != http.StatusTooManyRequests {
			t.Fatalf("61st request accepted: %d", got)
		}
		if got := request("198.51.100.2"); got != http.StatusNotFound {
			t.Fatalf("different trusted client shares the quota: %d", got)
		}
		time.Sleep(5 * time.Second)
		admit()
		if got := request("198.51.100.1"); got != http.StatusTooManyRequests {
			t.Fatalf("rolling window reset too many admissions: %d", got)
		}
		time.Sleep(5 * time.Second)
		admit()
	})
}

func TestRequestLimitConcurrentAdmission(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &App{}
		h := a.Handler()
		var admitted atomic.Int32
		var wg sync.WaitGroup
		for range 100 {
			wg.Go(func() {
				w := httptest.NewRecorder()
				h.ServeHTTP(w, httptest.NewRequest("GET", "/missing", nil))
				if w.Code == http.StatusNotFound {
					admitted.Add(1)
				}
			})
		}
		wg.Wait()
		if got := admitted.Load(); got != 60 {
			t.Fatalf("admitted %d requests, want 60", got)
		}
	})
}

func TestRequestLimitExemptsOnlyPublicStaticResources(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &App{}
		h := a.Handler()
		asset, err := assetPath("security.js")
		if err != nil {
			t.Fatal(err)
		}
		for range 65 {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("GET", asset, nil))
			if w.Code != http.StatusOK {
				t.Fatalf("static asset limited: %d", w.Code)
			}
		}
		for range 60 {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("GET", "/missing", nil))
			if w.Code != http.StatusNotFound {
				t.Fatalf("assets consumed the API budget: %d", w.Code)
			}
		}
		for _, path := range []string{"/missing", "/static/not-an-asset.js", "/static%2F" + strings.TrimPrefix(asset, "/static/"), "/branding%2Ficon"} {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
			if w.Code != http.StatusTooManyRequests {
				t.Fatalf("dynamic or unregistered route bypassed limit: %s %d", path, w.Code)
			}
		}
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(method, asset, nil))
			if w.Code != http.StatusOK {
				t.Fatalf("public static resource limited after API budget: %s %d", method, w.Code)
			}
		}
		post := httptest.NewRecorder()
		h.ServeHTTP(post, httptest.NewRequest(http.MethodPost, asset, nil))
		if post.Code != http.StatusTooManyRequests {
			t.Fatalf("non-static method bypassed limit: %d", post.Code)
		}
		w := httptest.NewRecorder()
		a.ForwardHandler().ServeHTTP(w, httptest.NewRequest("GET", asset, nil))
		if w.Code != http.StatusTooManyRequests {
			t.Fatalf("private route bypassed limit via static path: %d", w.Code)
		}
	})
}

func TestRequestLimitBoundsAndReclaimsIPState(t *testing.T) {
	now := time.Now()
	active := &requestBucket{count: 1}
	active.times[0] = now
	l := requestLimiter{buckets: make(map[string]*requestBucket), swept: now}
	for i := range requestLimitIPs {
		l.buckets[strconv.Itoa(i)] = active
	}
	if wait := l.allow("new-client", func() time.Time { return now }); wait != 10 {
		t.Fatalf("new client bypassed full state table: retry=%d", wait)
	}
	if wait := l.allow("new-client", func() time.Time { return now.Add(10 * time.Second) }); wait != 0 {
		t.Fatalf("expired IP state blocks new client: retry=%d", wait)
	}
	if len(l.buckets) != 1 {
		t.Fatalf("expired state was not reclaimed: %d entries", len(l.buckets))
	}
}

func TestRequestLimitSamplesClockUnderLock(t *testing.T) {
	l := requestLimiter{}
	sampled := false
	l.allow("client", func() time.Time {
		sampled = true
		if l.mu.TryLock() {
			l.mu.Unlock()
			t.Error("admission timestamp was sampled before the serialized decision")
		}
		return time.Now()
	})
	if !sampled {
		t.Fatal("admission did not sample its clock")
	}
}
