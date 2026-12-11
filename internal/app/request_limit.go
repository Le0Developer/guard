package app

import (
	"net/http"
	"strconv"
	"sync"
	"time"
)

const requestLimit = 60
const requestLimitWindow = 10 * time.Second
const requestLimitIPs = 10000

type requestBucket struct {
	times        [requestLimit]time.Time
	first, count int
}

type requestLimiter struct {
	mu      sync.Mutex
	buckets map[string]*requestBucket
	swept   time.Time
}

// Store only accepted requests so rejection cannot extend the rolling window.
func (l *requestLimiter) allow(ip string, clock func() time.Time) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	// Admission order and timestamp order must agree, including after lock waits.
	now := clock()
	if l.buckets == nil {
		l.buckets = make(map[string]*requestBucket)
	}
	if l.swept.IsZero() || !now.Before(l.swept.Add(requestLimitWindow)) {
		for key, b := range l.buckets {
			last := (b.first + b.count - 1) % requestLimit
			if !now.Before(b.times[last].Add(requestLimitWindow)) {
				delete(l.buckets, key)
			}
		}
		l.swept = now
	}
	b := l.buckets[ip]
	if b == nil {
		// Fail closed for new IPs rather than growing memory without a bound.
		if len(l.buckets) >= requestLimitIPs {
			return int(requestLimitWindow / time.Second)
		}
		b = &requestBucket{}
		l.buckets[ip] = b
	}
	for b.count > 0 && !now.Before(b.times[b.first].Add(requestLimitWindow)) {
		b.first = (b.first + 1) % requestLimit
		b.count--
	}
	if b.count == requestLimit {
		remaining := b.times[b.first].Add(requestLimitWindow).Sub(now)
		return int((remaining + time.Second - 1) / time.Second)
	}
	b.times[(b.first+b.count)%requestLimit] = now
	b.count++
	return 0
}

func (a *App) admitRequest(w http.ResponseWriter, r *http.Request) bool {
	if wait := a.requests.allow(a.requestIP(r), time.Now); wait != 0 {
		w.Header().Set("Retry-After", strconv.Itoa(wait))
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "Too many requests. Try again later.", http.StatusTooManyRequests)
		return false
	}
	return true
}

func publicStaticRequest(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	// Compare exact wire paths; escaped separators do not match these mux routes.
	path := r.URL.EscapedPath()
	if path == "/branding/icon" {
		return true
	}
	for _, asset := range assetPaths {
		if path == asset {
			return true
		}
	}
	return false
}
