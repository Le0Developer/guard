package app

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNotFoundPage(t *testing.T) {
	a := &App{Config: Config{BrandName: "Example Guard"}}
	for _, path := range []string{"/missing", "/admin/missing", "/static/missing.css"} {
		t.Run(path, func(t *testing.T) {
			w := httptest.NewRecorder()
			a.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
			if w.Code != http.StatusNotFound {
				t.Fatalf("status = %d, want 404", w.Code)
			}
			for _, want := range []string{"Page not found", "Example Guard", `href="/"`, "Go to home"} {
				if !strings.Contains(w.Body.String(), want) {
					t.Errorf("page missing %q", want)
				}
			}
			if w.Header().Get("Content-Type") != "text/html; charset=utf-8" || w.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("unexpected headers: %v", w.Header())
			}
		})
	}
}

func TestNotFoundPreservesMethodNotAllowed(t *testing.T) {
	w := httptest.NewRecorder()
	(&App{}).Handler().ServeHTTP(w, httptest.NewRequest(http.MethodPut, "/login", nil))
	if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") == "" {
		t.Fatalf("status = %d, Allow = %q", w.Code, w.Header().Get("Allow"))
	}
}
