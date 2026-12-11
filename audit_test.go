package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestAuditScoresFullHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=63072000")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "geolocation=()")
	}))
	defer srv.Close()

	rules := defaultRules()
	res := Audit(context.Background(), newClient(5*time.Second), srv.URL, rules)
	if res.Error != "" {
		t.Fatalf("unexpected error: %s", res.Error)
	}
	if res.Score != maxScore(rules) {
		t.Fatalf("score = %d, want %d", res.Score, maxScore(rules))
	}
}

func TestAuditFlagsMissingHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	}))
	defer srv.Close()

	res := Audit(context.Background(), newClient(5*time.Second), srv.URL, defaultRules())
	if res.Score != 1 {
		t.Fatalf("score = %d, want 1", res.Score)
	}
	if len(res.Failed) != 5 {
		t.Fatalf("failed = %d, want 5", len(res.Failed))
	}
}

func TestExitCodeHonoursThreshold(t *testing.T) {
	results := []Result{{URL: "https://a.example", Score: 4, Max: 6}}
	if code := ExitCode(results, 3); code != 0 {
		t.Fatalf("code = %d, want 0", code)
	}
	if code := ExitCode(results, 5); code != 1 {
		t.Fatalf("code = %d, want 1", code)
	}
}
