package main

import (
	"context"
	"net/http"
	"strings"
	"time"
)

// Rule is a single security header expectation.
type Rule struct {
	Name     string
	Header   string
	Weight   int
	Validate func(string) bool
}

// Result captures the audit outcome for one URL.
type Result struct {
	URL    string   `json:"url"`
	Score  int      `json:"score"`
	Max    int      `json:"max"`
	Passed []string `json:"passed"`
	Failed []string `json:"failed"`
	Error  string   `json:"error,omitempty"`
}

// defaultRules returns the built-in header checks.
func defaultRules() []Rule {
	return []Rule{
		{Name: "hsts", Header: "Strict-Transport-Security", Weight: 1, Validate: nonEmpty},
		{Name: "csp", Header: "Content-Security-Policy", Weight: 1, Validate: nonEmpty},
		{Name: "x-content-type-options", Header: "X-Content-Type-Options", Weight: 1, Validate: isNosniff},
		{Name: "x-frame-options", Header: "X-Frame-Options", Weight: 1, Validate: isFrameGuard},
		{Name: "referrer-policy", Header: "Referrer-Policy", Weight: 1, Validate: nonEmpty},
		{Name: "permissions-policy", Header: "Permissions-Policy", Weight: 1, Validate: nonEmpty},
	}
}

// nonEmpty accepts any header value with visible content.
func nonEmpty(v string) bool { return strings.TrimSpace(v) != "" }

// isNosniff accepts the nosniff value in any letter case.
func isNosniff(v string) bool {
	return strings.EqualFold(strings.TrimSpace(v), "nosniff")
}

// isFrameGuard accepts the two values browsers enforce.
func isFrameGuard(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "deny", "sameorigin":
		return true
	}
	return false
}

// maxScore sums the weights of all rules.
func maxScore(rules []Rule) int {
	total := 0
	for _, r := range rules {
		total += r.Weight
	}
	return total
}

// newClient builds the HTTP client used for probing.
func newClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout}
}

// Audit fetches one URL and scores its security headers.
func Audit(ctx context.Context, client *http.Client, url string, rules []Rule) Result {
	res := Result{URL: url, Max: maxScore(rules), Passed: []string{}, Failed: []string{}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	req.Header.Set("User-Agent", "hadit/0.1")
	resp, err := client.Do(req)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer resp.Body.Close()
	for _, r := range rules {
		if r.Validate(resp.Header.Get(r.Header)) {
			res.Score += r.Weight
			res.Passed = append(res.Passed, r.Name)
			continue
		}
		res.Failed = append(res.Failed, r.Name)
	}
	return res
}

// AuditAll audits every URL in order and returns the results.
func AuditAll(ctx context.Context, client *http.Client, urls []string, rules []Rule) []Result {
	out := make([]Result, 0, len(urls))
	for _, u := range urls {
		out = append(out, Audit(ctx, client, u, rules))
	}
	return out
}
