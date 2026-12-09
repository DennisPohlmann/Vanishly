package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The global flags work before and after the command.
func TestGlobalFlagsAfterCommand(t *testing.T) {
	var hits []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits = append(hits, r.URL.Path+" "+r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	t.Setenv("VANISHLY_URL", "")
	for _, args := range [][]string{
		{"--url", srv.URL, "config"},
		{"config", "--url", srv.URL},
		{"me", "--url", srv.URL, "--token", "vnly_x", "--json"},
	} {
		if err := run(args); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	want := []string{"/api/v1/config ", "/api/v1/config ", "/api/v1/me Bearer vnly_x"}
	if len(hits) != len(want) {
		t.Fatalf("hits %v", hits)
	}
	for i := range want {
		if hits[i] != want[i] {
			t.Errorf("hit %d: %q, want %q", i, hits[i], want[i])
		}
	}
	if err := run([]string{"config", "extra", "--url", srv.URL}); err != errUsage {
		t.Errorf("extra argument: %v", err)
	}
}

// A link to another server never receives the configured token.
func TestTokenStaysWithConfiguredServer(t *testing.T) {
	var hits []string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits = append(hits, r.Host+" "+r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{}`))
	})
	a, b := httptest.NewServer(handler), httptest.NewServer(handler)
	defer a.Close()
	defer b.Close()
	t.Setenv("VANISHLY_URL", a.URL)
	t.Setenv("VANISHLY_TOKEN", "vnly_x")
	id, key := "AAAAAAAAAAAAAAAAAAAAAA", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	for _, args := range [][]string{
		{"open", b.URL + "/s/" + id + "#" + key},
		{"meta", b.URL + "/s/" + id},
		{"status", b.URL + "/r/" + id},
		{"burn", b.URL + "/r/" + id},
	} {
		if err := run(args); err == nil || !strings.Contains(err.Error(), "not to the configured server") {
			t.Errorf("%v: %v", args, err)
		}
	}
	if len(hits) != 0 {
		t.Fatalf("requests sent: %v", hits)
	}
	// The configured server itself (here with a trailing slash) still gets it.
	t.Setenv("VANISHLY_URL", a.URL+"/")
	if err := run([]string{"status", a.URL + "/r/" + id}); err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 || !strings.HasSuffix(hits[0], "Bearer vnly_x") {
		t.Fatalf("hits %v", hits)
	}
}
