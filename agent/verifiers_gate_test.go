package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/internal/egress"
)

func TestVerifierRedirectsFollowAssetRules(t *testing.T) {
	d := testDB(t)
	rule, err := d.CreateAssetInterceptRule("fuzzy_url", "/verifier-off-limits", "", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteAssetInterceptRule(rule.ID) })
	var reached atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "off-limits") {
			reached.Add(1)
			return
		}
		http.Redirect(w, r, "/verifier-off-limits", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	ts := &ToolSet{as: d.Assets()}
	if _, err := ts.runRaceHTTP(context.Background(), ts.verifierHTTPClient(0), "POST", srv.URL+"/start", nil, "", 2); err != nil {
		t.Fatal(err)
	}
	if reached.Load() != 0 {
		t.Error("a redirect reached a blocked URL")
	}
}

// A paced burst is no burst: it would report that there is no race.
func TestRaceHTTPRefusesToRunPaced(t *testing.T) {
	previous := egress.Default().Profile()
	t.Cleanup(func() { _ = egress.Default().SetProfile(previous) })
	if err := egress.Default().SetProfile(egress.ProfileBalanced); err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	_, err := (&ToolSet{}).runRaceHTTP(context.Background(), srv.Client(), "POST", srv.URL, nil, "", 2)
	if err == nil || !strings.Contains(err.Error(), "noise profile") || hits.Load() != 0 {
		t.Errorf("err = %v, requests = %d", err, hits.Load())
	}
}
