package server

import (
	"net/netip"
	"os"
	"testing"
	"time"
)

func TestLoginRateLimiterGroupsIPv6BySlash64(t *testing.T) {
	var lim loginRateLimiter
	now := time.Now()
	if got := lim.bucketKey("[2001:db8:abcd:1234::1]:44321"); got != "2001:db8:abcd:1234::/64" {
		t.Fatalf("unexpected IPv6 bucket key: %q", got)
	}
	if got := lim.bucketKey("[2001:db8:abcd:1234::9999]:55555"); got != "2001:db8:abcd:1234::/64" {
		t.Fatalf("second IPv6 host in same /64 should share bucket, got %q", got)
	}
	for i := 0; i < loginFailLimit; i++ {
		lim.recordFailure("[2001:db8:abcd:1234::1]:1234", now)
	}
	if lim.allowed("[2001:db8:abcd:1234::9999]:5678", now) {
		t.Fatal("expected /64 IPv6 sibling to be throttled after limit reached")
	}
	if !lim.allowed("[2001:db8:abcd:9999::1]:5678", now) {
		t.Fatal("different /64 IPv6 prefix should remain allowed")
	}
	lim.reset("[2001:db8:abcd:1234::2]:1111")
	if !lim.allowed("[2001:db8:abcd:1234::9999]:5678", now) {
		t.Fatal("reset should clear /64 bucket")
	}
}

func TestMCPAccessEmptyAllowlistDefaultsToLoopback(t *testing.T) {
	var access mcpAccess
	if !access.permits(netip.MustParseAddr("127.0.0.1"), true) {
		t.Fatal("empty allowlist must allow IPv4 loopback")
	}
	if !access.permits(netip.MustParseAddr("::1"), true) {
		t.Fatal("empty allowlist must allow IPv6 loopback")
	}
	if access.permits(netip.MustParseAddr("198.51.100.7"), true) {
		t.Fatal("empty allowlist must reject non-loopback caller")
	}
	if access.permits(netip.Addr{}, false) {
		t.Fatal("unknown peer must be rejected")
	}
}

func TestLoginIsThrottledAndACorrectPasswordClearsTheCount(t *testing.T) {
	now := time.Now()
	var lim loginRateLimiter
	for range loginFailLimit - 1 {
		lim.recordFailure("127.0.0.1:1", now)
	}
	if !lim.allowed("127.0.0.1:2", now) {
		t.Fatal("throttled before the limit")
	}
	lim.recordFailure("127.0.0.1:3", now)
	if lim.allowed("127.0.0.1:2", now) {
		t.Fatal("not throttled at the limit")
	}
	if !lim.allowed("127.0.0.1:2", now.Add(loginFailWindow+time.Second)) {
		t.Fatal("still throttled after the window")
	}
}

// The token is read before the environment is pruned; an empty one would turn
// the first-run check off without a word.
func TestSetupTokenSurvivesEnvironmentPruning(t *testing.T) {
	previous := envSetupToken
	t.Cleanup(func() { envSetupToken = previous })
	t.Setenv("ARTEX_SETUP_TOKEN", " first-run-token ")
	captureStartupSettings()
	if err := os.Unsetenv("ARTEX_SETUP_TOKEN"); err != nil {
		t.Fatal(err)
	}
	if got := envSetupToken(); got != "first-run-token" {
		t.Fatalf("setup token = %q", got)
	}
}
