package db

import (
	"testing"
	"time"
)

func TestInterceptRuleActiveAt(t *testing.T) {
	now := time.Now().UTC()
	past := now.Add(-time.Minute)
	future := now.Add(time.Hour)

	if !(InterceptRule{Enabled: true}).ActiveAt(now) {
		t.Fatal("enabled rule without expiry should be active")
	}
	if (InterceptRule{Enabled: false, ExpiresAt: &future}).ActiveAt(now) {
		t.Fatal("disabled rule should not be active")
	}
	if (InterceptRule{Enabled: true, ExpiresAt: &past}).ActiveAt(now) {
		t.Fatal("expired rule should not be active")
	}
	if !(InterceptRule{Enabled: true, ExpiresAt: &future}).ActiveAt(now) {
		t.Fatal("future-expiring rule should be active")
	}
}

func TestAssetInterceptExpiryStopsMatchingImmediately(t *testing.T) {
	past := time.Now().UTC().Add(-time.Second)
	future := time.Now().UTC().Add(time.Hour)

	expiredBlock := AssetInterceptRule{Enabled: true, Kind: "exact_domain", Pattern: "expired.example.test", ExpiresAt: &past}
	activeBlock := AssetInterceptRule{Enabled: true, Kind: "exact_domain", Pattern: "blocked.example.test", ExpiresAt: &future}

	if _, _, ok := MatchAssetInterceptRules([]AssetInterceptRule{expiredBlock}, []string{"expired.example.test"}, nil, nil); ok {
		t.Fatal("expired block rule should not match")
	}
	if _, _, ok := MatchAssetInterceptRules([]AssetInterceptRule{activeBlock}, []string{"blocked.example.test"}, nil, nil); !ok {
		t.Fatal("active block rule should match")
	}

	// An expired allow rule permits nothing, and the list it belongs to stays closed.
	expiredAllow := AssetInterceptRule{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: "app.example.test", ExpiresAt: &past}
	for _, host := range []string{"app.example.test", "other.example.test"} {
		if dec := EvaluateAssetGate(nil, []AssetInterceptRule{expiredAllow}, []string{host}, nil, nil); dec.Allowed {
			t.Errorf("%s is open after the only allow rule expired", host)
		}
	}
}

func TestTaskRulesKeepTheirExpiryAtCreation(t *testing.T) {
	d := notifyTestDB(t)
	until := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	task, err := d.CreateTaskWithOptions("expiry", "goal", TaskCreateOptions{InterceptRules: []TaskInterceptRuleInput{
		{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: "app.example.test", ExpiresAt: &until},
	}})
	if err != nil {
		t.Fatal(err)
	}
	rules, err := d.Assets().ListTaskInterceptRules(task.ID)
	if err != nil || len(rules) != 1 {
		t.Fatalf("rules = %+v, %v", rules, err)
	}
	if rules[0].ExpiresAt == nil || !rules[0].ExpiresAt.Equal(until) {
		t.Errorf("expires_at = %v, want %v", rules[0].ExpiresAt, until)
	}
}
