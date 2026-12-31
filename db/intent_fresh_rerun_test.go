package db

import "testing"

func TestResetIntentHistory(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	expID, err := d.CreateExploration("fresh rerun test", "verify activity reset")
	if err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(expID)
	first, second := int64(101), int64(102)
	if _, err := d.Exec(`INSERT INTO exploration_nodes(id,exploration_id,kind) VALUES ($1,$2,'intent'),($3,$2,'intent')`, first, expID, second); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AppendActivity(Activity{NodeID: &first, Kind: "tool", Summary: "poisoned call"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AppendActivity(Activity{NodeID: &second, Kind: "tool", Summary: "keep me"}); err != nil {
		t.Fatal(err)
	}

	removed, err := store.ResetIntentHistory(first)
	if err != nil {
		t.Fatal(err)
	}
	if removed != 1 {
		t.Fatalf("removed=%d, want 1", removed)
	}
	items, _, err := store.ActivityList(nil, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Summary != "keep me" {
		t.Fatalf("unexpected remaining activity: %+v", items)
	}
}
