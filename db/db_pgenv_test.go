package db

import (
	"net/url"
	"os"
	"testing"
)

// The server removes PG* variables from its environment after start, so a pool
// that dials again later must keep the settings it opened with.
func TestOpenKeepsPGEnvironmentSettingsAfterTheyAreRemoved(t *testing.T) {
	u, err := url.Parse(testDSN(t))
	if err != nil || u.User == nil {
		t.Skip("no URL-form DSN with a user")
	}
	password, ok := u.User.Password()
	if !ok {
		t.Skip("the configured DSN carries no password")
	}
	u.User = url.User(u.User.Username())
	t.Setenv("PGPASSWORD", password)
	d, err := Open(u.String())
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()

	if err := os.Unsetenv("PGPASSWORD"); err != nil {
		t.Fatal(err)
	}
	d.SetMaxIdleConns(0) // drop the idle connections so the next query dials
	if err := d.Ping(); err != nil {
		t.Fatalf("reconnect after PGPASSWORD was removed: %v", err)
	}
}
