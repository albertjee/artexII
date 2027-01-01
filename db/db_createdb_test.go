package db

import (
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestCreateDatabaseErrorExplainsMissingPrivilege(t *testing.T) {
	denied := &pgconn.PgError{Code: "42501", Message: "permission denied to create database"}
	got := createDatabaseError("engagements", "app", denied)
	if !errors.Is(got, denied) {
		t.Fatalf("cause lost: %v", got)
	}
	for _, want := range []string{`database "engagements" does not exist`, `role "app"`, "CREATEDB", "setup-db-roles.ps1", `CREATE DATABASE "engagements" OWNER "app"`} {
		if !strings.Contains(got.Error(), want) {
			t.Errorf("message lacks %q: %v", want, got)
		}
	}
	other := createDatabaseError("engagements", "app", errors.New("disk full"))
	if strings.Contains(other.Error(), "CREATEDB") || !strings.Contains(other.Error(), "disk full") {
		t.Errorf("unrelated failure: %v", other)
	}
}
