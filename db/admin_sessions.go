package db

import (
	"context"
)

const adminPasswordKey = "auth.password_hash"
const adminSessionKey = "auth.session_version"

// AdminCredentials reads the password and its token generation in the same snapshot.
func (d *DB) AdminCredentials(ctx context.Context) (hash, version string, err error) {
	err = d.QueryRowContext(ctx, `
SELECT COALESCE((SELECT value FROM settings WHERE key=$1), ''),
       COALESCE((SELECT value FROM settings WHERE key=$2), '')`, adminPasswordKey, adminSessionKey).Scan(&hash, &version)
	return
}

func (d *DB) AdminSessionVersion(ctx context.Context) (string, error) {
	var version string
	err := d.QueryRowContext(ctx,
		`SELECT COALESCE((SELECT value FROM settings WHERE key=$1), '')`, adminSessionKey).Scan(&version)
	return version, err
}

// RotateAdminPassword replaces the verified hash and invalidates sessions atomically.
func (d *DB) RotateAdminPassword(ctx context.Context, oldHash, newHash string) (string, error) {
	var version string
	err := d.QueryRowContext(ctx, `
WITH changed AS (
  UPDATE settings SET value=$2, updated_at=now() WHERE key=$3 AND value=$1 RETURNING 1
)
INSERT INTO settings(key,value)
SELECT $4,gen_random_uuid()::text FROM changed
ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value,updated_at=now()
RETURNING value`, oldHash, newHash, adminPasswordKey, adminSessionKey).Scan(&version)
	return version, err
}
