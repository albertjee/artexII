package db

import (
	"context"
	"database/sql"
	"time"
)

const localOperationLockSQL = `SELECT pg_advisory_xact_lock(hashtextextended($1 || '/' || $2, 0))`
const recordLocalOperationCommitSQL = `INSERT INTO local_operation_commits(kind,operation_id) VALUES($1,$2)`

// RecordRerunCommit records the result in the same transaction as admission.
func RecordRerunCommit(tx *sql.Tx, id string) error {
	if _, err := tx.Exec(localOperationLockSQL, "rerun", id); err != nil {
		return err
	}
	_, err := tx.Exec(recordLocalOperationCommitSQL, "rerun", id)
	return err
}

func (d *DB) LocalOperationCommitted(ctx context.Context, kind, id string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	// A disconnected COMMIT can still be executing. Acquire the transaction's
	// lock, then read in a separate statement for a fresh Postgres snapshot.
	if _, err := tx.ExecContext(ctx, localOperationLockSQL, kind, id); err != nil {
		return false, err
	}
	var committed bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM local_operation_commits WHERE kind=$1 AND operation_id=$2)`, kind, id).Scan(&committed)
	return committed, err
}

func (d *DB) ForgetLocalOperation(ctx context.Context, kind, id string) error {
	_, err := d.ExecContext(ctx, `DELETE FROM local_operation_commits WHERE kind=$1 AND operation_id=$2`, kind, id)
	return err
}
