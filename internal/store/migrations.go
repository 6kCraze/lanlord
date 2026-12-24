package store

import (
	"context"
	"database/sql"
	"fmt"
)

// migrations run in order, once each. PRAGMA user_version counts how many have
// been applied. Never edit a released entry; append a new one.
//
// A scan's hosts are kept as one JSON document because they are always read
// together and never change. scan_hosts holds only what needs querying: which
// device record each address was resolved to.
var migrations = []string{
	`CREATE TABLE scans (
		seq         INTEGER PRIMARY KEY AUTOINCREMENT,
		id          TEXT NOT NULL UNIQUE,
		target      TEXT NOT NULL,
		target_key  TEXT NOT NULL,
		started_at  TEXT NOT NULL,
		finished_at TEXT NOT NULL,
		ports       TEXT NOT NULL,
		hosts       TEXT NOT NULL
	);
	CREATE INDEX scans_by_target ON scans (target_key, seq);

	CREATE TABLE devices (
		id         TEXT PRIMARY KEY,
		label      TEXT NOT NULL DEFAULT '',
		trusted    INTEGER NOT NULL DEFAULT 0,
		first_seen TEXT NOT NULL,
		last_seen  TEXT NOT NULL,
		online     INTEGER NOT NULL,
		host       TEXT NOT NULL
	);

	CREATE TABLE scan_hosts (
		scan_id   TEXT NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
		ip        TEXT NOT NULL,
		device_id TEXT NOT NULL REFERENCES devices (id),
		PRIMARY KEY (scan_id, ip)
	);
	CREATE INDEX scan_hosts_by_device ON scan_hosts (device_id);

	CREATE TABLE changes (
		id        INTEGER PRIMARY KEY AUTOINCREMENT,
		scan_id   TEXT NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
		at        TEXT NOT NULL,
		kind      TEXT NOT NULL,
		device_id TEXT NOT NULL REFERENCES devices (id),
		ip        TEXT NOT NULL,
		port      INTEGER NOT NULL,
		before    TEXT NOT NULL,
		after     TEXT NOT NULL,
		summary   TEXT NOT NULL
	);
	CREATE INDEX changes_by_device ON changes (device_id);`,
}

func migrate(ctx context.Context, db *sql.DB) error {
	// The version is read inside the write transaction so that two processes
	// starting together cannot both apply the same step.
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var version int
	if err := tx.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err != nil {
		return err
	}
	if version > len(migrations) {
		return fmt.Errorf("database version %d is newer than this program supports (%d)", version, len(migrations))
	}
	if version == len(migrations) {
		return nil
	}
	for i := version; i < len(migrations); i++ {
		if _, err := tx.ExecContext(ctx, migrations[i]); err != nil {
			return fmt.Errorf("migration %d: %w", i+1, err)
		}
	}
	// PRAGMA does not accept bound parameters; the value is our own integer.
	if _, err := tx.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version = %d`, len(migrations))); err != nil {
		return err
	}
	return tx.Commit()
}
