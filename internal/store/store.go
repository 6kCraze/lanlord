// Package store keeps scans, devices and changes in a local SQLite file.
package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"

	_ "modernc.org/sqlite" // registers the "sqlite" driver

	"github.com/6kCraze/lanlord/internal/model"
)

// ErrNotFound means the requested scan or device does not exist.
var ErrNotFound = errors.New("not found")

const (
	maxLabelRunes = 64
	// Fixed width, so times also sort correctly as text.
	timeLayout = "2006-01-02T15:04:05.000000000Z"
)

// Store is safe for concurrent use.
type Store struct {
	db *sql.DB
}

// Open opens or creates the database at path. ":memory:" gives a private
// database that disappears on Close.
func Open(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("open database: empty path")
	}
	memory := path == ":memory:"
	name := "file::memory:"
	if !memory {
		abs, err := preparePath(path)
		if err != nil {
			return nil, fmt.Errorf("open database: %w", err)
		}
		// Building a URL escapes characters such as ? and # in folder names.
		name = (&url.URL{Scheme: "file", Path: abs}).String()
	}
	// Pragmas belong in the connection string because they apply per
	// connection, and database/sql opens connections whenever it likes.
	// Immediate transactions take the write lock up front: a transaction that
	// reads first and upgrades later can fail with "busy" despite the timeout.
	name += "?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_txlock=immediate"

	db, err := sql.Open("sqlite", name)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	if memory {
		// Every connection would otherwise get its own empty database.
		db.SetMaxOpenConns(1)
	}
	if err := migrate(context.Background(), db); err != nil {
		db.Close()
		return nil, fmt.Errorf("open database: %w", err)
	}
	return &Store{db: db}, nil
}

// preparePath creates the folder and file with private permissions before
// SQLite touches them. SQLite copies the file's mode to its -wal and -shm
// files. An existing folder is left alone, since it may be shared (/tmp).
func preparePath(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
		return "", err
	}
	f, err := os.OpenFile(abs, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return "", err
	}
	// Tightens a file that already existed with looser permissions.
	return abs, errors.Join(f.Chmod(0o600), f.Close())
}

// Close releases the database.
func (s *Store) Close() error { return s.db.Close() }

const scanColumns = `id, target, started_at, finished_at, ports, hosts`

// ListScans returns scans newest first. A limit of zero or less means all.
func (s *Store) ListScans(ctx context.Context, limit int) ([]model.Scan, error) {
	scans, err := queryAll(ctx, s.db, readScan,
		`SELECT `+scanColumns+` FROM scans ORDER BY seq DESC LIMIT ?`, sqlLimit(limit))
	return scans, wrap("list scans", err)
}

// GetScan returns one scan, or ErrNotFound.
func (s *Store) GetScan(ctx context.Context, id string) (*model.Scan, error) {
	scan, err := readScan(s.db.QueryRowContext(ctx, `SELECT `+scanColumns+` FROM scans WHERE id = ?`, id))
	if err != nil {
		return nil, wrap("get scan", err)
	}
	return &scan, nil
}

// LatestScan returns the most recently saved scan, or ErrNotFound.
func (s *Store) LatestScan(ctx context.Context) (*model.Scan, error) {
	scan, err := readScan(s.db.QueryRowContext(ctx, `SELECT `+scanColumns+` FROM scans ORDER BY seq DESC LIMIT 1`))
	if err != nil {
		return nil, wrap("latest scan", err)
	}
	return &scan, nil
}

const deviceColumns = `id, label, trusted, first_seen, last_seen, online, host`

// ListDevices returns every device ever seen, sorted by last known address.
func (s *Store) ListDevices(ctx context.Context) ([]model.Device, error) {
	devices, err := queryAll(ctx, s.db, readDevice, `SELECT `+deviceColumns+` FROM devices`)
	if err != nil {
		return nil, wrap("list devices", err)
	}
	// SQLite would sort addresses as text and put .10 before .9.
	slices.SortFunc(devices, func(a, b model.Device) int {
		x, _ := netip.ParseAddr(a.Host.IP)
		y, _ := netip.ParseAddr(b.Host.IP)
		return cmp.Or(x.Compare(y), cmp.Compare(a.ID, b.ID))
	})
	return devices, nil
}

// GetDevice returns one device, or ErrNotFound.
func (s *Store) GetDevice(ctx context.Context, id string) (*model.Device, error) {
	device, err := readDevice(s.db.QueryRowContext(ctx, `SELECT `+deviceColumns+` FROM devices WHERE id = ?`, id))
	if err != nil {
		return nil, wrap("get device", err)
	}
	return &device, nil
}

// UpdateDevice sets the two fields that belong to the user.
func (s *Store) UpdateDevice(ctx context.Context, id, label string, trusted bool) error {
	result, err := s.db.ExecContext(ctx,
		`UPDATE devices SET label = ?, trusted = ? WHERE id = ?`, cleanLabel(label), trusted, id)
	if err != nil {
		return wrap("update device", err)
	}
	n, err := result.RowsAffected()
	if err == nil && n == 0 {
		err = ErrNotFound
	}
	return wrap("update device", err)
}

// ListChanges returns changes newest first. A limit of zero or less means all.
func (s *Store) ListChanges(ctx context.Context, limit int) ([]model.Change, error) {
	changes, err := queryAll(ctx, s.db, readChange,
		`SELECT id, scan_id, at, kind, device_id, ip, port, before, after, summary
		 FROM changes ORDER BY id DESC LIMIT ?`, sqlLimit(limit))
	return changes, wrap("list changes", err)
}

// cleanLabel removes control characters, and the bidirectional overrides that
// can make text display differently from what it contains.
func cleanLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(label, ""))
	label = strings.TrimSpace(label)
	if runes := []rune(label); len(runes) > maxLabelRunes {
		label = strings.TrimSpace(string(runes[:maxLabelRunes]))
	}
	return label
}

// sqlLimit relies on SQLite treating a negative LIMIT as "no limit".
func sqlLimit(limit int) int {
	if limit <= 0 {
		return -1
	}
	return limit
}

func wrap(action string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return fmt.Errorf("%s: %w", action, err)
}

// querier is satisfied by both *sql.DB and *sql.Tx.
type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// row is satisfied by both *sql.Row and *sql.Rows.
type row interface{ Scan(dest ...any) error }

// queryAll reads every row before returning, so the connection is free again
// for the next statement. The result is never nil: it becomes [] in JSON.
func queryAll[T any](ctx context.Context, q querier, read func(row) (T, error), query string, args ...any) ([]T, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []T{}
	for rows.Next() {
		item, err := read(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return items, nil
}

func readScan(r row) (model.Scan, error) {
	var scan model.Scan
	var started, finished, ports, hosts string
	if err := r.Scan(&scan.ID, &scan.Target, &started, &finished, &ports, &hosts); err != nil {
		return scan, err
	}
	return scan, errors.Join(
		parseTime(started, &scan.StartedAt),
		parseTime(finished, &scan.FinishedAt),
		json.Unmarshal([]byte(ports), &scan.Ports),
		json.Unmarshal([]byte(hosts), &scan.Hosts),
	)
}

func readDevice(r row) (model.Device, error) {
	var d model.Device
	var first, last, host string
	if err := r.Scan(&d.ID, &d.Label, &d.Trusted, &first, &last, &d.Online, &host); err != nil {
		return d, err
	}
	return d, errors.Join(
		parseTime(first, &d.FirstSeen),
		parseTime(last, &d.LastSeen),
		json.Unmarshal([]byte(host), &d.Host),
	)
}

func readChange(r row) (model.Change, error) {
	var c model.Change
	var at string
	if err := r.Scan(&c.ID, &c.ScanID, &at, &c.Kind, &c.DeviceID, &c.IP, &c.Port, &c.Before, &c.After, &c.Summary); err != nil {
		return c, err
	}
	return c, parseTime(at, &c.At)
}

func formatTime(t time.Time) string { return t.UTC().Format(timeLayout) }

func parseTime(s string, into *time.Time) error {
	t, err := time.Parse(timeLayout, s)
	*into = t
	return err
}
