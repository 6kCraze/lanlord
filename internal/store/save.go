package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"

	"github.com/6kCraze/lanlord/internal/diff"
	"github.com/6kCraze/lanlord/internal/model"
)

// SaveScan records a finished scan and returns what changed since the previous
// scan of the same target. It is one transaction: either the scan, its changes
// and the device records are all saved, or none are.
func (s *Store) SaveScan(ctx context.Context, scan *model.Scan) ([]model.Change, error) {
	if scan == nil || scan.ID == "" {
		return nil, errors.New("save scan: missing scan or scan ID")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, wrap("save scan", err)
	}
	defer tx.Rollback() // does nothing after a commit

	changes, err := saveScan(ctx, tx, normalize(scan))
	if err != nil {
		return nil, wrap("save scan", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, wrap("save scan", err)
	}
	return changes, nil
}

func saveScan(ctx context.Context, tx *sql.Tx, scan model.Scan) ([]model.Change, error) {
	prev, err := previousScan(ctx, tx, targetKey(scan.Target))
	if err != nil {
		return nil, err
	}
	known, err := knownDevices(ctx, tx)
	if err != nil {
		return nil, err
	}
	changes := diff.Compare(prev, &scan, known)

	if err := insertScan(ctx, tx, scan); err != nil {
		return nil, err
	}

	// Decide which device record each address belongs to. Usually that is the
	// host's own ID, but a sighting without a MAC inherits the one seen at the
	// same address last time.
	hosts := slices.Clone(scan.Hosts)
	if prev != nil {
		byIP := map[string]diff.Pair{}
		for _, pair := range diff.Pairs(prev.Hosts, scan.Hosts) {
			byIP[pair.Cur.IP] = pair
		}
		for i := range hosts {
			pair, ok := byIP[hosts[i].IP]
			switch {
			case !ok:
			case pair.Prev.MAC != "" && pair.Cur.MAC == "":
				inheritMAC(&hosts[i], pair.Prev)
			case pair.Prev.MAC == "" && pair.Cur.MAC != "":
				if err := mergeDevice(ctx, tx, pair.Prev, hosts[i]); err != nil {
					return nil, err
				}
			}
		}
	}

	seen := map[string]bool{}
	for _, h := range hosts {
		// A router can answer on several addresses with one MAC. The first
		// address represents the device.
		if id := h.DeviceID(); !seen[id] {
			seen[id] = true
			if err := upsertDevice(ctx, tx, h, scan); err != nil {
				return nil, err
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO scan_hosts (scan_id, ip, device_id) VALUES (?, ?, ?)`,
			scan.ID, h.IP, h.DeviceID()); err != nil {
			return nil, err
		}
	}
	if err := markOffline(ctx, tx, scan.Target, seen); err != nil {
		return nil, err
	}
	return insertChanges(ctx, tx, changes)
}

// normalize returns a copy with UTC times and no nil slices, so what is saved
// reads back the same. The caller's scan is not modified.
func normalize(in *model.Scan) model.Scan {
	scan := *in
	scan.StartedAt = scan.StartedAt.UTC()
	scan.FinishedAt = scan.FinishedAt.UTC()
	scan.Ports = append([]int{}, scan.Ports...)
	scan.Hosts = append([]model.Host{}, scan.Hosts...)
	for i := range scan.Hosts {
		if scan.Hosts[i].Services == nil {
			scan.Hosts[i].Services = []model.Service{}
		}
	}
	return scan
}

// parseTarget reads a CIDR or a single address as a network.
func parseTarget(target string) (netip.Prefix, bool) {
	if prefix, err := netip.ParsePrefix(target); err == nil {
		return prefix.Masked(), true
	}
	if addr, err := netip.ParseAddr(target); err == nil {
		return netip.PrefixFrom(addr, addr.BitLen()), true
	}
	return netip.Prefix{}, false
}

// targetKey makes different spellings of one network share a history.
func targetKey(target string) string {
	if prefix, ok := parseTarget(target); ok {
		return prefix.String()
	}
	return target
}

// previousScan returns the last saved scan of a target, or nil. Order of saving
// decides, not the clock, which can be adjusted between scans.
func previousScan(ctx context.Context, tx *sql.Tx, key string) (*model.Scan, error) {
	scan, err := readScan(tx.QueryRowContext(ctx,
		`SELECT `+scanColumns+` FROM scans WHERE target_key = ? ORDER BY seq DESC LIMIT 1`, key))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	// The stored scan is the raw observation. Put back any MAC the store had
	// resolved, or a device whose lookup failed twice in a row would lose its
	// identity on the second failure.
	devices, err := queryAll(ctx, tx, func(r row) (model.Device, error) {
		var d model.Device
		var host string
		if err := r.Scan(&d.Host.IP, &host); err != nil {
			return d, err
		}
		ip := d.Host.IP
		err := json.Unmarshal([]byte(host), &d.Host)
		d.Host.IP = ip
		return d, err
	}, `SELECT sh.ip, d.host FROM scan_hosts sh JOIN devices d ON d.id = sh.device_id WHERE sh.scan_id = ?`, scan.ID)
	if err != nil {
		return nil, err
	}
	resolved := map[string]model.Host{}
	for _, d := range devices {
		resolved[d.Host.IP] = d.Host
	}
	for i := range scan.Hosts {
		h := &scan.Hosts[i]
		if h.MAC == "" {
			inheritMAC(h, resolved[h.IP])
		}
		// Compare with what a sleeping device last showed, or every port would
		// seem to open when it wakes up.
		keepUnknown(h, resolved[h.IP].Services)
	}
	return &scan, nil
}

// keepUnknown adds earlier services on ports whose state this scan could not
// tell.
func keepUnknown(h *model.Host, earlier []model.Service) {
	services := slices.Clone(h.Services)
	for _, s := range earlier {
		if h.Unknown(s.Port) {
			services = append(services, s)
		}
	}
	slices.SortFunc(services, func(a, b model.Service) int { return a.Port - b.Port })
	h.Services = services
}

func inheritMAC(h *model.Host, from model.Host) {
	h.MAC, h.RandomMAC = from.MAC, from.RandomMAC
	if h.Vendor == "" {
		h.Vendor = from.Vendor
	}
}

func knownDevices(ctx context.Context, tx *sql.Tx) (map[string]bool, error) {
	ids, err := queryAll(ctx, tx, readString, `SELECT id FROM devices`)
	known := make(map[string]bool, len(ids))
	for _, id := range ids {
		known[id] = true
	}
	return known, err
}

func readString(r row) (string, error) {
	var s string
	err := r.Scan(&s)
	return s, err
}

func insertScan(ctx context.Context, tx *sql.Tx, scan model.Scan) error {
	ports, err := json.Marshal(scan.Ports)
	if err != nil {
		return err
	}
	hosts, err := json.Marshal(scan.Hosts)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO scans (id, target, target_key, started_at, finished_at, ports, hosts) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		scan.ID, scan.Target, targetKey(scan.Target), formatTime(scan.StartedAt), formatTime(scan.FinishedAt),
		string(ports), string(hosts))
	return err
}

// upsertDevice leaves label, trusted and first_seen out of the update: the
// first two belong to the user and the third must never move.
//
// The last known name, and services on ports that did not answer this time, are
// kept: a sleeping phone is still the same phone.
func upsertDevice(ctx context.Context, tx *sql.Tx, h model.Host, scan model.Scan) error {
	var stored string
	var last model.Host
	err := tx.QueryRowContext(ctx, `SELECT host FROM devices WHERE id = ?`, h.DeviceID()).Scan(&stored)
	if err == nil {
		err = json.Unmarshal([]byte(stored), &last)
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	keepUnknown(&h, last.Services)
	if h.Hostname == "" {
		h.Hostname = last.Hostname
	}
	host, err := json.Marshal(h)
	if err != nil {
		return err
	}
	at := formatTime(scan.FinishedAt)
	_, err = tx.ExecContext(ctx,
		`INSERT INTO devices (id, first_seen, last_seen, online, host) VALUES (?, ?, ?, 1, ?)
		 ON CONFLICT (id) DO UPDATE SET last_seen = excluded.last_seen, online = 1, host = excluded.host`,
		h.DeviceID(), at, at, string(host))
	return err
}

// mergeDevice moves everything recorded under an address to the MAC identity
// just learned for it. If the MAC already has a record, the user's label there
// wins, and trust is not carried over: trust in an address is weaker evidence
// than an existing decision about the hardware.
func mergeDevice(ctx context.Context, tx *sql.Tx, from, to model.Host) error {
	oldID, newID := from.DeviceID(), to.DeviceID()
	steps := []struct {
		query string
		args  []any
	}{
		{`INSERT INTO devices (id, label, trusted, first_seen, last_seen, online, host)
			SELECT ?, label, trusted, first_seen, last_seen, online, host FROM devices WHERE id = ?
			ON CONFLICT (id) DO UPDATE SET
				label = CASE WHEN devices.label = '' THEN excluded.label ELSE devices.label END,
				first_seen = min(devices.first_seen, excluded.first_seen)`, []any{newID, oldID}},
		{`UPDATE scan_hosts SET device_id = ? WHERE device_id = ?`, []any{newID, oldID}},
		{`UPDATE changes SET device_id = ? WHERE device_id = ?`, []any{newID, oldID}},
		{`DELETE FROM devices WHERE id = ?`, []any{oldID}},
	}
	for _, step := range steps {
		if _, err := tx.ExecContext(ctx, step.query, step.args...); err != nil {
			return err
		}
	}
	return nil
}

// markOffline updates devices that earlier scans of this target found and this
// one did not. A scan says nothing about addresses it never probed, so a device
// last seen outside the target keeps its state.
func markOffline(ctx context.Context, tx *sql.Tx, target string, seen map[string]bool) error {
	devices, err := queryAll(ctx, tx, readDevice,
		`SELECT `+deviceColumns+` FROM devices WHERE online = 1 AND id IN (
			SELECT sh.device_id FROM scan_hosts sh JOIN scans s ON s.id = sh.scan_id WHERE s.target_key = ?)`,
		targetKey(target))
	if err != nil {
		return err
	}
	network, valid := parseTarget(target)
	for _, d := range devices {
		if seen[d.ID] {
			continue
		}
		if addr, err := netip.ParseAddr(d.Host.IP); err == nil && valid && !network.Contains(addr) {
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE devices SET online = 0 WHERE id = ?`, d.ID); err != nil {
			return err
		}
	}
	return nil
}

func insertChanges(ctx context.Context, tx *sql.Tx, changes []model.Change) ([]model.Change, error) {
	saved := make([]model.Change, 0, len(changes))
	for _, c := range changes {
		result, err := tx.ExecContext(ctx,
			`INSERT INTO changes (scan_id, at, kind, device_id, ip, port, before, after, summary)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			c.ScanID, formatTime(c.At), string(c.Kind), c.DeviceID, c.IP, c.Port, c.Before, c.After, c.Summary)
		if err != nil {
			return nil, err
		}
		if c.ID, err = result.LastInsertId(); err != nil {
			return nil, err
		}
		saved = append(saved, c)
	}
	return saved, nil
}
