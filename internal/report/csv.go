package report

import (
	"encoding/csv"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/6kCraze/lanlord/internal/model"
)

// DevicesCSV writes the device inventory, one row per device.
func DevicesCSV(w io.Writer, d Data) error {
	rows := [][]string{{"ip", "name", "hostname", "mac", "vendor", "status", "trusted", "first_seen", "last_seen", "open_ports"}}
	add := func(h model.Host, dev model.Device, status string) {
		ports := make([]string, len(h.Services))
		for i, s := range h.Services {
			ports[i] = strconv.Itoa(s.Port) + "/" + s.Name
			if s.Guessed {
				ports[i] += "?"
			}
		}
		rows = append(rows, []string{h.IP, dev.Label, h.Hostname, h.MAC, h.Vendor, status,
			strconv.FormatBool(dev.Trusted), stamp(dev.FirstSeen), stamp(dev.LastSeen), strings.Join(ports, " ")})
	}
	v := newView(d)
	known := make(map[string]model.Device, len(d.Devices))
	for _, dev := range d.Devices {
		known[dev.ID] = dev
	}
	for _, r := range v.Rows {
		add(r.Host, known[r.DeviceID()], "present")
	}
	for _, dev := range v.Absent {
		add(dev.Host, dev, "absent")
	}
	return writeCSV(w, rows)
}

// FindingsCSV writes one row per finding, accepted ones included.
func FindingsCSV(w io.Writer, d Data) error {
	rows := [][]string{{"rule", "severity", "status", "title", "ip", "device_id", "port", "evidence", "fix", "references", "note"}}
	add := func(findings []model.Finding, status string) {
		for _, f := range findings {
			refs := make([]string, len(f.References))
			for i, r := range f.References {
				refs[i] = r.Framework + " " + r.ID
			}
			port := ""
			if f.Port > 0 {
				port = strconv.Itoa(f.Port)
			}
			rows = append(rows, []string{f.RuleID, string(f.Severity), status, f.Title, f.IP, f.DeviceID, port,
				f.Evidence, f.Fix, strings.Join(refs, "; "), f.Note})
		}
	}
	add(d.Grade.Findings, "open")
	add(d.Grade.Accepted, "accepted")
	return writeCSV(w, rows)
}

func writeCSV(w io.Writer, rows [][]string) error {
	c := csv.NewWriter(w)
	for _, row := range rows {
		for i := range row {
			row[i] = cell(row[i])
		}
		if err := c.Write(row); err != nil {
			return fmt.Errorf("write CSV: %w", err)
		}
	}
	c.Flush()
	if err := c.Error(); err != nil {
		return fmt.Errorf("write CSV: %w", err)
	}
	return nil
}

// cell stops spreadsheets from running a device's name as a formula. A device
// on the network can call itself =HYPERLINK(...), and quoting does not help:
// only a leading apostrophe makes the cell plain text.
func cell(s string) string {
	s = clean(s)
	if t := strings.TrimLeft(s, " "); t != "" && strings.ContainsRune("=+-@|%", rune(t[0])) {
		return "'" + s
	}
	return s
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
