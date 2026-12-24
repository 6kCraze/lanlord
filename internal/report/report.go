// Package report writes a scan as JSON or as a single self-contained HTML
// page. Hostnames, banners and labels come from other devices on the network,
// so both formats treat them as hostile text.
package report

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/6kCraze/lanlord/internal/model"
)

// Data is everything a report shows. Scan may be nil.
type Data struct {
	Scan        *model.Scan    `json:"scan"`
	Grade       model.Grade    `json:"grade"`
	Devices     []model.Device `json:"devices"`
	Changes     []model.Change `json:"changes"`
	GeneratedAt time.Time      `json:"generated_at"`
}

// JSON writes the report as indented JSON. Lists are never null.
func JSON(w io.Writer, d Data) error {
	d.Devices = orEmpty(d.Devices)
	d.Changes = orEmpty(d.Changes)
	d.Grade.Reasons = orEmpty(d.Grade.Reasons)
	d.Grade.Findings = orEmpty(d.Grade.Findings)
	d.Grade.Accepted = orEmpty(d.Grade.Accepted)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(d); err != nil {
		return fmt.Errorf("write JSON report: %w", err)
	}
	return nil
}

func orEmpty[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

//go:embed report.html.tmpl
var page string

var tmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"clean":      clean,
	"when":       when,
	"ports":      portRanges,
	"kind":       kindLabel,
	"severities": func() []model.Severity { return bySeverity },
}).Parse(page))

var bySeverity = []model.Severity{model.Critical, model.High, model.Medium, model.Low, model.Info}

// row is one line of the device inventory.
type row struct {
	model.Host
	Label   string
	Trusted bool
}

type view struct {
	Data
	Rows []row
	// Absent are known devices that this scan did not see.
	Absent    []model.Device
	OpenPorts int
	Duration  time.Duration
}

// HTML writes the report as one page with no scripts or external assets.
func HTML(w io.Writer, d Data) error {
	// Rendering to memory first means a failure never leaves half a report.
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, newView(d)); err != nil {
		return fmt.Errorf("render HTML report: %w", err)
	}
	if _, err := buf.WriteTo(w); err != nil {
		return fmt.Errorf("write HTML report: %w", err)
	}
	return nil
}

func newView(d Data) view {
	v := view{Data: d}
	known := make(map[string]model.Device, len(d.Devices))
	for _, dev := range d.Devices {
		known[dev.ID] = dev
	}
	seen := map[string]bool{}
	if d.Scan != nil {
		v.Duration = d.Scan.FinishedAt.Sub(d.Scan.StartedAt).Round(100 * time.Millisecond)
		for _, h := range d.Scan.Hosts {
			dev := known[h.DeviceID()]
			seen[h.DeviceID()] = true
			v.Rows = append(v.Rows, row{Host: h, Label: dev.Label, Trusted: dev.Trusted})
			v.OpenPorts += len(h.Services)
		}
	}
	for _, dev := range d.Devices {
		if !seen[dev.ID] {
			v.Absent = append(v.Absent, dev)
		}
	}
	return v
}

// clean drops invisible and text-direction characters. HTML escaping alone
// would still let a hostname visually rearrange the text around it.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return ' '
		case !strconv.IsPrint(r):
			return -1
		}
		return r
	}, s)
}

func when(t time.Time) string {
	if t.IsZero() {
		return "unknown"
	}
	return t.Format("2 Jan 2006, 15:04 MST")
}

// portRanges shortens a port list, for example "22, 80, 8000-8010".
func portRanges(ports []int) string {
	sorted := slices.Clone(ports)
	slices.Sort(sorted)
	sorted = slices.Compact(sorted)
	var parts []string
	for i := 0; i < len(sorted); {
		end := i
		for end+1 < len(sorted) && sorted[end+1] == sorted[end]+1 {
			end++
		}
		if end == i {
			parts = append(parts, strconv.Itoa(sorted[i]))
		} else {
			parts = append(parts, fmt.Sprintf("%d-%d", sorted[i], sorted[end]))
		}
		i = end + 1
	}
	return strings.Join(parts, ", ")
}

func kindLabel(k model.ChangeKind) string {
	return strings.ReplaceAll(string(k), "_", " ")
}
