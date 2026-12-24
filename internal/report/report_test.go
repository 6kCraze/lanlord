package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/6kCraze/lanlord/internal/checks"
	"github.com/6kCraze/lanlord/internal/model"
)

var at = time.Date(2026, 12, 24, 18, 30, 0, 0, time.UTC)

func sample() Data {
	scan := &model.Scan{
		ID: "s1", Target: "192.168.1.0/24", StartedAt: at, FinishedAt: at.Add(12 * time.Second),
		Ports: []int{22, 23, 80, 81, 82, 443, 6379},
		Hosts: []model.Host{
			{IP: "192.168.1.1", MAC: "02:00:00:00:00:01", Vendor: "Example Networks", Hostname: "router", Gateway: true, Services: []model.Service{
				{Port: 23, State: "open", Name: "telnet", Banner: "login:"},
				{Port: 80, State: "open", Name: "http"},
				{Port: 443, State: "open", Name: "https", TLS: true}}},
			{IP: "192.168.1.20", MAC: "02:00:00:00:00:02", Services: []model.Service{}},
		},
	}
	return Data{
		Scan: scan, Grade: checks.Evaluate(scan), GeneratedAt: at,
		Devices: []model.Device{
			{ID: "mac:02:00:00:00:00:02", Label: "Kitchen tablet", Trusted: true},
			{ID: "ip:192.168.1.77", Label: "Old laptop", LastSeen: at, Host: model.Host{IP: "192.168.1.77"}},
		},
		Changes: []model.Change{{At: at, Kind: model.PortOpened, Summary: "Port 23 opened on router"}},
	}
}

func render(t *testing.T, d Data) string {
	t.Helper()
	var buf bytes.Buffer
	if err := HTML(&buf, d); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestHTMLContent(t *testing.T) {
	out := render(t, sample())
	for _, want := range []string{
		"Telnet remote login is reachable", "TCP port 23 is open", "Turn off Telnet", "attack.mitre.org/techniques/T1040/",
		"Kitchen tablet", "Marked as trusted", "Old laptop", "Port 23 opened on router", "port opened",
		"Scope and limitations", "22-23, 80-82, 443, 6379", "192.168.1.0/24", "Grade C", "12s",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report is missing %q", want)
		}
	}
	// ZgotmplZ is what html/template prints when it refuses a value.
	if strings.Contains(out, "ZgotmplZ") {
		t.Error("a value was rejected by html/template")
	}
	// Set LANLORD_SAMPLE to a file path to look at the page in a browser.
	if path := os.Getenv("LANLORD_SAMPLE"); path != "" {
		if err := os.WriteFile(path, []byte(out), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestHTMLMarksGuessedNames(t *testing.T) {
	const label = "(assumed from port)"
	d := sample()
	if strings.Contains(render(t, d), label) {
		t.Error("probed names are marked as assumed")
	}
	d.Scan.Hosts[0].Services[0].Guessed = true
	d.Grade = checks.Evaluate(d.Scan)
	out := render(t, d)
	if strings.Count(out, label) != 1 || !strings.Contains(out, "unconfirmed, based on port number") {
		t.Error("guessed name is not marked as assumed")
	}
}

func TestHTMLIsSelfContained(t *testing.T) {
	out := render(t, sample())
	if m := regexp.MustCompile(`(?i)<script|<link|<img|<iframe|\ssrc=|@import|url\(|\son\w+=|\sstyle=`).FindString(out); m != "" {
		t.Errorf("report contains %q", m)
	}
}

func TestHTMLEscapesHostileText(t *testing.T) {
	const evil = `"><script>alert(1)</script><img src=x onerror=alert(1)>` + "\x1b[2J\u202e"
	d := sample()
	d.Scan.Target = evil
	h := &d.Scan.Hosts[0]
	h.Hostname, h.Vendor = evil, evil
	h.Services[0].Name, h.Services[0].Product, h.Services[0].Version = evil, evil, evil
	h.Services[1].Banner = evil
	d.Grade = checks.Evaluate(d.Scan)
	d.Grade.Findings[0].References = []model.Reference{{Framework: evil, URL: "javascript:alert(1)"}}
	d.Grade.Reasons = append(d.Grade.Reasons, evil)
	d.Devices[0].Label, d.Devices[1].Label, d.Devices[1].Host.IP = evil, evil, evil
	d.Changes[0].Summary, d.Changes[0].Kind = evil, model.ChangeKind(evil)

	out := render(t, d)
	for _, bad := range []string{"<script", "<img", "javascript:", "\x1b", "\u202e"} {
		if strings.Contains(out, bad) {
			t.Errorf("output contains %q", bad)
		}
	}
	if !strings.Contains(out, "&lt;script&gt;") {
		t.Error("hostile text should be shown, escaped")
	}
}

func TestEmpty(t *testing.T) {
	for name, d := range map[string]Data{
		"zero value": {},
		"no hosts":   {Scan: &model.Scan{Target: "10.0.0.0/24"}, Grade: checks.Evaluate(nil)},
	} {
		t.Run(name, func(t *testing.T) {
			if out := render(t, d); !strings.Contains(out, "No devices were found") || !strings.Contains(out, "No changes are recorded") {
				t.Error("empty states are missing")
			}
			var buf bytes.Buffer
			if err := JSON(&buf, d); err != nil {
				t.Fatal(err)
			}
			for _, field := range []string{`"devices": []`, `"changes": []`, `"findings": []`} {
				if !strings.Contains(buf.String(), field) {
					t.Errorf("JSON is missing %s", field)
				}
			}
		})
	}
}

func TestJSONRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := JSON(&buf, sample()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "\n  \"scan\": {") {
		t.Error("JSON is not indented")
	}
	var got Data
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Scan.Target != "192.168.1.0/24" || len(got.Grade.Findings) != 2 || !got.GeneratedAt.Equal(at) {
		t.Errorf("round trip lost data: %+v", got)
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestWriteErrorsAreReported(t *testing.T) {
	if JSON(brokenWriter{}, sample()) == nil || HTML(brokenWriter{}, sample()) == nil {
		t.Error("write error was swallowed")
	}
}
