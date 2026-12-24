package cli

import (
	"bytes"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/6kCraze/lanlord/internal/model"
)

func TestClean(t *testing.T) {
	tests := []struct{ name, in, want string }{
		{"plain", "living-room-tv", "living-room-tv"},
		{"unicode name", "Zoë’s Mac", "Zoë’s Mac"},
		{"colour", "\x1b[1;31mred\x1b[0m", "red"},
		{"clear screen", "a\x1b[2Jb", "ab"},
		{"window title", "a\x1b]0;owned\x07b", "ab"},
		{"hyperlink", "\x1b]8;;http://evil.test\x1b\\click\x1b]8;;\x1b\\", "click"},
		{"device control", "a\x1bP1$tx\x1b\\b", "ab"},
		{"reset", "a\x1bcb", "ab"},
		{"8-bit colour", "a\u009b31mb", "ab"},
		{"unfinished sequence", "a\x1b[", "a"},
		{"split sequence", "a\x1b\x1b[31m[2Jb", "a[2Jb"},
		{"newline and return", "a\r\nb", "a  b"},
		{"backspace and bell", "a\x08\x07b", "ab"},
		{"text direction", "a\u202eb", "ab"},
		{"zero width", "a\u200bb", "ab"},
		{"invalid utf-8", "a\xffb", "ab"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := clean(tt.in); got != tt.want {
				t.Errorf("clean(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func FuzzClean(f *testing.F) {
	f.Add("a\x1b[31mb\x1b]0;x\x07")
	f.Fuzz(func(t *testing.T, s string) {
		for _, r := range clean(s) {
			if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
				t.Errorf("control character %U survived in %q", r, s)
			}
		}
	})
}

func TestPaint(t *testing.T) {
	if got := (&screen{color: true}).paint(red, "x"); got != "\x1b["+red+"mx\x1b[0m" {
		t.Errorf("colour on: %q", got)
	}
	if got := (&screen{}).paint(red, "x"); got != "x" {
		t.Errorf("colour off: %q", got)
	}
}

func TestOutputFitsTerminal(t *testing.T) {
	long := strings.Repeat("very long name ", 10)
	host := model.Host{IP: "192.168.100.200", Hostname: long, Vendor: long, Services: []model.Service{{Port: 80, Name: "http"}}}
	for _, width := range []int{40, 60, 80, 120} {
		var buf bytes.Buffer
		s := &screen{w: &buf, tty: true, width: width}
		out := hostTable(s, []model.Host{host}, nil) +
			deviceTable(s, []model.Device{{Host: host}}) +
			gradePanel(s, model.Grade{Letter: "D", Score: 40, Reasons: []string{long}}) +
			findingList(s, []model.Finding{{Title: long, Fix: long, IP: host.IP, Severity: model.Critical}}, map[string]string{"": long}) +
			changeLine(s, model.Change{Summary: long})
		p := &progress{s: s}
		p.event(model.Event{Type: model.EventProgress, Phase: "discovery", Done: 100, Total: 254})
		p.event(model.Event{Type: model.EventHostDone, Host: &host})
		out += strings.ReplaceAll(buf.String(), clearLine, "\n")
		for line := range strings.Lines(out) {
			if n := utf8.RuneCountInString(strings.TrimRight(line, "\n")); n > width {
				t.Errorf("width %d: line of %d: %q", width, n, line)
			}
		}
	}
}

func TestGradePanelHandlesOddGrades(t *testing.T) {
	for _, g := range []model.Grade{{}, {Letter: "-"}, {Letter: "A", Score: 100}, {Letter: "F", Score: -5}, {Letter: "A", Score: 500}} {
		if gradePanel(&screen{width: 80}, g) == "" {
			t.Errorf("nothing drawn for %+v", g)
		}
	}
}

func TestNarrowTableKeepsEveryPort(t *testing.T) {
	h := model.Host{IP: "192.168.1.1", Hostname: "a-rather-long-device-name", Vendor: "A Long Vendor Name"}
	for _, port := range []int{22, 53, 80, 443, 8080, 9100} {
		h.Services = append(h.Services, model.Service{Port: port, Name: "service"})
	}
	out := hostTable(&screen{tty: true, width: 60}, []model.Host{h}, nil)
	for _, want := range []string{"22/service", "443/service", "9100/service"} {
		if !strings.Contains(out, want) {
			t.Errorf("table hides %s:\n%s", want, out)
		}
	}
}
