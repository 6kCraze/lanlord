package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/6kCraze/lanlord/internal/model"
)

func TestAlertsFor(t *testing.T) {
	grade := model.Grade{Findings: []model.Finding{
		{IP: "192.168.1.5", Port: 23, Severity: model.High, Title: "Telnet is reachable"},
		{IP: "192.168.1.5", Port: 631, Severity: model.Low, Title: "Printer"},
	}}
	port := func(n int) model.Change { return model.Change{Kind: model.PortOpened, IP: "192.168.1.5", Port: n} }
	joined := model.Change{Kind: model.DeviceJoined, Summary: "evil\x1b[31m joined"}

	got := alertsFor([]model.Change{joined, port(23), port(631), port(80), {Kind: model.DeviceLeft}}, grade)
	if len(got) != 2 || strings.Contains(got[0].body, "\x1b") || !strings.Contains(got[1].body, "Telnet") {
		t.Errorf("got %q", got)
	}
	if got := alertsFor([]model.Change{joined, joined, joined, joined, joined}, grade); len(got) != maxAlerts+1 || !strings.HasPrefix(got[maxAlerts].body, "2 more") {
		t.Errorf("flood: got %q", got)
	}
}

func TestLoadPolicy(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", "")
	if _, err := loadPolicy(""); err != nil {
		t.Errorf("no default policy: %v", err)
	}
	path := filepath.Join(t.TempDir(), "p.json")
	if _, err := loadPolicy(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing named policy: %v", err)
	}
	if err := os.WriteFile(path, []byte(`{"exceptions":[{"rule":"LL-001"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadPolicy(path); err == nil || !strings.Contains(err.Error(), "reason") {
		t.Errorf("broken policy: %v", err)
	}
}
