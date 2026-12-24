package checks

import (
	"strings"
	"testing"
	"time"

	"github.com/6kCraze/lanlord/internal/model"
)

func policyScan() *model.Scan {
	telnet := func(ip string) model.Host {
		return model.Host{IP: ip, Services: []model.Service{{Port: 23, Protocol: "tcp", State: model.StateOpen, Name: "telnet"}}}
	}
	return &model.Scan{FinishedAt: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC), Hosts: []model.Host{telnet("192.168.1.5"), telnet("192.168.1.6")}}
}

func TestPolicy(t *testing.T) {
	tests := []struct {
		name, policy     string
		active, accepted int
		high             int
		reason           string
	}{
		{"empty", `{"exceptions":[]}`, 2, 0, 2, ""},
		{"accept everywhere", `{"exceptions":[{"rule":"LL-001","accept":true,"reason":"lab"}]}`, 0, 2, 0, "2 findings accepted"},
		{"accept one address", `{"exceptions":[{"rule":"LL-001","device":"192.168.1.5","accept":true,"reason":"lab"}]}`, 1, 1, 1, "1 finding accepted"},
		{"accept one device ID", `{"exceptions":[{"rule":"LL-001","device":"IP:192.168.1.5","accept":true,"reason":"lab"}]}`, 1, 1, 1, ""},
		{"lower severity", `{"exceptions":[{"rule":"LL-001","severity":"low","reason":"isolated"}]}`, 2, 0, 0, ""},
		{"valid on its last day", `{"exceptions":[{"rule":"LL-001","accept":true,"reason":"lab","expires":"2026-12-24"}]}`, 0, 2, 0, ""},
		{"expired", `{"exceptions":[{"rule":"LL-001","accept":true,"reason":"lab","expires":"2026-12-23"}]}`, 2, 0, 2, "expired on 2026-12-23"},
		{"specific before general", `{"exceptions":[{"rule":"LL-001","device":"192.168.1.5","severity":"critical","reason":"exposed"},{"rule":"LL-001","accept":true,"reason":"lab"}]}`, 1, 1, 0, "critical"},
		{"other rule", `{"exceptions":[{"rule":"LL-002","accept":true,"reason":"lab"}]}`, 2, 0, 2, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := ParsePolicy(strings.NewReader(tt.policy))
			if err != nil {
				t.Fatal(err)
			}
			g := EvaluateWith(policyScan(), p)
			if len(g.Findings) != tt.active || len(g.Accepted) != tt.accepted || g.Counts[model.High] != tt.high {
				t.Errorf("active %d, accepted %d, high %d", len(g.Findings), len(g.Accepted), g.Counts[model.High])
			}
			if !strings.Contains(strings.Join(g.Reasons, " "), tt.reason) {
				t.Errorf("reasons %q lack %q", g.Reasons, tt.reason)
			}
			for _, f := range g.Accepted {
				if !strings.Contains(f.Note, "lab") {
					t.Errorf("accepted finding does not say why: %q", f.Note)
				}
			}
		})
	}
}

func TestParsePolicyRejects(t *testing.T) {
	for want, policy := range map[string]string{
		"unknown rule":     `{"exceptions":[{"rule":"LL-999","accept":true,"reason":"x"}]}`,
		"reason is req":    `{"exceptions":[{"rule":"LL-001","accept":true,"reason":"  "}]}`,
		"set either":       `{"exceptions":[{"rule":"LL-001","reason":"x"}]}`,
		"unknown severity": `{"exceptions":[{"rule":"LL-001","severity":"meh","reason":"x"}]}`,
		"expires must":     `{"exceptions":[{"rule":"LL-001","accept":true,"reason":"x","expires":"soon"}]}`,
		"unknown field":    `{"exceptions":[{"rule":"LL-001","acept":true,"reason":"x"}]}`,
		"after the":        `{"exceptions":[]} {}`,
		"not valid":        `nope`,
	} {
		if _, err := ParsePolicy(strings.NewReader(policy)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v", want, err)
		}
	}
}
