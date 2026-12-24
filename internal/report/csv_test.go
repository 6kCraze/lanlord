package report

import (
	"encoding/csv"
	"strings"
	"testing"

	"github.com/6kCraze/lanlord/internal/model"
)

func TestCSV(t *testing.T) {
	host := model.Host{IP: "192.168.1.5", MAC: "b8:27:eb:00:00:01", Hostname: `=HYPERLINK("http://evil","x")`,
		Services: []model.Service{{Port: 22, Name: "ssh"}, {Port: 6379, Name: "redis", Guessed: true}}}
	gone := model.Host{IP: "192.168.1.9", MAC: "b8:27:eb:00:00:09"}
	d := Data{
		Scan: &model.Scan{Hosts: []model.Host{host}},
		Devices: []model.Device{{ID: host.DeviceID(), Label: "Pi, \"kitchen\"\n", Trusted: true, Host: host},
			{ID: gone.DeviceID(), Label: " @SUM(A1)", Host: gone}},
		Grade: model.Grade{
			Findings: []model.Finding{{RuleID: "LL-001", Severity: model.High, Port: 23, Evidence: "+1"}},
			Accepted: []model.Finding{{RuleID: "LL-002", Severity: model.Low, Note: "Accepted: lab"}},
		},
	}
	read := func(write func(*strings.Builder) error) [][]string {
		var b strings.Builder
		if err := write(&b); err != nil {
			t.Fatal(err)
		}
		rows, err := csv.NewReader(strings.NewReader(b.String())).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}
	devices := read(func(b *strings.Builder) error { return DevicesCSV(b, d) })
	if len(devices) != 3 || devices[1][1] != `Pi, "kitchen" ` || devices[1][2] != `'=HYPERLINK("http://evil","x")` ||
		devices[1][9] != "22/ssh 6379/redis?" || devices[2][5] != "absent" || devices[2][1] != "' @SUM(A1)" {
		t.Errorf("devices %q", devices)
	}
	findings := read(func(b *strings.Builder) error { return FindingsCSV(b, d) })
	if len(findings) != 3 || findings[1][7] != "'+1" || findings[1][2] != "open" || findings[2][2] != "accepted" {
		t.Errorf("findings %q", findings)
	}
}
