package diff

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/6kCraze/lanlord/internal/model"
)

const (
	macA = "aa:00:00:00:00:01"
	macB = "aa:00:00:00:00:02"
)

var finished = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func host(ip, mac string, services ...model.Service) model.Host {
	return model.Host{IP: ip, MAC: mac, Services: services}
}

func svc(port int, name, product, version string) model.Service {
	return model.Service{Port: port, Protocol: "tcp", State: model.StateOpen, Name: name, Product: product, Version: version}
}

func scan(ports []int, hosts ...model.Host) *model.Scan {
	return &model.Scan{ID: "cur", Target: "10.0.0.0/24", FinishedAt: finished, Ports: ports, Hosts: hosts}
}

// brief renders a change compactly so expected results read at a glance.
func brief(c model.Change) string {
	return fmt.Sprintf("%s %s %s %d [%s>%s]", c.Kind, c.DeviceID, c.IP, c.Port, c.Before, c.After)
}

func TestCompare(t *testing.T) {
	ports := []int{22, 80}
	ssh := svc(22, "ssh", "OpenSSH", "9.5")
	web := svc(80, "http", "", "")

	tests := []struct {
		name      string
		prev, cur *model.Scan
		known     []string
		want      []string
	}{
		{name: "baseline", cur: scan(ports, host("10.0.0.1", macA, ssh))},
		{name: "identical", prev: scan(ports, host("10.0.0.1", macA, ssh)), cur: scan(ports, host("10.0.0.1", macA, ssh))},
		{
			name: "new device gives one change, not one per port",
			prev: scan(ports), cur: scan(ports, host("10.0.0.1", macA, ssh, web)),
			want: []string{"device_joined mac:" + macA + " 10.0.0.1 0 [>]"},
		},
		{
			name: "known device returns",
			prev: scan(ports), cur: scan(ports, host("10.0.0.1", macA, ssh)), known: []string{"mac:" + macA},
			want: []string{"device_returned mac:" + macA + " 10.0.0.1 0 [>]"},
		},
		{
			name: "device leaves without port noise",
			prev: scan(ports, host("10.0.0.1", macA, ssh)), cur: scan(ports),
			want: []string{"device_left mac:" + macA + " 10.0.0.1 0 [>]"},
		},
		{
			name: "ports open and close",
			prev: scan(ports, host("10.0.0.1", macA, ssh)), cur: scan(ports, host("10.0.0.1", macA, web)),
			want: []string{
				"port_opened mac:" + macA + " 10.0.0.1 80 [>http]",
				"port_closed mac:" + macA + " 10.0.0.1 22 [ssh OpenSSH 9.5>]",
			},
		},
		{
			name: "port probed only in the new scan",
			prev: scan([]int{22}, host("10.0.0.1", macA, ssh)), cur: scan(ports, host("10.0.0.1", macA, ssh, web)),
		},
		{
			name: "port probed only in the old scan",
			prev: scan(ports, host("10.0.0.1", macA, ssh, web)), cur: scan([]int{22}, host("10.0.0.1", macA, ssh)),
		},
		{
			name: "version change",
			prev: scan(ports, host("10.0.0.1", macA, ssh)), cur: scan(ports, host("10.0.0.1", macA, svc(22, "ssh", "OpenSSH", "9.6"))),
			want: []string{"service_changed mac:" + macA + " 10.0.0.1 22 [ssh OpenSSH 9.5>ssh OpenSSH 9.6]"},
		},
		{
			name: "product change",
			prev: scan(ports, host("10.0.0.1", macA, ssh)), cur: scan(ports, host("10.0.0.1", macA, svc(22, "ssh", "Dropbear", ""))),
			want: []string{"service_changed mac:" + macA + " 10.0.0.1 22 [ssh OpenSSH 9.5>ssh Dropbear]"},
		},
		{
			name: "name change",
			prev: scan(ports, host("10.0.0.1", macA, web)), cur: scan(ports, host("10.0.0.1", macA, svc(80, "https", "", ""))),
			want: []string{"service_changed mac:" + macA + " 10.0.0.1 80 [http>https]"},
		},
		{
			name: "lost detail is not a change",
			prev: scan(ports, host("10.0.0.1", macA, ssh)), cur: scan(ports, host("10.0.0.1", macA, svc(22, "unknown", "", ""))),
		},
		{
			name: "address change",
			prev: scan(ports, host("10.0.0.1", macA)), cur: scan(ports, host("10.0.0.7", macA)),
			want: []string{"ip_changed mac:" + macA + " 10.0.0.7 0 [10.0.0.1>10.0.0.7]"},
		},
		{
			name: "MAC learned, port still compared under the MAC",
			prev: scan(ports, host("10.0.0.1", "")), cur: scan(ports, host("10.0.0.1", macA, web)),
			want: []string{"port_opened mac:" + macA + " 10.0.0.1 80 [>http]"},
		},
		{
			name: "MAC lost, port still compared under the MAC",
			prev: scan(ports, host("10.0.0.1", macA)), cur: scan(ports, host("10.0.0.1", "", web)),
			want: []string{"port_opened mac:" + macA + " 10.0.0.1 80 [>http]"},
		},
		{
			name: "different MAC at one address is a replacement",
			prev: scan(ports, host("10.0.0.1", macA)), cur: scan(ports, host("10.0.0.1", macB)),
			want: []string{
				"device_left mac:" + macA + " 10.0.0.1 0 [>]",
				"device_joined mac:" + macB + " 10.0.0.1 0 [>]",
			},
		},
		{
			name: "moved device beats an unidentified one at its old address",
			prev: scan(ports, host("10.0.0.1", macA)),
			cur:  scan(ports, host("10.0.0.1", ""), host("10.0.0.2", macA)),
			want: []string{
				"device_joined ip:10.0.0.1 10.0.0.1 0 [>]",
				"ip_changed mac:" + macA + " 10.0.0.2 0 [10.0.0.1>10.0.0.2]",
			},
		},
		{
			name: "two devices swap addresses",
			prev: scan(ports, host("10.0.0.1", macA), host("10.0.0.2", macB)),
			cur:  scan(ports, host("10.0.0.1", macB), host("10.0.0.2", macA)),
			want: []string{
				"ip_changed mac:" + macB + " 10.0.0.1 0 [10.0.0.2>10.0.0.1]",
				"ip_changed mac:" + macA + " 10.0.0.2 0 [10.0.0.1>10.0.0.2]",
			},
		},
		{
			name: "one MAC gaining a second address",
			prev: scan(ports, host("10.0.0.2", macA)), cur: scan(ports, host("10.0.0.1", macA), host("10.0.0.2", macA)),
		},
		{
			name: "one MAC losing a second address",
			prev: scan(ports, host("10.0.0.1", macA), host("10.0.0.2", macA)), cur: scan(ports, host("10.0.0.2", macA)),
		},
		{
			name: "addresses sort numerically",
			prev: scan(ports), cur: scan(ports, host("10.0.0.10", ""), host("10.0.0.9", "")),
			want: []string{"device_joined ip:10.0.0.9 10.0.0.9 0 [>]", "device_joined ip:10.0.0.10 10.0.0.10 0 [>]"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			known := map[string]bool{}
			for _, id := range tt.known {
				known[id] = true
			}
			changes := Compare(tt.prev, tt.cur, known)
			var got []string
			for _, c := range changes {
				got = append(got, brief(c))
				if c.ScanID != "cur" || !c.At.Equal(finished) || !strings.HasSuffix(c.Summary, ".") {
					t.Errorf("incomplete change: %+v", c)
				}
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("got  %q\nwant %q", got, tt.want)
			}
		})
	}
}

func TestUnconfirmedServiceNames(t *testing.T) {
	guess := func(name, product, version string) model.Service {
		s := svc(80, name, product, version)
		s.Guessed = true
		return s
	}
	tests := []struct {
		name     string
		old, now model.Service
		want     string // "before>after", empty for no change
	}{
		{"guess then confirmed", guess("http", "", ""), svc(80, "ssh", "", ""), ""},
		{"confirmed then guess", svc(80, "ssh", "", ""), guess("http", "", ""), ""},
		{"both guessed", guess("http", "", ""), guess("http-alt", "", ""), ""},
		{"unknown then confirmed", svc(80, "unknown", "", ""), svc(80, "ssh", "", ""), ""},
		{"confirmed then unknown", svc(80, "ssh", "", ""), svc(80, "unknown", "", ""), ""},
		{"both confirmed", svc(80, "http", "", ""), svc(80, "ssh", "", ""), "http>ssh"},
		{"product still counts", guess("http", "nginx", ""), guess("http", "Apache", ""), "http nginx>http Apache"},
		{"version still counts, confirmed name kept", svc(80, "ssh", "X", "1"), guess("http", "X", "2"), "ssh X 1>ssh X 2"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ports := []int{80}
			got := ""
			for _, c := range Compare(scan(ports, host("10.0.0.1", macA, tt.old)), scan(ports, host("10.0.0.1", macA, tt.now)), nil) {
				got += c.Before + ">" + c.After
			}
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestCompareIsDeterministic(t *testing.T) {
	var ports []int
	var services []model.Service
	for p := 1; p <= 50; p++ {
		ports = append(ports, p)
		services = append(services, svc(p, "x", "", ""))
	}
	prev, cur := scan(ports, host("10.0.0.1", macA)), scan(ports, host("10.0.0.1", macA, services...))
	first := Compare(prev, cur, nil)
	if len(first) != 50 {
		t.Fatalf("got %d changes, want 50", len(first))
	}
	for range 20 {
		if !reflect.DeepEqual(first, Compare(prev, cur, nil)) {
			t.Fatal("order differs between runs")
		}
	}
}

func TestSummaries(t *testing.T) {
	named := host("10.0.0.1", macA, svc(22, "ssh", "", ""))
	named.Hostname = "nas\x1b[31m\n"
	vendor := host("10.0.0.2", macB)
	vendor.Vendor = "Acme"
	got := Compare(scan(nil, vendor), scan(nil, named), nil)
	want := []string{
		"New device nas[31m (10.0.0.1) joined the network with 1 open port.",
		"Acme device (10.0.0.2) is no longer responding.",
	}
	for i := range want {
		if got[i].Summary != want[i] {
			t.Errorf("got %q, want %q", got[i].Summary, want[i])
		}
	}
}
