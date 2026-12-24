package checks

import (
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/6kCraze/lanlord/internal/model"
)

func svc(port int, name string) model.Service {
	return model.Service{Port: port, Protocol: "tcp", State: model.StateOpen, Name: name}
}

func withTLS(s model.Service) model.Service { s.TLS = true; return s }

func guessed(s model.Service) model.Service { s.Guessed = true; return s }

func withBanner(s model.Service, banner string) model.Service { s.Banner = banner; return s }

func host(n int, services ...model.Service) model.Host {
	return model.Host{IP: fmt.Sprintf("192.168.1.%d", n), Services: services}
}

func gateway(services ...model.Service) model.Host {
	h := host(1, services...)
	h.Gateway = true
	return h
}

func scan(hosts ...model.Host) *model.Scan { return &model.Scan{Hosts: hosts} }

func manyServices(n int) []model.Service {
	var out []model.Service
	for i := range n {
		out = append(out, svc(8100+i, "http"))
	}
	return out
}

// want is "RULE severity" for each expected finding, in order. Every case
// also proves that no other rule fired.
func TestRules(t *testing.T) {
	tests := []struct {
		name string
		host model.Host
		want []string
	}{
		{"001 telnet", host(5, svc(23, "telnet")), []string{"LL-001 high"}},
		{"001 telnet on odd port", host(5, svc(2323, "telnet")), []string{"LL-001 high"}},
		{"001 port only", host(5, svc(23, "unknown")), []string{"LL-001 medium"}},
		{"001 guessed name", host(5, guessed(svc(23, "telnet"))), []string{"LL-001 medium"}},
		{"001 one probed name confirms the finding", host(5, guessed(svc(23, "telnet")), svc(2323, "telnet")), []string{"LL-001 high"}},
		{"001 name overrides port", host(5, svc(23, "ssh")), []string{"LL-013 info"}},
		{"001 telnet over TLS", host(5, withTLS(svc(992, "telnet"))), nil},
		{"002 ftp", host(5, svc(21, "ftp")), []string{"LL-002 medium"}},
		{"002 ftp over TLS", host(5, withTLS(svc(990, "ftp"))), nil},
		{"003 smb on both ports is one finding", host(5, svc(139, "netbios-ssn"), svc(445, "smb")), []string{"LL-003 low"}},
		{"003 other name on 445", host(5, svc(445, "http")), nil},
		{"004 rdp", host(5, svc(3389, "rdp")), []string{"LL-004 medium"}},
		{"004 other name on 3389", host(5, svc(3389, "http")), nil},
		{"005 vnc", host(5, svc(5900, "vnc")), []string{"LL-005 medium"}},
		{"005 other name on 5900", host(5, svc(5900, "http")), nil},
		{"006 mysql", host(5, svc(3306, "mysql")), []string{"LL-006 medium"}},
		{"006 other name on 3306", host(5, svc(3306, "http")), nil},
		{"007 postgresql", host(5, svc(5432, "postgresql")), []string{"LL-007 medium"}},
		{"007 other name on 5432", host(5, svc(5432, "http")), nil},
		{"008 mongodb", host(5, svc(27017, "mongodb")), []string{"LL-008 high"}},
		{"008 other name on 27017", host(5, svc(27017, "http")), nil},
		{"009 redis", host(5, svc(6379, "redis")), []string{"LL-009 high"}},
		{"009 other name on 6379", host(5, svc(6379, "http")), nil},
		{"010 elasticsearch", host(5, svc(9200, "elasticsearch")), []string{"LL-010 high"}},
		{"010 http on 9200", host(5, svc(9200, "http")), []string{"LL-010 medium"}},
		{"010 http elsewhere", host(5, svc(9201, "http")), nil},
		{"011 docker", host(5, svc(2375, "docker")), []string{"LL-011 critical"}},
		{"011 docker seen in header", host(5, withBanner(svc(4000, "http"), "Server: Docker/27.0 (linux)")), []string{"LL-011 critical"}},
		{"011 http on 2375", host(5, svc(2375, "http")), []string{"LL-011 high"}},
		{"011 guessed docker", host(5, guessed(svc(2375, "docker"))), []string{"LL-011 high"}},
		{"011 docker with TLS", host(5, withTLS(svc(2376, "docker"))), nil},
		{"011 unnamed on TLS port", host(5, svc(2376, "unknown")), nil},
		{"012 router page", gateway(svc(80, "http"), svc(8080, "http")), []string{"LL-012 medium"}},
		{"012 router page over TLS", gateway(withTLS(svc(443, "http"))), nil},
		{"012 guessed http", gateway(guessed(svc(80, "http"))), []string{"LL-012 low"}},
		{"012 guessed https", gateway(guessed(svc(443, "https"))), nil},
		{"012 https by name", gateway(svc(443, "https")), nil},
		{"012 not the router", host(5, svc(80, "http")), nil},
		{"012 docker on router is one cause", gateway(svc(2375, "http")), []string{"LL-011 high"}},
		{"013 ssh on 2222", host(5, svc(2222, "ssh")), []string{"LL-013 info"}},
		{"013 ssh on 22", host(5, svc(22, "ssh")), nil},
		{"014 protocol 1", host(5, withBanner(svc(22, "ssh"), "SSH-1.5-old")), []string{"LL-014 high"}},
		{"014 protocol 1.99", host(5, withBanner(svc(22, "ssh"), "SSH-1.99-Cisco")), []string{"LL-014 medium"}},
		{"014 protocol 2", host(5, withBanner(svc(22, "ssh"), "SSH-2.0-OpenSSH_9.6")), nil},
		{"015 upnp", host(5, svc(49152, "upnp")), []string{"LL-015 low"}},
		{"015 upnp on router via header", gateway(withBanner(svc(5000, "http"), "Server: Linux UPnP/1.1 MiniUPnPd/2.3")), []string{"LL-015 medium"}},
		{"015 http on 5000", host(5, svc(5000, "http")), nil},
		{"016 mqtt", host(5, svc(1883, "mqtt")), []string{"LL-016 medium"}},
		{"016 mqtt with TLS", host(5, withTLS(svc(8883, "mqtt"))), nil},
		{"017 printer ports are one finding", host(5, svc(515, "lpd"), svc(631, "ipp"), svc(9100, "jetdirect")), []string{"LL-017 low"}},
		{"017 http on 9100 is not a printer", host(5, svc(9100, "http")), nil},
		{"018 unidentified", host(5, svc(4444, "unknown")), []string{"LL-018 info"}},
		{"018 identified but no rule", host(5, svc(53, "dns")), nil},
		{"019 many ports", host(5, manyServices(manyPorts)...), []string{"LL-019 low"}},
		{"019 just under", host(5, manyServices(manyPorts-1)...), nil},
		{"020 rlogin", host(5, svc(513, "rlogin")), []string{"LL-020 high"}},
		{"020 other name on 513", host(5, svc(513, "http")), nil},
		{"closed port ignored", host(5, model.Service{Port: 23, Name: "telnet", State: "closed"}), nil},
	}

	fired := map[string]bool{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			for _, f := range Evaluate(scan(tt.host)).Findings {
				got = append(got, f.RuleID+" "+string(f.Severity))
				fired[f.RuleID] = true
				if f.Evidence == "" || f.Why == "" || f.Fix == "" || f.References == nil || f.DeviceID == "" {
					t.Errorf("incomplete finding: %+v", f)
				}
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
	for _, r := range Rules() {
		if !fired[r.ID] {
			t.Errorf("%s has no positive test", r.ID)
		}
	}
}

func TestRuleMetadata(t *testing.T) {
	url := regexp.MustCompile(`^https://(attack\.mitre\.org/techniques/T\d{4}/(\d{3}/)?|www\.cisecurity\.org/controls/v8)$`)
	for i, r := range Rules() {
		if want := fmt.Sprintf("LL-%03d", i+1); r.ID != want {
			t.Errorf("rule %d has ID %s, want %s", i, r.ID, want)
		}
		if !slices.Contains(severities, r.Severity) {
			t.Errorf("%s has severity %q", r.ID, r.Severity)
		}
		for _, ref := range r.References {
			if !url.MatchString(ref.URL) {
				t.Errorf("%s has unexpected URL %s", r.ID, ref.URL)
			}
		}
	}
	Rules()[0].References[0].Title = "changed"
	if Rules()[0].References[0].Title == "changed" {
		t.Error("Rules exposes internal state")
	}
}

func TestEvidence(t *testing.T) {
	get := func(s model.Service) model.Finding { return Evaluate(scan(host(5, s))).Findings[0] }

	f := get(withBanner(svc(23, "telnet"), "login:\x1b[2J\u202e"))
	if want := `TCP port 23 is open and was identified as telnet, with the response "login:\x1b[2J\u202e".`; f.Evidence != want {
		t.Errorf("got  %s\nwant %s", f.Evidence, want)
	}
	for _, s := range []model.Service{svc(6379, "unknown"), guessed(svc(6379, "redis"))} {
		f = get(s)
		if f.Evidence != "TCP port 6379 is open; redis is assumed from the port number." || !strings.Contains(f.Title, "unconfirmed") {
			t.Errorf("port-only match is not labeled: %+v", f)
		}
	}
}

func TestEmpty(t *testing.T) {
	for _, s := range []*model.Scan{nil, {}, scan()} {
		g := Evaluate(s)
		if g.Letter != "-" || g.Score != 0 || g.Findings == nil || len(g.Reasons) != 1 || len(g.Counts) != 5 {
			t.Errorf("unexpected empty grade: %+v", g)
		}
	}
	if g := Evaluate(scan(host(5))); g.Letter != "A" || g.Score != 100 {
		t.Errorf("host without services: %+v", g)
	}
}

func TestScoring(t *testing.T) {
	repeat := func(n int, s model.Service) []model.Host {
		var out []model.Host
		for i := range n {
			out = append(out, host(10+i, s))
		}
		return out
	}
	tests := []struct {
		name   string
		hosts  []model.Host
		score  int
		letter string
	}{
		{"info is free", repeat(3, svc(2222, "ssh")), 100, "A"},
		{"one printer", repeat(1, svc(9100, "jetdirect")), 98, "A"},
		{"ten printers hit the rule cap", repeat(10, svc(9100, "jetdirect")), 96, "A"},
		{"two medium in one rule", repeat(2, svc(3389, "rdp")), 86, "B"},
		{"one high is held to C", repeat(1, svc(23, "telnet")), 79, "C"},
		{"many highs in one rule", repeat(9, svc(23, "telnet")), 60, "D"},
		{"one critical", repeat(1, svc(2375, "docker")), 60, "D"},
		{"never below zero", []model.Host{
			host(5, svc(2375, "docker"), svc(23, "telnet"), svc(513, "rlogin"), svc(6379, "redis"), svc(9200, "elasticsearch")),
		}, 0, "F"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := Evaluate(scan(tt.hosts...))
			if g.Score != tt.score || g.Letter != tt.letter {
				t.Errorf("got %d %s, want %d %s (%v)", g.Score, g.Letter, tt.score, tt.letter, g.Reasons)
			}
			if len(g.Reasons) == 0 {
				t.Error("no reasons given")
			}
		})
	}
}

func TestSeverityCeilings(t *testing.T) {
	for sev, want := range map[model.Severity]int{model.Critical: criticalCeiling, model.High: highCeiling} {
		// No rule matches this ID, so only the ceiling can lower the score.
		got, _ := score([]model.Finding{{RuleID: "none", Severity: sev}}, map[model.Severity]int{sev: 1})
		if got != want {
			t.Errorf("%s: got %d, want %d", sev, got, want)
		}
	}
}

func TestDeterministicAndPure(t *testing.T) {
	a := scan(gateway(svc(80, "http"), svc(23, "telnet")), host(9, svc(23, "telnet")), host(10, svc(23, "telnet"), svc(4444, "")))
	before, _ := json.Marshal(a)
	first := Evaluate(a)
	after, _ := json.Marshal(a)
	if string(before) != string(after) {
		t.Error("Evaluate changed its input")
	}

	b := scan(slices.Clone(a.Hosts)...)
	slices.Reverse(b.Hosts)
	for i := range b.Hosts {
		b.Hosts[i].Services = slices.Clone(b.Hosts[i].Services)
		slices.Reverse(b.Hosts[i].Services)
	}
	for range 20 {
		if got := Evaluate(b); !reflect.DeepEqual(got, first) {
			t.Fatalf("input order changed the result:\n%+v\n%+v", got, first)
		}
	}
	if first.Findings[1].IP != "192.168.1.9" || first.Findings[2].IP != "192.168.1.10" {
		t.Error("findings are not in numeric IP order")
	}
}
