package scanner

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// probeKind says how much we may say to a port in order to identify it.
type probeKind int

const (
	probeUnknown probeKind = iota // listen, then try HTTP, then TLS
	probeListen                   // only read what the server volunteers
	probeHTTP                     // send GET /
	probeHTTPS                    // TLS handshake, then GET /
	probeTLS                      // TLS handshake, then listen
	probeAsk                      // send the one harmless request in questions
	probeNone                     // connect and hang up, exchange nothing
)

type portInfo struct {
	name  string
	probe probeKind
}

// portTable is both the fallback port-to-name table and the probing policy.
// Ports whose protocol is neither HTTP nor TLS are listen-only: sending them
// an unrelated request teaches us little and fills the device's logs.
var portTable = map[int]portInfo{
	21: {"ftp", probeListen}, 22: {"ssh", probeListen}, 23: {"telnet", probeListen},
	25: {"smtp", probeListen}, 53: {"dns", probeListen}, 79: {"finger", probeListen},
	80: {"http", probeHTTP}, 81: {"http", probeHTTP}, 88: {"kerberos", probeListen},
	110: {"pop3", probeListen}, 111: {"rpcbind", probeListen}, 119: {"nntp", probeListen},
	135: {"msrpc", probeListen}, 139: {"netbios-ssn", probeListen}, 143: {"imap", probeListen},
	179: {"bgp", probeListen}, 389: {"ldap", probeListen}, 443: {"https", probeHTTPS},
	445: {"smb", probeListen}, 465: {"smtps", probeTLS}, 502: {"modbus", probeListen},
	512: {"rexec", probeListen}, 513: {"rlogin", probeListen}, 514: {"rsh", probeListen},
	515: {"lpd", probeListen}, 548: {"afp", probeListen}, 554: {"rtsp", probeListen},
	587: {"submission", probeListen}, 631: {"ipp", probeHTTP}, 636: {"ldaps", probeTLS},
	853: {"dns-over-tls", probeTLS}, 873: {"rsync", probeListen}, 902: {"vmware-auth", probeListen},
	993: {"imaps", probeTLS}, 995: {"pop3s", probeTLS}, 1080: {"socks", probeListen},
	1194: {"openvpn", probeListen}, 1433: {"mssql", probeListen}, 1521: {"oracle", probeListen},
	1723: {"pptp", probeListen}, 1880: {"node-red", probeHTTP}, 1883: {"mqtt", probeAsk},
	1900: {"upnp", probeHTTP}, 2049: {"nfs", probeListen}, 2222: {"ssh", probeListen},
	2323: {"telnet", probeListen}, 2375: {"docker", probeHTTP}, 2376: {"docker-tls", probeTLS},
	3000: {"http", probeHTTP}, 3001: {"http", probeHTTP}, 3128: {"http-proxy", probeHTTP},
	3306: {"mysql", probeListen}, 3389: {"rdp", probeListen}, 3689: {"daap", probeHTTP},
	4443: {"https", probeHTTPS}, 5000: {"http", probeHTTP}, 5001: {"https", probeHTTPS},
	5060: {"sip", probeListen}, 5061: {"sips", probeTLS}, 5222: {"xmpp", probeListen},
	5432: {"postgresql", probeAsk}, 5555: {"adb", probeListen}, 5672: {"amqp", probeListen},
	5900: {"vnc", probeListen}, 5901: {"vnc", probeListen}, 5985: {"winrm", probeHTTP},
	5986: {"winrm", probeHTTPS}, 6379: {"redis", probeAsk}, 6443: {"kubernetes", probeHTTPS},
	7000: {"airplay", probeListen}, 7070: {"http", probeHTTP}, 7547: {"cwmp", probeHTTP},
	8000: {"http", probeHTTP}, 8006: {"https", probeHTTPS}, 8008: {"http", probeHTTP},
	8009: {"googlecast", probeTLS}, 8080: {"http", probeHTTP}, 8081: {"http", probeHTTP},
	8083: {"http", probeHTTP}, 8086: {"influxdb", probeHTTP}, 8088: {"http", probeHTTP},
	8089: {"http", probeHTTP}, 8096: {"http", probeHTTP}, 8123: {"http", probeHTTP},
	8200: {"http", probeHTTP}, 8291: {"winbox", probeListen}, 8443: {"https", probeHTTPS},
	8554: {"rtsp", probeListen}, 8834: {"https", probeHTTPS}, 8883: {"mqtts", probeTLS},
	8888: {"http", probeHTTP}, 9000: {"http", probeHTTP}, 9001: {"http", probeHTTP},
	9090: {"http", probeHTTP}, 9091: {"http", probeHTTP}, 9200: {"elasticsearch", probeHTTP},
	9443: {"https", probeHTTPS}, 10000: {"http", probeHTTP}, 11211: {"memcached", probeAsk},
	27017: {"mongodb", probeAsk}, 32400: {"plex", probeHTTP}, 32469: {"http", probeHTTP},
	49152: {"upnp", probeHTTP}, 62078: {"iphone-sync", probeListen},

	// Raw printing: whatever arrives here comes out on paper.
	9100: {"jetdirect", probeNone}, 9101: {"jetdirect", probeNone}, 9102: {"jetdirect", probeNone},
	9103: {"jetdirect", probeNone}, 6101: {"zebra-print", probeNone},

	// Industrial protocols: not scanned by default and never spoken to.
	102: {"s7comm", probeNone}, 20000: {"dnp3", probeNone}, 44818: {"ethernet-ip", probeNone},
}

// notDefault lists ports we can name but do not scan unless asked to.
var notDefault = map[int]bool{
	79: true, 102: true, 119: true, 179: true, 502: true, 1521: true, 5222: true,
	6101: true, 9101: true, 9102: true, 9103: true, 20000: true, 44818: true,
}

// DefaultPorts is the curated list of roughly 100 home and IT ports probed
// when the user does not choose any.
var DefaultPorts = func() []int {
	var ports []int
	for p := range portTable {
		if !notDefault[p] {
			ports = append(ports, p)
		}
	}
	slices.Sort(ports)
	return ports
}()

// discoveryPorts are chosen so that most device types either accept or refuse
// at least one: web interfaces, SSH, Windows file sharing, routers, iPhones.
var discoveryPorts = []int{80, 443, 22, 445, 53, 62078}

// ParsePorts reads a list such as "22,80,8000-8010". The result is sorted and
// has no duplicates. A blank string means DefaultPorts.
func ParsePorts(s string) ([]int, error) {
	if strings.TrimSpace(s) == "" {
		return slices.Clone(DefaultPorts), nil
	}
	var ports []int
	for part := range strings.SplitSeq(s, ",") {
		part = strings.TrimSpace(part)
		from, to, isRange := strings.Cut(part, "-")
		lo, err := parsePort(from)
		if err != nil {
			return nil, err
		}
		hi := lo
		if isRange {
			if hi, err = parsePort(to); err != nil {
				return nil, err
			}
			if hi < lo {
				return nil, fmt.Errorf("port range %q is backwards", part)
			}
		}
		for p := lo; p <= hi; p++ {
			ports = append(ports, p)
		}
	}
	return normalizePorts(ports)
}

func parsePort(s string) (int, error) {
	s = strings.TrimSpace(s)
	p, err := strconv.ParseUint(s, 10, 16)
	if err != nil || p == 0 {
		return 0, fmt.Errorf("invalid port %q: use numbers from 1 to 65535, for example 22,80,8000-8010", s)
	}
	return int(p), nil
}

// normalizePorts returns a sorted, de-duplicated copy.
func normalizePorts(ports []int) ([]int, error) {
	out := slices.Clone(ports)
	slices.Sort(out)
	out = slices.Compact(out)
	for _, p := range out {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid port %d: must be from 1 to 65535", p)
		}
	}
	return out, nil
}
