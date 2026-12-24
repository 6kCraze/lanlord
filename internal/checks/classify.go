package checks

import (
	"slices"
	"strings"

	"github.com/6kCraze/lanlord/internal/model"
)

// kind is what a service is, as far as the rules care.
type kind string

const (
	kindOther         kind = "" // recognized, but no rule is about it
	kindUnidentified  kind = "unidentified"
	kindTelnet        kind = "telnet"
	kindFTP           kind = "ftp"
	kindSMB           kind = "smb"
	kindRDP           kind = "rdp"
	kindVNC           kind = "vnc"
	kindMySQL         kind = "mysql"
	kindPostgres      kind = "postgresql"
	kindMongo         kind = "mongodb"
	kindRedis         kind = "redis"
	kindElasticsearch kind = "elasticsearch"
	kindDocker        kind = "docker"
	kindWeb           kind = "web"
	kindSSH           kind = "ssh"
	kindUPnP          kind = "upnp"
	kindMQTT          kind = "mqtt"
	kindPrinter       kind = "printer"
	kindRServices     kind = "rservices"
)

// kindByName maps detected service names, including common aliases.
var kindByName = map[string]kind{
	"telnet": kindTelnet,
	"ftp":    kindFTP,
	"smb":    kindSMB, "microsoft-ds": kindSMB, "netbios-ssn": kindSMB, "netbios": kindSMB, "samba": kindSMB,
	"rdp": kindRDP, "ms-wbt-server": kindRDP,
	"vnc": kindVNC, "rfb": kindVNC,
	"mysql": kindMySQL, "mariadb": kindMySQL,
	"postgresql": kindPostgres, "postgres": kindPostgres,
	"mongodb": kindMongo, "mongo": kindMongo,
	"redis":         kindRedis,
	"elasticsearch": kindElasticsearch,
	"docker":        kindDocker, "docker-api": kindDocker,
	"http": kindWeb, "https": kindWeb, "http-alt": kindWeb, "https-alt": kindWeb, "http-proxy": kindWeb,
	"ssh":  kindSSH,
	"upnp": kindUPnP, "ssdp": kindUPnP,
	"mqtt": kindMQTT, "mqtts": kindMQTT,
	"ipp": kindPrinter, "ipps": kindPrinter, "jetdirect": kindPrinter, "printer": kindPrinter, "lpd": kindPrinter, "pdl-datastream": kindPrinter,
	"rlogin": kindRServices, "rsh": kindRServices, "rexec": kindRServices,
}

// kindByPort is consulted only when the service name says nothing useful.
var kindByPort = map[int]kind{
	21: kindFTP, 22: kindSSH, 23: kindTelnet,
	80: kindWeb, 443: kindWeb, 8080: kindWeb, 8443: kindWeb,
	139: kindSMB, 445: kindSMB,
	512: kindRServices, 513: kindRServices, 514: kindRServices,
	515: kindPrinter, 631: kindPrinter, 9100: kindPrinter,
	1883: kindMQTT, 8883: kindMQTT,
	1900: kindUPnP, 2869: kindUPnP,
	2375: kindDocker, 2376: kindDocker,
	3306: kindMySQL, 5432: kindPostgres, 6379: kindRedis,
	9200: kindElasticsearch, 27017: kindMongo,
	3389: kindRDP, 5900: kindVNC, 5901: kindVNC,
}

// httpBased lists products that speak HTTP. A probe that reports "http" on
// their usual port has not contradicted the port, so the port may refine it.
var httpBased = []kind{kindDocker, kindElasticsearch, kindUPnP}

// tlsPorts always carry TLS when they carry their registered service.
var tlsPorts = []int{443, 2376, 8443, 8883}

// observed is a service with exactly one kind. Giving each service a single
// kind is what prevents two rules reporting the same cause.
type observed struct {
	model.Service
	kind kind
	// confirmed is false when only the port number suggested the kind.
	confirmed bool
}

func classify(s model.Service) observed {
	o := identify(s)
	// A guessed name came from the port number, so it proves no more than
	// the port does.
	o.confirmed = o.confirmed && !s.Guessed
	return o
}

func identify(s model.Service) observed {
	name := strings.ToLower(strings.TrimSpace(s.Name))
	switch name {
	case "", "unknown", "tls", "ssl", "tcpwrapped":
		if k, ok := kindByPort[s.Port]; ok {
			return observed{s, k, false}
		}
		return observed{s, kindUnidentified, false}
	}

	k := kindByName[name]
	if k != kindWeb {
		return observed{s, k, true}
	}

	about := strings.ToLower(s.Product + " " + s.Banner)
	switch {
	case strings.Contains(about, "upnp/"):
		return observed{s, kindUPnP, true}
	case strings.Contains(about, "elasticsearch"):
		return observed{s, kindElasticsearch, true}
	case strings.Contains(about, "docker/"):
		return observed{s, kindDocker, true}
	case s.Port == 631: // IPP is HTTP on a port registered for printing
		return observed{s, kindPrinter, true}
	}
	if byPort := kindByPort[s.Port]; slices.Contains(httpBased, byPort) {
		return observed{s, byPort, false}
	}
	return observed{s, kindWeb, true}
}

// encrypted reports whether the service is protected by TLS, or probably is.
func (o observed) encrypted() bool {
	if o.TLS {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(o.Name)) {
	case "https", "https-alt", "mqtts", "ipps", "tls", "ssl":
		return true
	}
	return !o.confirmed && slices.Contains(tlsPorts, o.Port)
}
