// Package demo provides a fictional home network, so Lanlord can be tried and
// shown to others without scanning anything or exposing a real network.
package demo

import (
	"fmt"
	"time"

	"github.com/6kCraze/lanlord/internal/model"
)

// Target is the only network the demo knows about.
const Target = "192.168.50.0/24"

// ports is what the demo claims to have probed.
var ports = []int{
	21, 22, 23, 53, 80, 139, 443, 445, 554, 631, 1883, 3389,
	5000, 5900, 8008, 8009, 8080, 8443, 9100, 32400,
}

// The last octet identifies each device throughout this package.
const (
	router     = 1
	nas        = 10
	printer    = 20
	camera     = 21
	laptop     = 30
	desktop    = 31
	console    = 35
	phoneMaya  = 40
	phoneTheo  = 41
	tablet     = 42
	tv         = 50
	thermostat = 60
	lightHub   = 61
	stranger   = 77
)

func svc(port int, name, product, version, banner string) model.Service {
	return model.Service{
		Port: port, Protocol: "tcp", State: model.StateOpen,
		Name: name, Product: product, Version: version, Banner: banner,
		TLS: name == "https",
	}
}

// guessed is a service that said nothing, named only after its port number.
func guessed(port int, name string) model.Service {
	s := svc(port, name, "", "", "")
	s.Guessed = true
	return s
}

// host builds a device. Every MAC starts with 02, the locally administered
// range, so none can belong to a real manufacturer's product. RandomMAC is set
// by hand for the same reason: deriving it from the address would mark the
// whole network as randomized, which no real home looks like.
func host(octet int, name, vendor string, latency float64, services ...model.Service) model.Host {
	if services == nil {
		services = []model.Service{}
	}
	return model.Host{
		IP:        fmt.Sprintf("192.168.50.%d", octet),
		MAC:       fmt.Sprintf("02:4c:4c:00:00:%02x", octet),
		Vendor:    vendor,
		Hostname:  name,
		LatencyMS: latency,
		Services:  services,
	}
}

// currentHosts is the network as a live demo scan finds it, sorted by IP.
// It returns fresh values each time so callers may modify them.
func currentHosts() []model.Host {
	hosts := []model.Host{
		host(router, "gateway.home", "Fernhill Networks", 1.2,
			svc(53, "dns", "", "", ""),
			svc(80, "http", "FernOS admin", "3.1", "HTTP/1.1 200 OK Server: FernOS/3.1"),
			svc(443, "https", "FernOS admin", "3.1", "")),
		host(nas, "attic-nas", "Boxwood Storage", 2.4,
			svc(22, "ssh", "OpenSSH", "9.6", "SSH-2.0-OpenSSH_9.6"),
			guessed(139, "netbios"),
			svc(445, "smb", "", "", ""),
			svc(5000, "http", "BoxStation", "7.2", "HTTP/1.1 200 OK Server: BoxStation")),
		host(printer, "hallway-printer", "Papyrus Devices", 8.9,
			svc(80, "http", "Papyrus Web Panel", "", "HTTP/1.1 200 OK Server: Papyrus"),
			svc(631, "ipp", "", "", ""),
			guessed(9100, "jetdirect")),
		host(camera, "porch-camera", "Peephole Labs", 14.6,
			svc(23, "telnet", "BusyBox telnetd", "", "porch-camera login:"),
			svc(80, "http", "", "", "HTTP/1.1 401 Unauthorized"),
			svc(554, "rtsp", "", "", "RTSP/1.0 200 OK")),
		host(33, "maya-laptop", "Quillon Computers", 4.1),
		host(desktop, "study-desktop", "Quillon Computers", 1.9,
			svc(3389, "rdp", "", "", "")),
		host(console, "game-console", "Pixelforge", 5.3),
		host(phoneMaya, "mayas-phone", "", 22.7),
		host(phoneTheo, "theos-phone", "", 31.4),
		host(tablet, "kitchen-tablet", "Slatewise", 18.2),
		host(tv, "living-room-tv", "Lumen Displays", 6.6,
			svc(8008, "http", "", "", "HTTP/1.1 404 Not Found"),
			svc(8009, "unknown", "", "", "")),
		host(thermostat, "thermostat", "Emberly Home", 27.5),
		host(lightHub, "light-hub", "Emberly Home", 9.8,
			svc(80, "http", "", "", "HTTP/1.1 200 OK Server: emberly-hub")),
		host(stranger, "", "", 48.3,
			svc(8080, "http", "", "", "HTTP/1.0 200 OK")),
	}
	for i := range hosts {
		switch hosts[i].Hostname {
		case "gateway.home":
			hosts[i].Gateway = true
		case "maya-laptop":
			// Moved from .30 to .33 during the week; the MAC stays the same.
			hosts[i].MAC = macOf(laptop)
		case "mayas-phone", "theos-phone", "":
			hosts[i].RandomMAC = true
		}
	}
	sortHosts(hosts)
	return hosts
}

func macOf(octet int) string { return fmt.Sprintf("02:4c:4c:00:00:%02x", octet) }

// past describes one earlier scan as edits that take the *next* scan back in
// time. Working backwards from the present keeps a single source of truth: the
// last seeded scan always leads into the live one.
type past struct {
	ago  time.Duration
	undo func([]model.Host) []model.Host
}

const day = 24 * time.Hour

var timeline = []past{
	// The live scan then reports: console returned, desktop opened RDP.
	{20 * time.Hour, func(h []model.Host) []model.Host {
		h = remove(h, console)
		dropPort(h, desktop, 3389)
		return h
	}},
	// Then: console left, NAS SSH was updated, laptop moved address.
	{2 * day, func(h []model.Host) []model.Host {
		h = append(h, host(console, "game-console", "Pixelforge", 5.6))
		at(h, nas).Services[0] = svc(22, "ssh", "OpenSSH", "9.2", "SSH-2.0-OpenSSH_9.2")
		at(h, laptop).IP = "192.168.50.30"
		return h
	}},
	// Then: the stranger joined.
	{3 * day, func(h []model.Host) []model.Host { return remove(h, stranger) }},
	// Then: tablet returned, camera opened telnet.
	{4*day + 3*time.Hour, func(h []model.Host) []model.Host {
		dropPort(h, camera, 23)
		return remove(h, tablet)
	}},
	// Then: tablet left, printer closed FTP. This is the baseline.
	{6 * day, func(h []model.Host) []model.Host {
		h = append(h, host(tablet, "kitchen-tablet", "Slatewise", 17.5))
		p := at(h, printer)
		p.Services = append([]model.Service{svc(21, "ftp", "", "", "220 Papyrus FTP ready")}, p.Services...)
		return h
	}},
}
