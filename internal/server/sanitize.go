package server

import (
	"regexp"
	"strings"
	"unicode"

	"github.com/6kCraze/lanlord/internal/model"
)

const (
	maxLabel    = 64
	maxHostname = 253 // longest legal DNS name
	maxBanner   = 256
	maxText     = 256
)

// terminalEscape matches CSI sequences (colours, cursor movement), OSC
// sequences (window titles, clipboard writes) and two-byte escapes. Removing
// only the ESC byte would leave visible junk such as "[31m" behind.
var terminalEscape = regexp.MustCompile(
	`(?:\x1b\[|\x{9b})[0-?]*[ -/]*[@-~]` +
		`|(?:\x1b\]|\x{9d})[^\x07\x1b\x{9c}]*(?:\x07|\x1b\\|\x{9c})?` +
		`|\x1b[ -/]*[0-~]`)

// cleanText makes untrusted text safe to show: valid UTF-8, one line, no
// escapes or invisible characters, at most maxBytes long. Dropping everything
// that is not printable also removes the bidirectional overrides used to make
// a name display as something else.
func cleanText(s string, maxBytes int) string {
	s = strings.ToValidUTF8(s, "")
	s = terminalEscape.ReplaceAllString(s, "")
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case !unicode.IsPrint(r):
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) > maxBytes {
		// Cutting at a byte offset can split a character; drop the fragment.
		s = strings.TrimSpace(strings.ToValidUTF8(s[:maxBytes], ""))
	}
	return s
}

// cleanHost returns a sanitized copy. The scanner already cleans what it
// reads, but this is where network data enters the database and the browser,
// so the server does not rely on every Scanner implementation getting it right.
func cleanHost(h model.Host) model.Host {
	h.Hostname = cleanText(h.Hostname, maxHostname)
	h.Vendor = cleanText(h.Vendor, maxText)
	services := make([]model.Service, len(h.Services))
	for i, svc := range h.Services {
		svc.Name = cleanText(svc.Name, maxText)
		svc.Product = cleanText(svc.Product, maxText)
		svc.Version = cleanText(svc.Version, maxText)
		svc.Banner = cleanText(svc.Banner, maxBanner)
		services[i] = svc
	}
	h.Services = services
	return h
}

func cleanScan(s *model.Scan) *model.Scan {
	out := *s
	out.Hosts = make([]model.Host, len(s.Hosts))
	for i, h := range s.Hosts {
		out.Hosts[i] = cleanHost(h)
	}
	return &out
}
