package cli

import (
	"cmp"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/6kCraze/lanlord/internal/model"
)

const (
	tagline     = "Know who lives on your network."
	topFindings = 5
	wordmark    = `
  _             _            _
 | |   __ _ _ _| |___ _ _ __| |
 | |__/ _` + "`" + ` | ' \ / _ \ '_/ _` + "`" + ` |
 |____\__,_|_||_|_\___/_| \__,_|
`
)

func banner(s *screen, version string) string {
	return s.paint(accent, wordmark) + "\n  " + tagline + s.paint(dim, "  "+version) + "\n"
}

func heading(s *screen, title, note string) string {
	out := "\n" + s.paint(bold, title)
	if note != "" {
		out += s.paint(dim, "  "+note)
	}
	return out + "\n"
}

// hostName prefers the user's label over what the device calls itself.
func hostName(h model.Host, label string) string {
	return cmp.Or(clean(label), clean(h.Hostname), "(no name)")
}

func openPorts(h model.Host) string {
	if len(h.Services) == 0 {
		return "no open ports"
	}
	parts := make([]string, len(h.Services))
	for i, s := range h.Services {
		parts[i] = strconv.Itoa(s.Port)
		if name := clean(s.Name); name != "" && name != "unknown" {
			parts[i] += "/" + name
			if s.Guessed {
				parts[i] += "?"
			}
		}
	}
	return strings.Join(parts, " ")
}

// guessLegend explains the question mark, but only where one was printed.
func guessLegend(s *screen, hosts []model.Host) string {
	for _, h := range hosts {
		for _, svc := range h.Services {
			if svc.Guessed {
				return s.paint(dim, "  ? = guessed from the port number") + "\n"
			}
		}
	}
	return ""
}

func vendorCell(h model.Host) cell {
	switch {
	case h.Vendor != "":
		return cell{clean(h.Vendor), ""}
	case h.RandomMAC:
		return cell{"randomized MAC", dim}
	default:
		return cell{"unknown", dim}
	}
}

func hostTable(s *screen, hosts []model.Host, labels map[string]string) string {
	t := table{head: []string{"IP", "NAME", "VENDOR", "OPEN PORTS"}}
	for _, h := range hosts {
		name := hostName(h, labels[h.DeviceID()])
		if h.Gateway {
			name += " (gateway)"
		}
		ports := cell{openPorts(h), ""}
		if len(h.Services) == 0 {
			ports.style = dim
		}
		t.add(cell{clean(h.IP), accent}, cell{name, bold}, vendorCell(h), ports)
	}
	return t.print(s) + guessLegend(s, hosts)
}

// gradePanel draws the letter in a box with the score and reasons beside it.
func gradePanel(s *screen, g model.Grade) string {
	style := gradeStyle(g.Letter)
	barLength := 30
	if s.width > 0 {
		barLength = min(barLength, max(0, s.width-32)) // 32: box, gaps and score text
	}
	filled := barLength * min(100, max(0, g.Score)) / 100
	side := []string{
		s.paint(bold, fmt.Sprintf("Score %d/100", g.Score)) + "  " +
			s.paint(style, strings.Repeat("█", filled)) + s.paint(dim, strings.Repeat("░", barLength-filled)),
		severityCounts(s, g.Counts),
	}
	for _, reason := range g.Reasons {
		width := 0
		if s.width > 0 {
			width = max(20, s.width-14)
		}
		for _, line := range wrap(clean(reason), width) {
			side = append(side, s.paint(dim, line))
		}
	}
	box := []string{"┌───────┐", "│       │", "│   " + pad(clean(g.Letter), 1) + "   │", "│       │", "└───────┘"}

	var b strings.Builder
	for i := range max(len(box), len(side)) {
		left, right := strings.Repeat(" ", 9), ""
		if i < len(box) {
			left = s.paint(style, box[i])
		}
		if i < len(side) {
			right = side[i]
		}
		b.WriteString(strings.TrimRight("  "+left+"   "+right, " ") + "\n")
	}
	return b.String()
}

func severityCounts(s *screen, counts map[model.Severity]int) string {
	var parts []string
	for _, sev := range []model.Severity{model.Critical, model.High, model.Medium, model.Low, model.Info} {
		if n := counts[sev]; n > 0 {
			parts = append(parts, s.paint(s.severity(sev), fmt.Sprintf("%d %s", n, sev)))
		}
	}
	if len(parts) == 0 {
		return "No findings"
	}
	return strings.Join(parts, "  ")
}

func findingList(s *screen, findings []model.Finding, names map[string]string) string {
	var b strings.Builder
	for _, f := range findings[:min(topFindings, len(findings))] {
		where := clean(f.IP)
		if f.Port > 0 {
			where += ":" + strconv.Itoa(f.Port)
		}
		if name := names[f.DeviceID]; name != "" {
			where += " " + name
		}
		tag := pad(strings.ToUpper(string(f.Severity)), 8)
		title := clean(f.Title)
		width := 0
		if s.width > 0 {
			width = max(20, s.width-12)
			title = truncate(title, width)
			where = truncate(where, width)
		}
		fmt.Fprintf(&b, "  %s  %s\n", s.paint(s.severity(f.Severity), tag), s.paint(bold, title))
		fmt.Fprintf(&b, "%12s%s\n", "", s.paint(accent, where))
		for _, line := range wrap("Fix: "+clean(f.Fix), width) {
			fmt.Fprintf(&b, "%12s%s\n", "", s.paint(dim, line))
		}
	}
	if more := len(findings) - topFindings; more > 0 {
		fmt.Fprintf(&b, "  %s\n", s.paint(dim, fmt.Sprintf("...and %d more. See them all with --report file.html or lanlord serve.", more)))
	}
	return b.String()
}

func changeLine(s *screen, c model.Change) string {
	mark, style := "~", yellow
	switch c.Kind {
	case model.DeviceJoined, model.DeviceReturned, model.PortOpened:
		mark, style = "+", green
	case model.DeviceLeft, model.PortClosed:
		mark, style = "-", red
	}
	width := 0
	if s.width > 0 {
		width = max(20, s.width-4)
	}
	return "  " + s.paint(style, mark) + " " + strings.Join(wrap(clean(c.Summary), width), "\n    ") + "\n"
}

func deviceTable(s *screen, devices []model.Device) string {
	t := table{head: []string{"STATUS", "IP", "NAME", "VENDOR", "TRUST", "LAST SEEN", "OPEN PORTS"}}
	hosts := make([]model.Host, len(devices))
	for i, d := range devices {
		hosts[i] = d.Host
		status, trust := cell{"offline", dim}, cell{"review", yellow}
		if d.Online {
			status = cell{"online", green}
		}
		if d.Trusted {
			trust = cell{"trusted", green}
		}
		t.add(status, cell{clean(d.Host.IP), accent}, cell{hostName(d.Host, d.Label), bold}, vendorCell(d.Host),
			trust, cell{stamp(d.LastSeen), ""}, cell{openPorts(d.Host), ""})
	}
	return t.print(s) + guessLegend(s, hosts)
}

func stamp(t time.Time) string { return t.Local().Format("2006-01-02 15:04") }

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}
