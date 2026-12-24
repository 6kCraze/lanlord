package cli

import (
	"fmt"
	"strings"
	"time"

	"github.com/6kCraze/lanlord/internal/model"
)

const (
	barWidth  = 24
	clearLine = "\r\x1b[K"
)

// progress shows a running scan on stderr: a redrawn status line on a
// terminal, a few plain lines in a log file or pipe.
type progress struct {
	s     *screen
	phase string
}

func (p *progress) event(e model.Event) {
	if !p.s.tty {
		p.plain(e)
		return
	}
	switch e.Type {
	case model.EventHostDone:
		if e.Host != nil {
			fmt.Fprint(p.s.w, clearLine+p.hostLine(*e.Host)+"\n")
		}
	case model.EventStarted, model.EventProgress:
		p.draw(e)
	case model.EventFinished, model.EventFailed:
		p.clear()
	}
}

// clear removes the status line so that whatever prints next starts clean.
func (p *progress) clear() {
	if p.s.tty {
		fmt.Fprint(p.s.w, clearLine)
	}
}

func (p *progress) plain(e model.Event) {
	if e.Phase == "" || e.Phase == p.phase {
		return
	}
	p.phase = e.Phase
	fmt.Fprintf(p.s.w, "%s...\n", phaseName(e.Phase))
}

func (p *progress) draw(e model.Event) {
	filled := 0
	if e.Total > 0 {
		filled = min(barWidth, barWidth*max(0, e.Done)/e.Total)
	}
	label := fmt.Sprintf("  %-20s ", phaseName(e.Phase))
	count := fmt.Sprintf(" %d/%d", e.Done, e.Total)
	// A line that wraps cannot be erased with a carriage return.
	if len(label)+barWidth+len(count) >= p.s.width {
		fmt.Fprint(p.s.w, clearLine+truncate(strings.TrimSpace(label)+count, p.s.width-1))
		return
	}
	fmt.Fprint(p.s.w, clearLine+label+
		p.s.paint(accent, strings.Repeat("━", filled))+
		p.s.paint(dim, strings.Repeat("─", barWidth-filled))+count)
}

func (p *progress) hostLine(h model.Host) string {
	text := fmt.Sprintf("%-15s  %-20s  %s", h.IP, truncate(hostName(h, ""), 20), openPorts(h))
	return "  " + p.s.paint(green, "+") + " " + truncate(text, max(1, p.s.width-5))
}

func phaseName(phase string) string {
	switch phase {
	case "discovery":
		return "Looking for devices"
	case "services":
		return "Checking services"
	default:
		return "Scanning"
	}
}

func elapsed(s *model.Scan) string {
	return s.FinishedAt.Sub(s.StartedAt).Round(100 * time.Millisecond).String()
}
