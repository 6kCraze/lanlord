package cli

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"slices"
	"time"

	"github.com/6kCraze/lanlord/internal/model"
)

// maxAlerts keeps a big change, such as a power cut, from flooding the screen.
const maxAlerts = 3

type alert struct{ title, body string }

// alertsFor picks the changes worth interrupting somebody for: a device never
// seen before, and a newly opened port that a rule rates medium or worse.
func alertsFor(changes []model.Change, g model.Grade) []alert {
	var alerts []alert
	for _, c := range changes {
		switch c.Kind {
		case model.DeviceJoined:
			alerts = append(alerts, alert{"New device on your network", clean(c.Summary)})
		case model.PortOpened:
			i := slices.IndexFunc(g.Findings, func(f model.Finding) bool {
				return f.IP == c.IP && f.Port == c.Port &&
					(f.Severity == model.Medium || f.Severity == model.High || f.Severity == model.Critical)
			})
			if i >= 0 {
				alerts = append(alerts, alert{"Risky port opened", clean(c.IP + ": " + g.Findings[i].Title)})
			}
		}
	}
	if extra := len(alerts) - maxAlerts; extra > 0 {
		alerts = append(alerts[:maxAlerts], alert{"More network changes", fmt.Sprintf("%d more. See the terminal for the full list.", extra)})
	}
	return alerts
}

// notifyDesktop shows a system notification. The text can contain a hostname
// chosen by a stranger, so it is passed as an argument and never becomes part
// of a script.
func notifyDesktop(ctx context.Context, n alert) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	switch runtime.GOOS {
	case "darwin":
		return exec.CommandContext(ctx, "/usr/bin/osascript",
			"-e", "on run argv",
			"-e", "display notification (item 2 of argv) with title \"Lanlord\" subtitle (item 1 of argv)",
			"-e", "end run", "--", n.title, n.body).Run()
	case "linux":
		return exec.CommandContext(ctx, "notify-send", "--app-name=Lanlord", "--", n.title, n.body).Run()
	}
	return errors.New("notifications are not supported on " + runtime.GOOS)
}
