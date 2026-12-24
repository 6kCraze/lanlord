package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/6kCraze/lanlord/internal/model"
)

// results is everything known after one scan.
type results struct {
	scan    *model.Scan
	grade   model.Grade
	devices []model.Device
	changes []model.Change
	saved   bool
}

func (a *app) scan(ctx context.Context, args []string) error {
	fs := a.flags("scan")
	var f scanFlags
	f.register(fs)
	asJSON := fs.Bool("json", false, "print JSON to stdout, progress to stderr")
	noSave := fs.Bool("no-save", false, "do not store the result or compare with earlier scans")
	reportPath := fs.String("report", "", "also write an HTML report to `file`")
	csvDir := fs.String("csv", "", "also write devices.csv and findings.csv to `folder`")
	positional, err := a.parse(fs, args, 1)
	if err != nil {
		return err
	}
	if *csvDir != "" {
		if info, err := os.Stat(*csvDir); err != nil || !info.IsDir() {
			return usagef("--csv: folder %q does not exist", *csvDir)
		}
	}
	// Learn about a mistyped directory now, not after a long scan.
	if *reportPath != "" {
		if info, err := os.Stat(filepath.Dir(*reportPath)); err != nil || !info.IsDir() {
			return usagef("--report: folder %q does not exist", filepath.Dir(*reportPath))
		}
	}
	opts, err := a.options(fs, f, positional)
	if err != nil {
		return err
	}

	var db inventory
	if !*noSave {
		if db, err = a.openAt(f.db); err != nil {
			return err
		}
		defer db.Close()
	}
	fmt.Fprintln(a.stderr, permission)
	res, err := a.runScan(ctx, a.scanner(), opts, db)
	if err != nil {
		return err
	}
	if *reportPath != "" {
		if err := a.saveReport(*reportPath, res); err != nil {
			return err
		}
		fmt.Fprintf(a.stderr, "Report written to %s\n", *reportPath)
	}
	if *csvDir != "" {
		if err := a.saveCSV(*csvDir, res); err != nil {
			return err
		}
		fmt.Fprintf(a.stderr, "devices.csv and findings.csv written to %s\n", *csvDir)
	}
	if *asJSON {
		return a.writeJSON(a.stdout, res)
	}
	return a.summary(res)
}

// runScan scans with live progress on stderr, then stores and grades the
// result. A nil db skips storage.
func (a *app) runScan(ctx context.Context, sc model.Scanner, opts model.ScanOptions, db inventory) (results, error) {
	p := &progress{s: newScreen(a.stderr, a.noColor)}
	fmt.Fprintf(a.stderr, "Scanning %s\n", opts.Target)
	scan, err := sc.Scan(ctx, opts, p.event)
	p.clear()
	if err != nil {
		return results{}, fmt.Errorf("scan %s: %w", opts.Target, err)
	}
	res := results{scan: scan, grade: a.evaluate(scan)}
	if db == nil {
		return res, nil
	}
	if res.changes, err = db.SaveScan(ctx, scan); err != nil {
		return results{}, fmt.Errorf("save scan: %w", err)
	}
	if res.devices, err = db.ListDevices(ctx); err != nil {
		return results{}, fmt.Errorf("load devices: %w", err)
	}
	res.saved = true
	return res, nil
}

func (a *app) saveCSV(dir string, res results) error {
	devices, err := createPrivate(filepath.Join(dir, "devices.csv"))
	if err != nil {
		return fmt.Errorf("create CSV: %w", err)
	}
	findings, err := createPrivate(filepath.Join(dir, "findings.csv"))
	if err != nil {
		return errors.Join(fmt.Errorf("create CSV: %w", err), devices.Close())
	}
	return errors.Join(a.writeCSV(devices, findings, res), devices.Close(), findings.Close())
}

// createPrivate makes files only the user can read: they list a network's weak
// points.
func createPrivate(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
}

func (a *app) saveReport(path string, res results) error {
	f, err := createPrivate(path)
	if err != nil {
		return fmt.Errorf("create report: %w", err)
	}
	if err := errors.Join(a.writeHTML(f, res), f.Close()); err != nil {
		return fmt.Errorf("write report: %w", err)
	}
	return nil
}

func (a *app) summary(res results) error {
	s := newScreen(a.stdout, a.noColor)
	labels := map[string]string{}
	for _, d := range res.devices {
		labels[d.ID] = d.Label
	}
	names := map[string]string{}
	for _, h := range res.scan.Hosts {
		names[h.DeviceID()] = hostName(h, labels[h.DeviceID()])
	}

	out := heading(s, "Devices", fmt.Sprintf("%s on %s in %s",
		plural(len(res.scan.Hosts), "device"), clean(res.scan.Target), elapsed(res.scan)))
	if len(res.scan.Hosts) == 0 {
		out += "  Nothing answered. Check that you are connected to this network.\n"
	} else {
		out += hostTable(s, res.scan.Hosts, labels)
	}
	out += heading(s, "Grade", "") + gradePanel(s, res.grade)
	if len(res.grade.Findings) > 0 {
		out += heading(s, "Fix first", "") + findingList(s, res.grade.Findings, names)
	}
	if res.saved {
		out += heading(s, "Changes since last scan", "")
		for _, c := range res.changes {
			out += changeLine(s, c)
		}
		if len(res.changes) == 0 {
			out += s.paint(dim, "  None. The first scan of a network sets the baseline.") + "\n"
		}
	}
	_, err := io.WriteString(a.stdout, out+"\n")
	return err
}

const minInterval = time.Minute

func (a *app) watch(ctx context.Context, args []string) error {
	fs := a.flags("watch")
	var f scanFlags
	f.register(fs)
	notify := fs.Bool("notify", false, "show a desktop notification for new devices and risky ports")
	interval := fs.Duration("interval", 5*time.Minute, "`time` between scans, at least 1m")
	positional, err := a.parse(fs, args, 1)
	if err != nil {
		return err
	}
	if *interval < minInterval {
		return usagef("--interval must be at least 1m")
	}
	opts, err := a.options(fs, f, positional)
	if err != nil {
		return err
	}
	db, err := a.openAt(f.db)
	if err != nil {
		return err
	}
	defer db.Close()

	fmt.Fprintln(a.stderr, permission)
	fmt.Fprintf(a.stderr, "Watching %s every %s. Press Ctrl+C to stop.\n", opts.Target, *interval)
	s := newScreen(a.stdout, a.noColor)
	sc := a.scanner()
	// A ticker drops ticks nobody is waiting for, so a scan slower than the
	// interval delays the next one instead of piling up.
	tick := time.NewTicker(*interval)
	defer tick.Stop()
	for {
		if err := a.watchOnce(ctx, s, sc, opts, db, *notify); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			// Wi-Fi drops and laptops sleep; a long-running watch must
			// outlive both.
			fmt.Fprintf(a.stderr, "%s  %s; trying again in %s\n", stamp(time.Now()), clean(err.Error()), *interval)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

func (a *app) watchOnce(ctx context.Context, s *screen, sc model.Scanner, opts model.ScanOptions, db inventory, notify bool) error {
	scan, err := sc.Scan(ctx, opts, nil)
	if err != nil {
		return fmt.Errorf("scan failed: %w", err)
	}
	changes, err := db.SaveScan(ctx, scan)
	if err != nil {
		return fmt.Errorf("save failed: %w", err)
	}
	if len(changes) == 0 {
		return nil
	}
	out := s.paint(bold, stamp(scan.FinishedAt)) + "\n"
	for _, c := range changes {
		out += changeLine(s, c)
	}
	if _, err = io.WriteString(s.w, out); err != nil || !notify {
		return err
	}
	for _, n := range alertsFor(changes, a.evaluate(scan)) {
		// The change is already printed and stored, so this is not fatal.
		if err := a.notify(ctx, n); err != nil {
			fmt.Fprintf(a.stderr, "Could not show a notification: %s\n", clean(err.Error()))
			break
		}
	}
	return nil
}
