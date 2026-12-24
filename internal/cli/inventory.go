package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strconv"

	"github.com/6kCraze/lanlord/internal/model"
)

// openExisting returns nil when no database exists yet. Listing nothing should
// not create files as a side effect.
func (a *app) openExisting(flagValue string) (inventory, error) {
	path, err := databasePath(flagValue)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		if flagValue != "" {
			return nil, fmt.Errorf("no database at %s", path)
		}
		return nil, nil
	}
	return a.open(path)
}

func (a *app) devices(ctx context.Context, args []string) error {
	fs := a.flags("devices")
	asJSON := fs.Bool("json", false, "print JSON")
	path := fs.String("db", "", "database `file` to use")
	if _, err := a.parse(fs, args, 0); err != nil {
		return err
	}
	db, err := a.openExisting(*path)
	if err != nil {
		return err
	}
	devices := []model.Device{}
	if db != nil {
		defer db.Close()
		if devices, err = db.ListDevices(ctx); err != nil {
			return fmt.Errorf("list devices: %w", err)
		}
	}
	if *asJSON {
		return printJSON(a.stdout, devices)
	}
	if len(devices) == 0 {
		return a.nothingYet()
	}
	s := newScreen(a.stdout, a.noColor)
	_, err = io.WriteString(a.stdout, heading(s, "Devices", plural(len(devices), "device")+" seen so far")+deviceTable(s, devices))
	return err
}

func (a *app) history(ctx context.Context, args []string) error {
	fs := a.flags("history")
	asJSON := fs.Bool("json", false, "print JSON")
	policy := fs.String("policy", "", policyUsage)
	limit := fs.Int("limit", 20, "show at most `n` scans")
	path := fs.String("db", "", "database `file` to use")
	if _, err := a.parse(fs, args, 0); err != nil {
		return err
	}
	if *limit < 1 {
		return usagef("--limit must be at least 1")
	}
	evaluate, err := a.loadPolicy(*policy)
	if err != nil {
		return err
	}
	db, err := a.openExisting(*path)
	if err != nil {
		return err
	}
	scans := []model.Scan{}
	if db != nil {
		defer db.Close()
		if scans, err = db.ListScans(ctx, *limit); err != nil {
			return fmt.Errorf("list scans: %w", err)
		}
	}
	if *asJSON {
		return printJSON(a.stdout, scans)
	}
	if len(scans) == 0 {
		return a.nothingYet()
	}
	s := newScreen(a.stdout, a.noColor)
	t := table{head: []string{"STARTED", "TARGET", "DEVICES", "GRADE", "TOOK", "ID"}}
	for i := range scans {
		scan := &scans[i]
		g := evaluate(scan)
		t.add(cell{stamp(scan.StartedAt), ""}, cell{clean(scan.Target), accent},
			cell{strconv.Itoa(len(scan.Hosts)), ""}, cell{fmt.Sprintf("%s %d", g.Letter, g.Score), gradeStyle(g.Letter)},
			cell{elapsed(scan), ""}, cell{clean(scan.ID), dim})
	}
	_, err = io.WriteString(a.stdout, heading(s, "Scans", "newest first")+t.print(s))
	return err
}

func (a *app) nothingYet() error {
	_, err := fmt.Fprintln(a.stdout, "No scans yet. Run \"lanlord scan\" first, or \"lanlord demo\" to look around.")
	return err
}

func printJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
