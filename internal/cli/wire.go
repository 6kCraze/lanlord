package cli

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"github.com/6kCraze/lanlord/internal/checks"
	"github.com/6kCraze/lanlord/internal/demo"
	"github.com/6kCraze/lanlord/internal/model"
	"github.com/6kCraze/lanlord/internal/report"
	"github.com/6kCraze/lanlord/internal/scanner"
	"github.com/6kCraze/lanlord/internal/server"
	"github.com/6kCraze/lanlord/internal/store"
)

const demoTarget = demo.Target

func realDeps() deps {
	return deps{
		scanner:      func() model.Scanner { return scanner.New() },
		open:         func(path string) (inventory, error) { return openStore(path) },
		localNetwork: scanner.LocalNetwork,
		target:       normalizeTarget,
		parsePorts:   scanner.ParsePorts,
		evaluate:     checks.Evaluate,
		loadPolicy:   loadPolicy,
		notify:       notifyDesktop,
		writeCSV: func(devices, findings io.Writer, r results) error {
			return errors.Join(report.DevicesCSV(devices, reportData(r)), report.FindingsCSV(findings, reportData(r)))
		},
		writeJSON:   func(w io.Writer, r results) error { return report.JSON(w, reportData(r)) },
		writeHTML:   func(w io.Writer, r results) error { return report.HTML(w, reportData(r)) },
		serve:       serveReal,
		demoServe:   serveDemo,
		demoScanner: demo.NewScanner,
		demoOpen:    func(ctx context.Context) (inventory, error) { return openDemo(ctx) },
		openBrowser: openBrowser,
	}
}

// openStore exists so that a failure yields a nil interface rather than an
// interface holding a nil *store.Store.
func openStore(path string) (inventory, error) {
	st, err := store.Open(path)
	if err != nil {
		return nil, err
	}
	return st, nil
}

// normalizeTarget gives one network one spelling. Scans are compared per
// target, so 192.168.1.7/24 and 192.168.1.0/24 must not count as different.
func normalizeTarget(target string, allowPublic bool) (string, error) {
	p, err := scanner.ValidateTarget(target, allowPublic)
	if err != nil {
		return "", err
	}
	if p.IsSingleIP() {
		return p.Addr().String(), nil
	}
	return p.Masked().String(), nil
}

func reportData(r results) report.Data {
	return report.Data{Scan: r.scan, Grade: r.grade, Devices: r.devices, Changes: r.changes, GeneratedAt: time.Now().UTC()}
}

func serveReal(ctx context.Context, cfg serveConfig) error {
	evaluate, err := loadPolicy(cfg.policy)
	if err != nil {
		return err
	}
	st, err := store.Open(cfg.db)
	if err != nil {
		return err
	}
	defer st.Close()
	return runServer(ctx, server.Config{Addr: cfg.addr, Store: st, Scanner: scanner.New(), Evaluate: evaluate, DefaultTarget: cfg.target, Version: Version})
}

func serveDemo(ctx context.Context, cfg serveConfig) error {
	st, err := openDemo(ctx)
	if err != nil {
		return err
	}
	defer st.Close()
	return runServer(ctx, server.Config{Addr: cfg.addr, Store: st.Store, Scanner: demo.NewScanner(), DefaultTarget: demo.Target, Demo: true, Version: Version})
}

func runServer(ctx context.Context, cfg server.Config) error {
	srv, err := server.New(cfg)
	if err != nil {
		return err
	}
	return srv.ListenAndServe(ctx)
}

// demoStore is a seeded database in a temporary folder that Close deletes, so
// the demo can never mix with the user's real inventory.
type demoStore struct {
	*store.Store
	dir string
}

func openDemo(ctx context.Context) (*demoStore, error) {
	dir, err := os.MkdirTemp("", "lanlord-demo-")
	if err != nil {
		return nil, err
	}
	st, err := store.Open(filepath.Join(dir, "demo.db"))
	if err != nil {
		return nil, errors.Join(err, os.RemoveAll(dir))
	}
	d := &demoStore{Store: st, dir: dir}
	if err := demo.Seed(ctx, st); err != nil {
		return nil, errors.Join(err, d.Close())
	}
	return d, nil
}

func (d *demoStore) Close() error {
	return errors.Join(d.Store.Close(), os.RemoveAll(d.dir))
}

func openBrowser(url string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait() // reap the child; its result does not matter
	return nil
}
