package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/6kCraze/lanlord/internal/model"
)

type serveConfig struct {
	addr   string
	db     string // unused by the demo
	target string // default target offered by the dashboard
	policy string
}

type serveFlags struct {
	port         int
	open, noOpen bool
}

func (f *serveFlags) register(fs *flag.FlagSet) {
	fs.IntVar(&f.port, "port", 7777, "`port` on 127.0.0.1")
	fs.BoolVar(&f.open, "open", false, "open the dashboard in your browser")
	fs.BoolVar(&f.noOpen, "no-open", false, "do not open a browser")
}

func (a *app) serveCommand(ctx context.Context, args []string) error {
	fs := a.flags("serve")
	var f serveFlags
	f.register(fs)
	db := fs.String("db", "", "database `file` to use")
	policy := fs.String("policy", "", policyUsage)
	if _, err := a.parse(fs, args, 0); err != nil {
		return err
	}
	path, err := databasePath(*db)
	if err != nil {
		return err
	}
	// Past scans are still worth viewing while offline.
	target, err := a.localNetwork()
	if err != nil {
		fmt.Fprintln(a.stderr, "No local network found; enter a target in the dashboard to scan.")
	}
	return a.listen(ctx, f, serveConfig{db: path, target: target, policy: *policy}, a.serve)
}

func (a *app) demo(ctx context.Context, args []string) error {
	fs := a.flags("demo")
	var f serveFlags
	f.register(fs)
	inTerminal := fs.Bool("cli", false, "show a scan in the terminal instead")
	if _, err := a.parse(fs, args, 0); err != nil {
		return err
	}
	if !*inTerminal {
		fmt.Fprintln(a.stderr, "Demo mode: every device is fictional and nothing is scanned.")
		return a.listen(ctx, f, serveConfig{}, a.demoServe)
	}
	db, err := a.demoOpen(ctx)
	if err != nil {
		return err
	}
	defer db.Close()
	s := newScreen(a.stdout, a.noColor)
	if _, err := io.WriteString(a.stdout, banner(s, Version)+
		s.paint(dim, "  Demo: every device below is fictional and nothing is scanned.")+"\n\n"); err != nil {
		return err
	}
	res, err := a.runScan(ctx, a.demoScanner(), model.ScanOptions{Target: demoTarget}, db)
	if err != nil {
		return err
	}
	return a.summary(res)
}

// listen runs a dashboard until ctx ends. The address is not configurable
// beyond its port: the dashboard has no login, so it must stay on loopback.
func (a *app) listen(ctx context.Context, f serveFlags, cfg serveConfig, serve func(context.Context, serveConfig) error) error {
	if f.port < 1 || f.port > 65535 {
		return usagef("--port must be between 1 and 65535")
	}
	if f.open && f.noOpen {
		return usagef("use either --open or --no-open, not both")
	}
	cfg.addr = net.JoinHostPort("127.0.0.1", strconv.Itoa(f.port))
	url := "http://" + cfg.addr

	ready, cancel := context.WithCancel(ctx)
	defer cancel() // stops the wait if the server fails to start
	// Without a terminal there is probably nobody at the screen.
	open := f.open || (!f.noOpen && newScreen(a.stdout, true).tty)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if !waitReady(ready, url) {
			return
		}
		fmt.Fprintf(a.stderr, "Dashboard: %s  (Ctrl+C to stop)\n", url)
		if open {
			if err := a.openBrowser(url); err != nil {
				fmt.Fprintf(a.stderr, "Could not open a browser; visit the address above.\n")
			}
		}
	}()

	err := serve(ctx, cfg)
	cancel()
	<-done // the goroutine writes to stderr, so do not outlive it
	if err == nil {
		err = ctx.Err()
	}
	return err
}

// waitReady polls the status endpoint. Checking for a Lanlord answer, rather
// than for an open port, avoids sending the user to some other program that
// already holds the port.
func waitReady(ctx context.Context, url string) bool {
	client := &http.Client{Timeout: time.Second}
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-tick.C:
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url+"/api/status", nil)
		if err != nil {
			return false
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		var status struct {
			Version *string `json:"version"`
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&status)
		resp.Body.Close()
		if err == nil && status.Version != nil {
			return true
		}
	}
}
