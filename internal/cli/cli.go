// Package cli implements the lanlord command.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/6kCraze/lanlord/internal/model"
)

// Version is shown by "lanlord version" and set by main at start-up.
var Version = "dev"

// Exit codes. 130 is the shell convention for a program ended by Ctrl+C.
const (
	exitOK          = 0
	exitError       = 1
	exitUsage       = 2
	exitInterrupted = 130
)

// inventory is the part of store.Store the commands need.
type inventory interface {
	SaveScan(ctx context.Context, scan *model.Scan) ([]model.Change, error)
	ListScans(ctx context.Context, limit int) ([]model.Scan, error)
	ListDevices(ctx context.Context) ([]model.Device, error)
	Close() error
}

// deps are the parts of the program that touch the network, disk or browser.
// Tests replace them; wire.go supplies the real ones.
type deps struct {
	scanner      func() model.Scanner
	open         func(path string) (inventory, error)
	localNetwork func() (string, error)
	target       func(target string, allowPublic bool) (string, error) // validates and normalizes
	parsePorts   func(string) ([]int, error)
	evaluate     func(*model.Scan) model.Grade
	loadPolicy   func(path string) (func(*model.Scan) model.Grade, error)
	notify       func(context.Context, alert) error
	writeJSON    func(io.Writer, results) error
	writeHTML    func(io.Writer, results) error
	writeCSV     func(devices, findings io.Writer, r results) error
	serve        func(ctx context.Context, cfg serveConfig) error
	demoServe    func(ctx context.Context, cfg serveConfig) error
	demoScanner  func() model.Scanner
	demoOpen     func(ctx context.Context) (inventory, error) // temporary, seeded
	openBrowser  func(url string) error
}

type app struct {
	deps
	stdout, stderr io.Writer
	noColor        bool
}

// usageError marks mistakes in the command line, which exit with code 2.
type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

func usagef(format string, args ...any) error { return usageError{fmt.Sprintf(format, args...)} }

// Run executes one command and returns the process exit code.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	a := &app{deps: realDeps(), stdout: stdout, stderr: stderr}
	return a.run(ctx, args)
}

func (a *app) run(ctx context.Context, args []string) int {
	for len(args) > 0 && (args[0] == "--no-color" || args[0] == "-no-color") {
		a.noColor = true
		args = args[1:]
	}
	if len(args) == 0 {
		args = []string{"help"}
	}
	err := a.dispatch(ctx, args[0], args[1:])

	var usage usageError
	switch {
	case err == nil || errors.Is(err, flag.ErrHelp):
		return exitOK
	case errors.As(err, &usage):
		fmt.Fprintf(a.stderr, "lanlord: %s\nRun \"lanlord help\" for usage.\n", clean(usage.msg))
		return exitUsage
	// Whatever error an interrupted command reports, the cause was Ctrl+C.
	case ctx.Err() != nil:
		fmt.Fprintln(a.stderr, "Stopped.")
		return exitInterrupted
	default:
		fmt.Fprintf(a.stderr, "lanlord: %s\n", clean(err.Error()))
		return exitError
	}
}

func (a *app) dispatch(ctx context.Context, command string, args []string) error {
	switch command {
	case "scan":
		return a.scan(ctx, args)
	case "watch":
		return a.watch(ctx, args)
	case "serve":
		return a.serveCommand(ctx, args)
	case "demo":
		return a.demo(ctx, args)
	case "devices":
		return a.devices(ctx, args)
	case "history":
		return a.history(ctx, args)
	case "rules":
		return a.rules(ctx, args)
	case "version", "--version", "-version":
		if _, err := a.parse(a.flags("version"), args, 0); err != nil {
			return err
		}
		_, err := fmt.Fprintf(a.stdout, "lanlord %s\n", Version)
		return err
	case "help", "--help", "-help", "-h":
		if _, err := a.parse(a.flags("help"), args, 0); err != nil {
			return err
		}
		return a.help()
	default:
		return usagef("unknown command %q", command)
	}
}

func (a *app) flags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard) // parse reports errors itself, in one style
	fs.BoolVar(&a.noColor, "no-color", a.noColor, "disable colour")
	return fs
}

// parse accepts flags before and after positional arguments. The flag package
// stops at the first positional one, which would silently ignore the flag in
// "lanlord scan 192.168.1.0/24 --json".
func (a *app) parse(fs *flag.FlagSet, args []string, maxPositional int) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				a.flagHelp(fs)
				return nil, err
			}
			return nil, usageError{err.Error()}
		}
		if fs.NArg() == 0 {
			return positional, nil
		}
		if len(positional) == maxPositional {
			return nil, usagef("unexpected argument %q", fs.Arg(0))
		}
		positional = append(positional, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func (a *app) flagHelp(fs *flag.FlagSet) {
	fmt.Fprintf(a.stdout, "Flags for lanlord %s:\n\n", fs.Name())
	fs.VisitAll(func(f *flag.Flag) {
		kind, usage := flag.UnquoteUsage(f)
		fmt.Fprintf(a.stdout, "  --%-22s %s\n", strings.TrimSpace(f.Name+" "+kind), usage)
	})
}

func (a *app) help() error {
	s := newScreen(a.stdout, a.noColor)
	t := table{head: []string{"COMMAND", "WHAT IT DOES"}}
	for _, c := range [][2]string{
		{"scan [target]", "Scan once (default: your local network)"},
		{"watch [target]", "Scan repeatedly and print only what changed"},
		{"serve", "Open the dashboard on this computer"},
		{"demo", "Dashboard with a fictional network; --cli for the terminal"},
		{"devices", "List every device seen so far"},
		{"history", "List past scans"},
		{"rules", "List the security checks and their IDs"},
		{"version", "Print the version"},
	} {
		t.add(cell{c[0], accent}, cell{c[1], ""})
	}
	_, err := fmt.Fprint(a.stdout, banner(s, Version)+"\n"+t.print(s)+
		"\n  Run \"lanlord <command> --help\" for its flags.\n  "+permission+"\n")
	return err
}

const policyUsage = "policy `file` of accepted risks (default: policy.json in the data folder)"

const permission = "Only scan networks you own or have permission to test."

// databasePath returns the --db value or the default location.
func databasePath(flagValue string) (string, error) {
	if flagValue != "" {
		return flagValue, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("find data directory (use --db to choose one): %w", err)
	}
	return filepath.Join(dir, "lanlord", "lanlord.db"), nil
}

func (a *app) openAt(flagValue string) (inventory, error) {
	path, err := databasePath(flagValue)
	if err != nil {
		return nil, err
	}
	return a.open(path)
}

// scanFlags are shared by scan and watch.
type scanFlags struct {
	ports       string
	rate        int
	timeout     time.Duration
	allowPublic bool
	db          string
	policy      string
}

func (f *scanFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&f.ports, "ports", "", "`list` of ports, such as 22,80,8000-8100")
	fs.IntVar(&f.rate, "rate", 0, "maximum connection attempts per second (`n`)")
	fs.DurationVar(&f.timeout, "timeout", 0, "wait per connection, such as 800ms (`time`)")
	fs.BoolVar(&f.allowPublic, "allow-public", false, "permit targets outside private ranges")
	fs.StringVar(&f.db, "db", "", "database `file` to use")
	fs.StringVar(&f.policy, "policy", "", policyUsage)
}

// options validates everything before any packet is sent.
func (a *app) options(fs *flag.FlagSet, f scanFlags, positional []string) (model.ScanOptions, error) {
	opts := model.ScanOptions{RatePerSec: f.rate, Timeout: f.timeout, AllowPublic: f.allowPublic}
	given := map[string]bool{}
	fs.Visit(func(fl *flag.Flag) { given[fl.Name] = true })
	if given["rate"] && f.rate <= 0 {
		return opts, usagef("--rate must be greater than 0")
	}
	if given["timeout"] && f.timeout <= 0 {
		return opts, usagef("--timeout must be greater than 0")
	}
	if given["ports"] {
		ports, err := a.parsePorts(f.ports)
		if err != nil {
			return opts, usagef("--ports: %v", err)
		}
		opts.Ports = ports
	}
	target := ""
	if len(positional) > 0 {
		target = positional[0]
	} else {
		local, err := a.localNetwork()
		if err != nil {
			return opts, fmt.Errorf("find your local network (give a target instead, such as 192.168.1.0/24): %w", err)
		}
		target = local
	}
	target, err := a.target(target, f.allowPublic)
	if err != nil {
		return opts, usageError{err.Error()}
	}
	opts.Target = target
	if a.evaluate, err = a.loadPolicy(f.policy); err != nil {
		return opts, err
	}
	return opts, nil
}
