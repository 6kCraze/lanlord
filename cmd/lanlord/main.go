// Command lanlord keeps an inventory of the devices on your own network.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/6kCraze/lanlord/internal/cli"
)

// version is set at build time: go build -ldflags "-X main.version=1.0.0".
var version = "dev"

func main() {
	cli.Version = version
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	// Restore default handling after the first signal, so a second Ctrl+C
	// always kills the program even if cleanup hangs.
	context.AfterFunc(ctx, stop)
	os.Exit(cli.Run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}
