//go:build !darwin && !linux

package scanner

import (
	"context"
	"fmt"
	"net/netip"
	"runtime"
)

func systemNeighbors(context.Context) (map[netip.Addr]neighbor, error) {
	return nil, fmt.Errorf("reading the ARP table is not supported on %s", runtime.GOOS)
}
