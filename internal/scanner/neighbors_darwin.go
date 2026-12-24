package scanner

import (
	"context"
	"net/netip"
)

func systemNeighbors(ctx context.Context) (map[netip.Addr]neighbor, error) {
	// Absolute path so a modified PATH cannot substitute another program.
	out, err := runCommand(ctx, "/usr/sbin/arp", "-anl")
	if err != nil {
		return nil, err
	}
	return parseDarwinARP(out), nil
}
