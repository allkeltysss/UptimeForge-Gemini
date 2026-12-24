//go:build !windows

package checks

import (
	"context"
	"math/rand/v2"
	"net"
	"time"
)

// openPing readies echoes to ip: ping sends the one numbered seq and waits
// for its reply.
func openPing(ctx context.Context, ip net.IP) (ping func(seq int) (time.Duration, error), done func(), err error) {
	conn, privileged, err := listenICMP(ip)
	if err != nil {
		return nil, nil, err
	}
	stop := closeOnDone(ctx, conn)
	id := rand.IntN(0xffff) // the kernel replaces it on an unprivileged socket
	return func(seq int) (time.Duration, error) { return pingOnce(ctx, conn, ip, id, seq, privileged) },
		func() { stop(); conn.Close() }, nil
}
