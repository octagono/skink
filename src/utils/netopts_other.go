//go:build !linux

package utils

import (
	"net"
	"syscall"
	"time"
)

// ApplyConnOptions applies TCP socket options. On non-Linux, only sets
// TCP_NODELAY and KeepAlive (no TCP_QUICKACK, TCP_NOTSENT_LOWAT, or BBR).
func ApplyConnOptions(conn net.Conn) {
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}
	_ = tc.SetNoDelay(true)
	_ = tc.SetKeepAlive(true)
	_ = tc.SetKeepAlivePeriod(30 * time.Second)
}

// RearmQuickAck is a no-op on non-Linux (TCP_QUICKACK is Linux-specific).
func RearmQuickAck(conn net.Conn) {}

// ListenControl is a no-op on non-Linux (TCP_FASTOPEN is Linux-specific).
func ListenControl(network, address string, c syscall.RawConn) error { return nil }
