//go:build linux

package utils

import (
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// tcpFastOpenQlen is the backlog for TCP_FASTOPEN (number of TFO requests)
	tcpFastOpenQlen = 5
	// tcpNotSentLowat limits unsent kernel buffer to prevent bufferbloat
	tcpNotSentLowat = 131072 // 128 KB
)

// ApplyConnOptions applies production TCP socket options to an accepted or
// dialed connection. Sets TCP_NODELAY (disable Nagle), KeepAlive, TCP_QUICKACK
// (immediate ACKs), TCP_NOTSENT_LOWAT (bufferbloat prevention), and BBR
// congestion control.
//
// Proven by: Minio, Xray-core, 9seconds/mtg in production.
func ApplyConnOptions(conn net.Conn) {
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}
	rawConn, err := tc.SyscallConn()
	if err != nil {
		return
	}
	_ = rawConn.Control(func(fd uintptr) {
		// Disable Nagle's algorithm — send immediately
		syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, unix.TCP_NODELAY, 1)
		// Enable TCP_QUICKACK — send ACKs immediately instead of delaying
		syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, unix.TCP_QUICKACK, 1)
		// Limit unsent kernel buffer — prevents bufferbloat and memory blowup
		// on slow clients (proven by 9seconds/mtg)
		unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, tcpNotSentLowat)
		// Try BBR congestion control (fails silently if tcp_bbr module not loaded)
		unix.SetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION, "bbr")
	})
	// Standard keepalive via Go API (cross-platform)
	_ = tc.SetKeepAlive(true)
	_ = tc.SetKeepAlivePeriod(30 * time.Second)
}

// RearmQuickAck re-arms TCP_QUICKACK on a connection. On Linux, QUICKACK
// resets to delayed ACK after each segment — must be re-armed after every Read.
// No-op on non-TCP or non-Linux.
func RearmQuickAck(conn net.Conn) {
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}
	rawConn, err := tc.SyscallConn()
	if err != nil {
		return
	}
	_ = rawConn.Control(func(fd uintptr) {
		syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, unix.TCP_QUICKACK, 1)
	})
}

// ListenControl is a net.ListenConfig.Control function that enables
// TCP_FASTOPEN on the listener socket, allowing data in the SYN packet
// (saves 1 RTT per new connection).
//
// Usage:
//
//	lc := net.ListenConfig{Control: utils.ListenControl}
func ListenControl(network, address string, c syscall.RawConn) error {
	var opErr error
	err := c.Control(func(fd uintptr) {
		opErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, unix.TCP_FASTOPEN, tcpFastOpenQlen)
	})
	if err != nil {
		return err
	}
	return opErr
}
