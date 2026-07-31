package proxy

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/octagono/skink/src/tunnel"
	"github.com/octagono/skink/src/utils"
	log "github.com/schollz/logger"
)

// SOCKS5Proxy accepts SOCKS5 connections on a public port, performs the
// no-auth handshake, and extracts the CONNECT target. The target is forwarded
// through the tunnel's control channel to the payload client, which dials the
// target from its network position and pipes bytes.
type SOCKS5Proxy struct {
	entry    *tunnel.TunnelEntry
	server   *tunnel.Server
	port     int
	listener net.Listener
	quit     chan struct{}
	wg       sync.WaitGroup
}

// NewSOCKS5Proxy creates a new SOCKS5 proxy that listens on port and forwards
// connections through the given tunnel entry.
func NewSOCKS5Proxy(server *tunnel.Server, port int, entry *tunnel.TunnelEntry) *SOCKS5Proxy {
	return &SOCKS5Proxy{
		server: server,
		port:   port,
		entry:  entry,
		quit:   make(chan struct{}),
	}
}

// Start begins accepting SOCKS5 connections.
func (p *SOCKS5Proxy) Start() error {
	addr := fmt.Sprintf(":%d", p.port)
	lc := net.ListenConfig{Control: utils.ListenControl}
	var err error
	p.listener, err = lc.Listen(context.Background(), "tcp", addr)
	if err != nil {
		return fmt.Errorf("socks5 proxy listen on %s: %w", addr, err)
	}
	log.Infof("SOCKS5 proxy listening on :%d for tunnel %s", p.port, p.entry.ID)
	p.wg.Add(1)
	go p.acceptLoop()
	return nil
}

// Stop gracefully shuts down the SOCKS5 proxy.
func (p *SOCKS5Proxy) Stop() {
	close(p.quit)
	if p.listener != nil {
		p.listener.Close()
	}
	p.wg.Wait()
}

func (p *SOCKS5Proxy) acceptLoop() {
	defer p.wg.Done()
	for {
		conn, err := p.listener.Accept()
		if err != nil {
			select {
			case <-p.quit:
				return
			default:
				log.Debugf("socks5 accept: %v", err)
				continue
			}
		}
		go p.handleConn(conn)
	}
}

func (p *SOCKS5Proxy) handleConn(conn net.Conn) {
	defer conn.Close()

	// SOCKS5 handshake deadline
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	// Read greeting
	var greeting [2]byte
	if _, err := io.ReadFull(conn, greeting[:]); err != nil {
		return
	}
	nMethods := int(greeting[1])
	if nMethods < 1 || nMethods > 255 {
		return
	}
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}

	// Reply: no authentication required
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	// Read SOCKS5 CONNECT request
	var header [4]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return
	}
	if header[0] != 0x05 || header[1] != 0x01 { // ver=5, cmd=CONNECT
		// Command not supported
		conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
		return
	}

	// Parse target address
	targetAddr, err := tunnel.ParseSOCKS5Addr(conn, header[3])
	if err != nil {
		conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
		return
	}

	// Clear deadline — let proxied bytes flow
	conn.SetDeadline(time.Time{})

	// Forward the connection through the tunnel to the payload.
	// RequestProxy sends ReqProxy with ClientAddr=targetAddr to the client,
	// which dials targetAddr from its network position.
	proxyConn, err := p.server.RequestProxy(p.entry.ID, targetAddr)
	if err != nil {
		log.Debugf("SOCKS5 RequestProxy %s: %v", targetAddr, err)
		conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
		return
	}
	defer proxyConn.Close()

	// Send success response to the operator's SOCKS5 client
	reply := []byte{0x05, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	if _, err := conn.Write(reply); err != nil {
		return
	}

	// Bridge: operator's SOCKS5 connection ↔ tunnel data stream
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		io.Copy(proxyConn, conn)
		proxyConn.Close()
		conn.Close()
	}()
	go func() {
		defer wg.Done()
		io.Copy(conn, proxyConn)
		proxyConn.Close()
		conn.Close()
	}()
	wg.Wait()
}
