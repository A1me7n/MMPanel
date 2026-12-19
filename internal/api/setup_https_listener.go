package api

import (
	"bufio"
	"context"
	"crypto/tls"
	"net"
	"sync"
	"time"
)

type setupAccept struct {
	conn net.Conn
	err  error
}

type setupMux struct {
	net.Listener
	config  *tls.Config
	ctx     context.Context
	cancel  context.CancelFunc
	ready   chan setupAccept
	workers sync.WaitGroup
	once    sync.Once
	err     error
}

// Serve receives real *tls.Conn values so net/http handles the handshake
// and sets Request.TLS. The handler enforces access policy for cleartext.
func setupListener(base net.Listener, config *tls.Config) net.Listener {
	ctx, cancel := context.WithCancel(context.Background())
	m := &setupMux{Listener: base, config: config, ctx: ctx, cancel: cancel, ready: make(chan setupAccept)}
	m.workers.Go(m.dispatch)
	return m
}

func (m *setupMux) Accept() (net.Conn, error) {
	select {
	case result := <-m.ready:
		return result.conn, result.err
	case <-m.ctx.Done():
		return nil, net.ErrClosed
	}
}

func (m *setupMux) Close() error {
	m.once.Do(func() {
		m.cancel()
		m.err = m.Listener.Close()
		// The next web server may reuse this TCP listener immediately.
		m.workers.Wait()
	})
	return m.err
}

func (m *setupMux) dispatch() {
	// Bound both the number of incomplete requests and the time one silent
	// connection can spend waiting for its first byte.
	slots := make(chan struct{}, 128)
	for m.ctx.Err() == nil {
		conn, err := m.Listener.Accept()
		if err != nil {
			select {
			case m.ready <- setupAccept{err: err}:
			case <-m.ctx.Done():
			}
			continue
		}
		select {
		case slots <- struct{}{}:
			m.workers.Go(func() {
				defer func() { <-slots }()
				m.identify(conn)
			})
		default:
			_ = conn.Close()
		}
	}
}

type setupConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *setupConn) Read(b []byte) (int, error) { return c.reader.Read(b) }

func (m *setupMux) identify(conn net.Conn) {
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		_ = conn.Close()
		return
	}
	c := &setupConn{conn, bufio.NewReaderSize(conn, 16)}
	stop := context.AfterFunc(m.ctx, func() { _ = conn.Close() })
	first, err := c.reader.Peek(1)
	if !stop() || err != nil || conn.SetReadDeadline(time.Time{}) != nil {
		_ = conn.Close()
		return
	}
	var ready net.Conn = c
	if first[0] == 0x16 { // TLS handshake record
		ready = tls.Server(c, m.config)
	}
	select {
	case m.ready <- setupAccept{conn: ready}:
	case <-m.ctx.Done():
		_ = conn.Close()
	}
}
