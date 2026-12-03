package client

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gogogo/internal/proxy"
)

type exposureProto int

const (
	protoRaw exposureProto = iota
	protoHTTP1
	protoTLS
)

func (p exposureProto) String() string {
	switch p {
	case protoHTTP1:
		return "http"
	case protoTLS:
		return "tls"
	default:
		return "raw"
	}
}

const (
	sniffBufferSize = 4096
	sniffTimeout    = 500 * time.Millisecond
)

// sniffProto peeks at the first application bytes after the end-to-end TLS
// handshake. It never consumes them: bufio.Reader keeps the bytes buffered for
// whichever path is chosen next.
//
// The first byte is enough to rule out HTTP in the common case: request lines
// start with an uppercase method. Anything else is treated as raw immediately,
// so non-HTTP protocols do not pay the sniff timeout after they have spoken.
// A silent peer (a server-first protocol such as SSH) still costs the timeout
// once; --expose-mode name=tcp skips it entirely.
func sniffProto(br *bufio.Reader, conn net.Conn) exposureProto {
	_ = conn.SetReadDeadline(time.Now().Add(sniffTimeout))
	defer conn.SetReadDeadline(time.Time{})

	b, err := br.Peek(1)
	if len(b) < 1 {
		return protoRaw
	}
	if b[0] == 0x16 {
		if len(b) < 2 {
			b, err = br.Peek(2)
			if err != nil || len(b) < 2 {
				return protoRaw
			}
		}
		if b[1] == 0x03 {
			return protoTLS
		}
		return protoRaw
	}
	if b[0] < 'A' || b[0] > 'Z' {
		return protoRaw
	}

	for n := 1; n <= sniffBufferSize; n++ {
		b, err = br.Peek(n)
		if i := bytes.Index(b, []byte("\r\n")); i >= 0 {
			if isHTTPRequestLine(b[:i]) {
				return protoHTTP1
			}
			return protoRaw
		}
		if err != nil {
			return protoRaw
		}
	}
	return protoRaw
}

func isHTTPRequestLine(line []byte) bool {
	fields := bytes.Fields(line)
	if len(fields) != 3 {
		return false
	}
	if !bytes.HasPrefix(fields[2], []byte("HTTP/1.")) {
		return false
	}
	return validHTTPMethod(fields[0])
}

func validHTTPMethod(method []byte) bool {
	if len(method) == 0 {
		return false
	}
	for _, c := range method {
		if c <= 0x20 || c >= 0x7f || strings.IndexByte("()<>@,;:\\\"/[]?={}", c) >= 0 {
			return false
		}
	}
	return true
}

// bufferedConn replays the bytes that were read while sniffing, then reads
// directly from the underlying connection. Reads intentionally bypass
// bufio.Reader once sniffing is done: net/http aborts a pending background read
// with a past deadline and then expects the connection to stay usable, but a
// bufio.Reader would remember that timeout and poison a keep-alive connection.
type bufferedConn struct {
	net.Conn
	prefix []byte
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

// CloseWrite preserves the half-close behavior that proxy.Relay relies on.
func (c *bufferedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// bufferedPrefix copies the bytes currently buffered by the sniff reader. The
// reader is not used after this point, so its buffer can be abandoned; the
// copied bytes are replayed by bufferedConn before the underlying connection.
func bufferedPrefix(br *bufio.Reader) []byte {
	n := br.Buffered()
	if n == 0 {
		return nil
	}
	b, _ := br.Peek(n)
	prefix := make([]byte, len(b))
	copy(prefix, b)
	return prefix
}

// serveExposed handles one authenticated connection from B. The caller has
// already validated the peer certificate, allowlist and revocation list.
func (c *Client) serveExposed(ctx context.Context, conn net.Conn, targetAddr, from, service string) {
	c.serveExposedWith(ctx, conn, targetAddr, from, service, nil)
}

// serveExposedWith optionally takes an already dialed target. The direct path
// needs that to report "local service unavailable" before acknowledging the
// open; the HTTP path closes it and lets the reverse proxy dial its own
// connection.
func (c *Client) serveExposedWith(ctx context.Context, conn net.Conn, targetAddr, from, service string, preset net.Conn) {
	mode := c.cfg.ExposeModes[service]
	hx := c.httpExposes[service]

	if mode == "tcp" {
		c.relayExposed(ctx, &bufferedConn{Conn: conn}, targetAddr, from, service, preset)
		return
	}
	if (mode == "http" || mode == "https") && hx != nil {
		// The reverse proxy dials its own upstream connection; the pre-dial on
		// the direct path only existed to fail fast before the acknowledgement.
		if preset != nil {
			_ = preset.Close()
		}
		c.serveHTTPExpose(ctx, &bufferedConn{Conn: conn}, hx, from, service)
		return
	}

	br := bufio.NewReaderSize(conn, sniffBufferSize)
	kind := sniffProto(br, conn)
	c.logger.Debug("expose protocol detected",
		"from", from, "service", service, "protocol", kind.String())

	bc := &bufferedConn{Conn: conn, prefix: bufferedPrefix(br)}
	if kind == protoHTTP1 && hx != nil {
		if preset != nil {
			_ = preset.Close()
		}
		c.serveHTTPExpose(ctx, bc, hx, from, service)
		return
	}
	c.relayExposed(ctx, bc, targetAddr, from, service, preset)
}

func (c *Client) serveHTTPExpose(ctx context.Context, conn net.Conn, hx *httpExpose, from, service string) {
	srv := &http.Server{
		Handler:           hx.handler,
		ReadHeaderTimeout: c.cfg.ConnectTimeout,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    1 << 20,
		ErrorLog:          log.New(io.Discard, "", 0),
	}

	// net/http aborts its background read by setting a past read deadline and
	// expects the connection to stay usable afterwards. The tunnel conn is the
	// inner *tls.Conn, and crypto/tls permanently caches any net.Error (such as
	// yamux's timeout) as a permanentError, which would make every later read
	// fail and break keep-alive. Bridge through net.Pipe, whose deadlines are
	// recoverable, and copy bytes from the TLS conn with no deadlines set.
	serverConn, pipeConn := net.Pipe()
	bridgeDone := make(chan struct{})
	go func() {
		bridgeConns(pipeConn, conn)
		close(bridgeDone)
	}()
	srvConn := &addrConn{Conn: serverConn, remote: conn.RemoteAddr(), local: conn.LocalAddr()}

	ln := newOneConnListener(srvConn)
	if ctx != nil {
		stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
		defer stop()
	}
	c.logger.Debug("http expose serving",
		"from", from, "service", service, "host", hx.host, "scheme", hx.scheme)
	_ = srv.Serve(ln)
	// srv.Serve returns once the connection is closed, but the bridge goroutine
	// may still be flushing buffered response bytes into the tunnel. Wait for it
	// so the caller does not close the tunnel stream underneath the writer.
	_ = pipeConn.Close()
	<-bridgeDone
}

// bridgeConns copies bytes in both directions between a and b and closes both
// when either side finishes. It is the boundary between the tunnel connection
// (which must not see net/http's abort deadlines) and the in-memory pipe.
func bridgeConns(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(a, b)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(b, a)
		done <- struct{}{}
	}()
	<-done
	_ = a.Close()
	_ = b.Close()
	<-done
}

// addrConn reports the tunnel's addresses instead of net.Pipe's synthetic ones.
type addrConn struct {
	net.Conn
	remote net.Addr
	local  net.Addr
}

func (c *addrConn) RemoteAddr() net.Addr { return c.remote }
func (c *addrConn) LocalAddr() net.Addr  { return c.local }

func (c *Client) relayExposed(ctx context.Context, conn net.Conn, targetAddr, from, service string, preset net.Conn) {
	target := preset
	if target == nil {
		dialer := &net.Dialer{Timeout: c.cfg.ConnectTimeout, KeepAlive: 30 * time.Second}
		var err error
		target, err = dialer.DialContext(ctx, "tcp", targetAddr)
		if err != nil {
			c.logger.Warn("dial local service failed",
				"from", from, "service", service, "address", targetAddr, "error", err)
			_ = conn.Close()
			return
		}
		if tcp, ok := target.(*net.TCPConn); ok {
			_ = tcp.SetKeepAlive(true)
			_ = tcp.SetKeepAlivePeriod(30 * time.Second)
		}
	}
	defer target.Close()

	c.logger.Info("expose accepted", "from", from, "service", service, "address", targetAddr)
	started := time.Now()
	res := proxy.Relay(conn, target)
	c.logger.Info("expose served",
		"from", from,
		"service", service,
		"address", targetAddr,
		"from_bytes", res.FromB,
		"to_bytes", res.FromA,
		"duration", time.Since(started).Round(time.Millisecond).String(),
		"error", res.Err,
	)
}

// oneConnListener gives http.Server exactly one connection and then blocks
// until that connection is closed. Without the block, Serve would return as
// soon as Accept fails and the caller would close the tunnel stream while the
// handler is still running.
type oneConnListener struct {
	conn  net.Conn
	taken atomic.Bool
	done  chan struct{}
	once  sync.Once
}

func newOneConnListener(conn net.Conn) *oneConnListener {
	return &oneConnListener{conn: conn, done: make(chan struct{})}
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	if l.taken.CompareAndSwap(false, true) {
		return &closeNotifyConn{Conn: l.conn, done: l.done, once: &l.once}, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *oneConnListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *oneConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

type closeNotifyConn struct {
	net.Conn
	done chan struct{}
	once *sync.Once
}

func (c *closeNotifyConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return c.Conn.Close()
}
