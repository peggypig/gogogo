// Package client implements the symmetric gogogo agent. Every agent connects
// outbound to the relay, may expose named services, and may create local
// forwards to services exposed by other agents.
package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"

	"gogogo/internal/config"
	"gogogo/internal/direct"
	"gogogo/internal/pki"
	"gogogo/internal/protocol"
	"gogogo/internal/proxy"
	"gogogo/internal/transport"
)

// Stats reports how completed-and-active local forward connections were
// carried. It is useful for tests and health checks.
type Stats struct {
	DirectForwards  int64
	RelayForwards   int64
	DirectFallbacks int64
}

// Client is a gogogo agent runtime.
type Client struct {
	cfg         *config.ClientConfig
	logger      *slog.Logger
	outerTLS    *tls.Config
	innerServer *tls.Config
	innerClient *tls.Config
	streams     chan struct{}

	direct   *direct.Manager
	directUp atomic.Bool

	directForwards  atomic.Int64
	relayForwards   atomic.Int64
	directFallbacks atomic.Int64

	reflexiveMu   sync.Mutex
	reflexiveLast time.Time

	mu          sync.Mutex
	session     *yamux.Session
	ready       chan struct{}
	relayDirect bool
	relayUDP    string
}

// New validates local certificates and builds TLS configurations.
func New(cfg *config.ClientConfig, logger *slog.Logger) (*Client, error) {
	if _, err := pki.ValidateNode(cfg.CertFile, cfg.KeyFile, cfg.CAFile, cfg.Name, true, true); err != nil {
		return nil, fmt.Errorf("client certificate: %w", err)
	}
	serverName := cfg.ServerName
	if serverName == "" {
		var err error
		serverName, err = transport.ServerNameFromAddr(cfg.Server)
		if err != nil {
			return nil, err
		}
	}
	outerTLS, err := transport.ClientTLS(cfg.CertFile, cfg.KeyFile, cfg.CAFile, serverName)
	if err != nil {
		return nil, err
	}
	innerServer, err := transport.InnerServerTLS(cfg.CertFile, cfg.KeyFile, cfg.CAFile)
	if err != nil {
		return nil, err
	}
	innerClient, err := transport.InnerClientTLSConfig(cfg.CertFile, cfg.KeyFile, cfg.CAFile)
	if err != nil {
		return nil, err
	}
	c := &Client{
		cfg:         cfg,
		logger:      logger,
		outerTLS:    outerTLS,
		innerServer: innerServer,
		innerClient: innerClient,
		streams:     make(chan struct{}, cfg.MaxStreams),
		ready:       make(chan struct{}),
	}
	if cfg.Direct == "auto" {
		directServer, err := transport.DirectServerTLS(cfg.CertFile, cfg.KeyFile, cfg.CAFile)
		if err != nil {
			return nil, err
		}
		directClient, err := transport.DirectClientTLS(cfg.CertFile, cfg.KeyFile, cfg.CAFile)
		if err != nil {
			return nil, err
		}
		stunClient, err := transport.STUNClientTLS(cfg.CertFile, cfg.KeyFile, cfg.CAFile, serverName)
		if err != nil {
			return nil, err
		}
		mgr, err := direct.New(direct.Config{
			LocalName:       cfg.Name,
			Listen:          cfg.DirectListen,
			ConnectTimeout:  cfg.ConnectTimeout,
			MaxStreams:      cfg.MaxStreams,
			Logger:          logger,
			DirectServerTLS: directServer,
			DirectClientTLS: directClient,
			STUNClientTLS:   stunClient,
			RevokedSerials:  cfg.RevokedSerials,
			OnStream:        c.handleDirectIncoming,
		})
		if err != nil {
			return nil, fmt.Errorf("direct connectivity: %w", err)
		}
		c.direct = mgr
	}
	return c, nil
}

// Run starts local forward listeners, connects to the relay, and reconnects
// until ctx is cancelled.
func (c *Client) Run(ctx context.Context) error {
	listeners := make([]net.Listener, 0, len(c.cfg.Forwards))
	for _, fwd := range c.cfg.Forwards {
		ln, err := net.Listen("tcp", fwd.Listen)
		if err != nil {
			for _, l := range listeners {
				_ = l.Close()
			}
			return fmt.Errorf("listen %s: %w", fwd.Listen, err)
		}
		listeners = append(listeners, ln)
		c.logger.Info("forward listening", "listen", ln.Addr().String(), "target", fwd.Target+"/"+fwd.Service)
	}
	defer func() {
		for _, ln := range listeners {
			_ = ln.Close()
		}
	}()

	if c.direct != nil {
		if err := c.direct.Start(ctx); err != nil {
			c.logger.Warn("direct connectivity unavailable; using relay only", "error", err)
		} else {
			c.directUp.Store(true)
			defer c.direct.Close()
			c.startDirectWorkers(ctx)
			c.logger.Info("direct connectivity enabled", "listen", c.cfg.DirectListen)
		}
	}

	var wg sync.WaitGroup
	for i := range listeners {
		fwd := c.cfg.Forwards[i]
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.serveForward(ctx, listeners[i], fwd)
		}()
	}
	err := c.connectLoop(ctx)
	for _, ln := range listeners {
		_ = ln.Close()
	}
	wg.Wait()
	return err
}

func (c *Client) connectLoop(ctx context.Context) error {
	backoff := time.Second
	const maxBackoff = 30 * time.Second
	for {
		if ctx.Err() != nil {
			return nil
		}
		started := time.Now()
		sess, err := c.connectAndRegister(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			c.logger.Warn("relay connection failed", "server", c.cfg.Server, "error", err)
			if !sleepContext(ctx, jitter(backoff)) {
				return nil
			}
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
			continue
		}

		c.setSession(sess)
		c.logger.Info("connected to relay", "server", c.cfg.Server, "client", c.cfg.Name)
		backoff = time.Second
		acceptDone := make(chan struct{})
		go func() {
			defer close(acceptDone)
			c.acceptLoop(ctx, sess)
		}()

		select {
		case <-ctx.Done():
			_ = sess.Close()
			<-acceptDone
			c.clearSession(sess)
			return nil
		case <-sess.CloseChan():
			c.clearSession(sess)
			<-acceptDone
			c.logger.Warn("relay connection lost", "server", c.cfg.Server, "uptime", time.Since(started).Round(time.Second).String())
		}
		if !sleepContext(ctx, jitter(backoff)) {
			return nil
		}
	}
}

func (c *Client) connectAndRegister(ctx context.Context) (*yamux.Session, error) {
	dialCtx, cancel := context.WithTimeout(ctx, c.cfg.ConnectTimeout)
	defer cancel()
	conn, err := transport.DialTLS(dialCtx, c.cfg.Server, c.outerTLS, c.cfg.ConnectTimeout)
	if err != nil {
		return nil, err
	}
	if got := conn.ConnectionState().NegotiatedProtocol; got != transport.OuterALPN {
		_ = conn.Close()
		return nil, fmt.Errorf("relay negotiated unexpected ALPN %q", got)
	}
	relayCert, err := transport.PeerCertificate(conn.ConnectionState())
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if transport.IsRevoked(relayCert, c.cfg.RevokedSerials) {
		_ = conn.Close()
		return nil, fmt.Errorf("relay certificate %s is revoked", pki.SerialString(relayCert.SerialNumber))
	}
	sess, err := yamux.Client(conn, transport.YamuxConfig())
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("start yamux: %w", err)
	}
	stream, err := sess.OpenStream()
	if err != nil {
		_ = sess.Close()
		return nil, fmt.Errorf("open control stream: %w", err)
	}
	defer stream.Close()
	services := make([]string, 0, len(c.cfg.Exposes))
	for name := range c.cfg.Exposes {
		services = append(services, name)
	}
	sort.Strings(services)
	msg := &protocol.Message{Type: protocol.TypeHello, Name: c.cfg.Name, Exposes: services}
	_ = stream.SetDeadline(time.Now().Add(c.cfg.ConnectTimeout))
	if err := protocol.WriteMessage(stream, msg); err != nil {
		_ = sess.Close()
		return nil, fmt.Errorf("send registration: %w", err)
	}
	ack, err := protocol.ReadMessage(stream)
	_ = stream.SetDeadline(time.Time{})
	if err != nil {
		_ = sess.Close()
		return nil, fmt.Errorf("read registration acknowledgement: %w", err)
	}
	if ack.Type != protocol.TypeHelloAck {
		_ = sess.Close()
		return nil, fmt.Errorf("unexpected registration response %q", ack.Type)
	}
	if ack.Error != "" {
		_ = sess.Close()
		return nil, errors.New(ack.Error)
	}
	c.setRelayFeatures(ack.Direct, ack.UDPPort)
	return sess, nil
}

func (c *Client) setSession(sess *yamux.Session) {
	c.mu.Lock()
	defer c.mu.Unlock()
	hadSession := c.session != nil
	if hadSession {
		_ = c.session.Close()
	}
	c.session = sess
	if !hadSession {
		close(c.ready)
	}
}

func (c *Client) clearSession(sess *yamux.Session) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.session != sess {
		return
	}
	c.session = nil
	c.ready = make(chan struct{})
}

// WaitReady blocks until the client has registered with the relay or ctx ends.
// It is useful for health checks and tests.
func (c *Client) WaitReady(ctx context.Context) error {
	_, err := c.waitSession(ctx)
	return err
}

func (c *Client) waitSession(ctx context.Context) (*yamux.Session, error) {
	for {
		c.mu.Lock()
		sess := c.session
		ready := c.ready
		c.mu.Unlock()
		if sess != nil && !sess.IsClosed() {
			return sess, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ready:
		}
	}
}

// Stats returns a snapshot of forward path counters.
func (c *Client) Stats() Stats {
	return Stats{
		DirectForwards:  c.directForwards.Load(),
		RelayForwards:   c.relayForwards.Load(),
		DirectFallbacks: c.directFallbacks.Load(),
	}
}

func (c *Client) acceptLoop(ctx context.Context, sess *yamux.Session) {
	for {
		stream, err := sess.AcceptStream()
		if err != nil {
			return
		}
		select {
		case c.streams <- struct{}{}:
			go func() {
				defer func() { <-c.streams }()
				c.handleRelayStream(ctx, stream)
			}()
		default:
			c.logger.Warn("incoming stream limit reached")
			_ = stream.Close()
		}
	}
}

func (c *Client) serveForward(ctx context.Context, ln net.Listener, fwd config.Forward) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
				c.logger.Warn("local accept failed", "listen", ln.Addr().String(), "error", err)
			}
			return
		}
		go c.handleLocal(ctx, conn, fwd)
	}
}

func (c *Client) handleLocal(ctx context.Context, local net.Conn, fwd config.Forward) {
	defer local.Close()
	if tcp, ok := local.(*net.TCPConn); ok {
		_ = tcp.SetKeepAlive(true)
		_ = tcp.SetKeepAlivePeriod(30 * time.Second)
	}
	select {
	case c.streams <- struct{}{}:
		defer func() { <-c.streams }()
	default:
		c.logger.Warn("forward stream limit reached", "target", fwd.Target+"/"+fwd.Service)
		return
	}

	var upstream net.Conn
	path := "relay"
	if c.DirectReady(fwd.Target) {
		conn, err := c.openDirect(ctx, fwd)
		if err == nil {
			upstream = conn
			path = "direct"
			c.directForwards.Add(1)
		} else {
			// Direct is an optimization: a failed attempt must never delay or
			// fail the local connection while the relay is available.
			c.logger.Debug("direct path failed; falling back to relay",
				"target", fwd.Target+"/"+fwd.Service, "error", err)
			c.directFallbacks.Add(1)
			c.direct.Drop(fwd.Target)
		}
	}
	if upstream == nil {
		conn, err := c.openForward(ctx, fwd)
		if err != nil {
			c.logger.Warn("forward connection failed", "target", fwd.Target+"/"+fwd.Service, "error", err)
			return
		}
		upstream = conn
		c.relayForwards.Add(1)
	}
	defer upstream.Close()

	started := time.Now()
	res := proxy.Relay(upstream, local)
	c.logger.Info("forward finished",
		"path", path,
		"local", local.RemoteAddr().String(),
		"target", fwd.Target+"/"+fwd.Service,
		"up_bytes", res.FromB,
		"down_bytes", res.FromA,
		"duration", time.Since(started).Round(time.Millisecond).String(),
		"error", res.Err,
	)
}

func (c *Client) openForward(ctx context.Context, fwd config.Forward) (*tls.Conn, error) {
	waitCtx, cancel := context.WithTimeout(ctx, c.cfg.ConnectTimeout)
	defer cancel()

	for attempt := 0; attempt < 2; attempt++ {
		sess, err := c.waitSession(waitCtx)
		if err != nil {
			return nil, fmt.Errorf("wait for relay: %w", err)
		}
		stream, err := sess.OpenStream()
		if err != nil {
			if waitCtx.Err() != nil {
				return nil, waitCtx.Err()
			}
			continue
		}
		_ = stream.SetDeadline(time.Now().Add(c.cfg.ConnectTimeout))
		req := &protocol.Message{Type: protocol.TypeRelay, Target: fwd.Target, Service: fwd.Service}
		if err := protocol.WriteMessage(stream, req); err != nil {
			_ = stream.Close()
			if sess.IsClosed() {
				continue
			}
			return nil, fmt.Errorf("send relay request: %w", err)
		}
		ack, err := protocol.ReadMessage(stream)
		_ = stream.SetDeadline(time.Time{})
		if err != nil {
			_ = stream.Close()
			if sess.IsClosed() {
				continue
			}
			return nil, fmt.Errorf("read relay acknowledgement: %w", err)
		}
		if ack.Type != protocol.TypeRelayAck {
			_ = stream.Close()
			return nil, fmt.Errorf("unexpected relay response %q", ack.Type)
		}
		if ack.Error != "" {
			_ = stream.Close()
			return nil, errors.New(ack.Error)
		}

		inner := c.innerClient.Clone()
		inner.ServerName = fwd.Target + transport.InternalSuffix
		tlsConn := tls.Client(stream, inner)
		_ = tlsConn.SetDeadline(time.Now().Add(c.cfg.ConnectTimeout))
		hsCtx, hsCancel := context.WithTimeout(waitCtx, c.cfg.ConnectTimeout)
		err = tlsConn.HandshakeContext(hsCtx)
		hsCancel()
		_ = tlsConn.SetDeadline(time.Time{})
		if err != nil {
			_ = tlsConn.Close()
			return nil, fmt.Errorf("end-to-end TLS handshake: %w", err)
		}
		state := tlsConn.ConnectionState()
		if state.NegotiatedProtocol != transport.InnerALPN {
			_ = tlsConn.Close()
			return nil, fmt.Errorf("peer negotiated unexpected inner ALPN %q", state.NegotiatedProtocol)
		}
		peer, err := transport.PeerName(state)
		if err != nil {
			_ = tlsConn.Close()
			return nil, err
		}
		if peer != fwd.Target {
			_ = tlsConn.Close()
			return nil, fmt.Errorf("inner peer CN %q does not match target %q", peer, fwd.Target)
		}
		peerCert, err := transport.PeerCertificate(state)
		if err != nil {
			_ = tlsConn.Close()
			return nil, err
		}
		if transport.IsRevoked(peerCert, c.cfg.RevokedSerials) {
			_ = tlsConn.Close()
			return nil, fmt.Errorf("target certificate %s is revoked", pki.SerialString(peerCert.SerialNumber))
		}
		return tlsConn, nil
	}
	return nil, errors.New("relay session changed during forward setup")
}

func (c *Client) handleRelayStream(ctx context.Context, stream *yamux.Stream) {
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(c.cfg.ConnectTimeout))
	msg, err := protocol.ReadMessage(stream)
	_ = stream.SetDeadline(time.Time{})
	if err != nil {
		c.logger.Warn("read relay open failed", "error", err)
		return
	}
	switch msg.Type {
	case protocol.TypeOpen:
		c.handleOpen(ctx, stream, msg)
	case protocol.TypeDirectRequest:
		c.handleDirectRequest(ctx, stream, msg)
	default:
		c.logger.Warn("unexpected relay open type", "type", msg.Type)
	}
}

func (c *Client) handleOpen(ctx context.Context, stream *yamux.Stream, msg *protocol.Message) {
	if msg.Type != protocol.TypeOpen {
		c.logger.Warn("unexpected relay open type", "type", msg.Type)
		return
	}
	if !protocol.ValidClientName(msg.From) || !protocol.ValidServiceName(msg.Service) {
		c.logger.Warn("relay open has invalid names", "from", msg.From, "service", msg.Service)
		return
	}
	tlsConn := tls.Server(stream, c.innerServer)
	_ = tlsConn.SetDeadline(time.Now().Add(c.cfg.ConnectTimeout))
	hsCtx, hsCancel := context.WithTimeout(ctx, c.cfg.ConnectTimeout)
	err := tlsConn.HandshakeContext(hsCtx)
	hsCancel()
	_ = tlsConn.SetDeadline(time.Time{})
	if err != nil {
		c.logger.Warn("end-to-end TLS handshake failed", "from", msg.From, "service", msg.Service, "error", err)
		return
	}
	// The inner TLS handshake already succeeded, so a bare stream close would
	// not produce a FIN that the relay forwards (yamux has no CloseWrite).
	// Closing the TLS connection sends close_notify as payload, which lets the
	// peer fail the forward immediately instead of waiting for a timeout.
	reject := func(reason string, args ...any) {
		_ = tlsConn.Close()
		c.logger.Warn(reason, args...)
	}

	state := tlsConn.ConnectionState()
	if state.NegotiatedProtocol != transport.InnerALPN {
		reject("unexpected inner ALPN", "from", msg.From, "service", msg.Service, "alpn", state.NegotiatedProtocol)
		return
	}
	peer, err := transport.PeerCertificate(state)
	if err != nil {
		reject("inner peer certificate missing", "from", msg.From, "error", err)
		return
	}
	if peer.Subject.CommonName != msg.From {
		reject("inner peer CN does not match relay identity", "claimed", msg.From, "cn", peer.Subject.CommonName)
		return
	}
	if transport.IsRevoked(peer, c.cfg.RevokedSerials) {
		reject("inner peer certificate revoked", "from", msg.From, "serial", pki.SerialString(peer.SerialNumber))
		return
	}
	if len(c.cfg.AllowClients) > 0 {
		if _, ok := c.cfg.AllowClients[msg.From]; !ok {
			reject("client not allowed to access exposed service", "from", msg.From, "service", msg.Service)
			return
		}
	}
	targetAddr, ok := c.cfg.Exposes[msg.Service]
	if !ok {
		reject("relay open for unexposed service", "from", msg.From, "service", msg.Service)
		return
	}

	dialer := &net.Dialer{Timeout: c.cfg.ConnectTimeout, KeepAlive: 30 * time.Second}
	target, err := dialer.DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		reject("dial local service failed", "from", msg.From, "service", msg.Service, "address", targetAddr, "error", err)
		return
	}
	if tcp, ok := target.(*net.TCPConn); ok {
		_ = tcp.SetKeepAlive(true)
		_ = tcp.SetKeepAlivePeriod(30 * time.Second)
	}
	defer target.Close()

	c.logger.Info("relay accepted", "from", msg.From, "service", msg.Service, "address", targetAddr)
	started := time.Now()
	res := proxy.Relay(tlsConn, target)
	c.logger.Info("relay served",
		"from", msg.From,
		"service", msg.Service,
		"address", targetAddr,
		"from_bytes", res.FromB,
		"to_bytes", res.FromA,
		"duration", time.Since(started).Round(time.Millisecond).String(),
		"error", res.Err,
	)
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func jitter(d time.Duration) time.Duration {
	// 80%..120% without pulling in a random source.
	n := time.Now().UnixNano() % 400
	return d * time.Duration(800+n) / 1000
}
