// Package server implements the public relay. It authenticates clients with
// mTLS, routes named relay requests, and copies the resulting end-to-end TLS
// ciphertext without being able to read it.
package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/hashicorp/yamux"

	"gogogo/internal/config"
	"gogogo/internal/pki"
	"gogogo/internal/protocol"
	"gogogo/internal/proxy"
	"gogogo/internal/transport"
)

// Server is the relay runtime.
type Server struct {
	cfg       *config.ServerConfig
	logger    *slog.Logger
	tlsConfig *tls.Config

	mu         sync.Mutex
	sessions   map[string]*clientSession
	handshakes *handshakeLimiter

	startedAt  time.Time
	listenAddr string

	statusImmediate  chan struct{}
	statusStreams    chan struct{}
	statusWG         sync.WaitGroup
	statusGeneration atomic.Uint64

	directMu   sync.RWMutex
	directPort string
}

type clientSession struct {
	name        string
	serial      string
	session     *yamux.Session
	exposes     map[string]struct{}
	streams     chan struct{}
	remote      string
	connectedAt time.Time

	signalMu     sync.Mutex
	signalWindow time.Time
	signalCount  int
}

// Handshake limits are independent from the registered-session limit. A
// handshake slot covers TLS, certificate checks, yamux setup and the hello
// exchange; it is released as soon as registration succeeds. Sessions are
// bounded separately by cfg.MaxClients in register.
const (
	handshakeSlotFactor = 4
	minHandshakeSlots   = 32
	maxHandshakesPerIP  = 16
)

// handshakeLimiter bounds unauthenticated connections globally and per source
// IP. The per-IP limit prevents a single host from filling every handshake
// slot while keeping the global limit large enough for many NATed clients.
type handshakeLimiter struct {
	slots chan struct{}
	perIP int

	mu     sync.Mutex
	active map[string]int
}

func newHandshakeLimiter(slots, perIP int) *handshakeLimiter {
	return &handshakeLimiter{
		slots:  make(chan struct{}, slots),
		perIP:  perIP,
		active: make(map[string]int),
	}
}

func (l *handshakeLimiter) acquire(ip string) bool {
	l.mu.Lock()
	if l.perIP > 0 && l.active[ip] >= l.perIP {
		l.mu.Unlock()
		return false
	}
	l.active[ip]++
	l.mu.Unlock()

	select {
	case l.slots <- struct{}{}:
		return true
	default:
		l.releaseIP(ip)
		return false
	}
}

func (l *handshakeLimiter) release(ip string) {
	<-l.slots
	l.releaseIP(ip)
}

func (l *handshakeLimiter) releaseIP(ip string) {
	l.mu.Lock()
	if n := l.active[ip]; n > 1 {
		l.active[ip] = n - 1
	} else {
		delete(l.active, ip)
	}
	l.mu.Unlock()
}

// New validates the server certificate and builds the relay.
func New(cfg *config.ServerConfig, logger *slog.Logger) (*Server, error) {
	if _, err := pki.ValidateNode(cfg.CertFile, cfg.KeyFile, cfg.ClientCAFile, "", false, true); err != nil {
		return nil, fmt.Errorf("server certificate: %w", err)
	}
	tlsConfig, err := transport.ServerTLS(cfg.CertFile, cfg.KeyFile, cfg.ClientCAFile)
	if err != nil {
		return nil, err
	}
	handshakeSlots := cfg.MaxClients * handshakeSlotFactor
	if handshakeSlots < minHandshakeSlots {
		handshakeSlots = minHandshakeSlots
	}
	return &Server{
		cfg:        cfg,
		logger:     logger,
		tlsConfig:  tlsConfig,
		sessions:   make(map[string]*clientSession),
		handshakes: newHandshakeLimiter(handshakeSlots, maxHandshakesPerIP),
		startedAt:  time.Now().UTC(),
	}, nil
}

// Run listens on cfg.Listen and serves until ctx is cancelled.
func Run(ctx context.Context, cfg *config.ServerConfig, logger *slog.Logger) error {
	srv, err := New(cfg, logger)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen %s: %w", cfg.Listen, err)
	}
	logger.Info("relay listening", "addr", ln.Addr().String())
	return srv.Serve(ctx, ln)
}

// Serve serves an already-bound listener. It is exported so tests can bind
// 127.0.0.1:0 and discover the address before starting.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	s.listenAddr = ln.Addr().String()
	if s.cfg.StatusFile != "" {
		statusCtx, cancelStatus := context.WithCancel(ctx)
		s.startStatus(statusCtx)
		defer s.statusWG.Wait()
		defer cancelStatus()
	}
	s.startDirectObserver(ctx, ln.Addr())
	tlsLn := tls.NewListener(ln, s.tlsConfig)
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = tlsLn.Close()
			s.closeAll()
		case <-done:
		}
	}()
	defer close(done)

	var wg sync.WaitGroup
	var acceptBackoff time.Duration
	for {
		conn, err := tlsLn.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				wg.Wait()
				return nil
			}
			if retryableAcceptError(err) {
				if acceptBackoff == 0 {
					acceptBackoff = 50 * time.Millisecond
				} else {
					acceptBackoff *= 2
					if acceptBackoff > time.Second {
						acceptBackoff = time.Second
					}
				}
				s.logger.Warn("temporary accept error", "error", err, "retry_in", acceptBackoff)
				select {
				case <-ctx.Done():
					wg.Wait()
					return nil
				case <-time.After(acceptBackoff):
					continue
				}
			}
			s.closeAll()
			wg.Wait()
			return fmt.Errorf("accept: %w", err)
		}
		acceptBackoff = 0

		ip := remoteIP(conn)
		if !s.handshakes.acquire(ip) {
			s.logger.Warn("relay handshake limit reached", "remote", conn.RemoteAddr().String())
			_ = conn.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.serveConn(ctx, conn, ip)
		}()
	}
}

// retryableAcceptError reports whether a listen error is transient. Resource
// exhaustion (EMFILE/ENFILE/ENOBUFS/ENOMEM) and aborted connections must not
// tear down the relay and disconnect every registered client.
func retryableAcceptError(err error) bool {
	if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) ||
		errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.ENOMEM) ||
		errors.Is(err, syscall.ECONNABORTED) || errors.Is(err, syscall.ECONNRESET) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func remoteIP(conn net.Conn) string {
	host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return conn.RemoteAddr().String()
	}
	return host
}

func (s *Server) serveConn(ctx context.Context, raw net.Conn, ip string) {
	var releaseOnce sync.Once
	releaseHandshake := func() {
		releaseOnce.Do(func() { s.handshakes.release(ip) })
	}
	defer releaseHandshake()

	remote := raw.RemoteAddr().String()
	tlsConn, ok := raw.(*tls.Conn)
	if !ok {
		_ = raw.Close()
		return
	}
	if err := transport.Handshake(ctx, tlsConn, s.cfg.HandshakeTimeout); err != nil {
		s.logger.Warn("TLS handshake failed", "remote", remote, "error", err)
		_ = raw.Close()
		return
	}
	state := tlsConn.ConnectionState()
	if state.NegotiatedProtocol != transport.OuterALPN {
		s.logger.Warn("client negotiated unexpected ALPN", "remote", remote, "alpn", state.NegotiatedProtocol)
		_ = raw.Close()
		return
	}
	cert, err := transport.PeerCertificate(state)
	if err != nil {
		s.logger.Warn("client certificate rejected", "remote", remote, "error", err)
		_ = raw.Close()
		return
	}
	name := cert.Subject.CommonName
	if !protocol.ValidClientName(name) {
		s.logger.Warn("client certificate has invalid CN", "remote", remote, "cn", name)
		_ = raw.Close()
		return
	}
	if len(s.cfg.AllowedClients) > 0 {
		if _, ok := s.cfg.AllowedClients[name]; !ok {
			s.logger.Warn("client not in allowlist", "remote", remote, "client", name)
			_ = raw.Close()
			return
		}
	}
	if transport.IsRevoked(cert, s.cfg.RevokedSerials) {
		s.logger.Warn("client certificate revoked", "remote", remote, "client", name, "serial", pki.SerialString(cert.SerialNumber))
		_ = raw.Close()
		return
	}

	sess, err := yamux.Server(tlsConn, transport.YamuxConfig())
	if err != nil {
		s.logger.Warn("yamux session failed", "remote", remote, "client", name, "error", err)
		_ = tlsConn.Close()
		return
	}
	cs := &clientSession{
		name:        name,
		serial:      pki.SerialString(cert.SerialNumber),
		session:     sess,
		exposes:     make(map[string]struct{}),
		streams:     make(chan struct{}, s.cfg.MaxStreams),
		remote:      remote,
		connectedAt: time.Now().UTC(),
	}
	defer func() {
		_ = sess.Close()
		s.unregister(cs)
		s.logger.Info("client disconnected", "client", name, "remote", remote)
	}()

	msg, ctrl, err := s.readHello(ctx, sess)
	if err != nil {
		s.logger.Warn("client registration failed", "client", name, "remote", remote, "error", err)
		return
	}
	defer ctrl.Close()
	if msg.Name != name {
		s.logger.Warn("client name does not match certificate CN", "cn", name, "claimed", msg.Name, "remote", remote)
		return
	}
	exposes := make(map[string]struct{}, len(msg.Exposes))
	if len(msg.Exposes) > 1024 {
		s.logger.Warn("too many exposed services", "client", name, "remote", remote)
		return
	}
	for _, service := range msg.Exposes {
		if !protocol.ValidServiceName(service) {
			s.logger.Warn("invalid exposed service name", "client", name, "service", service)
			return
		}
		exposes[service] = struct{}{}
	}
	cs.exposes = exposes

	old, err := s.register(cs)
	if err != nil {
		s.logger.Warn("client registration rejected", "client", name, "remote", remote, "error", err)
		_ = writeControlTo(ctrl, &protocol.Message{Type: protocol.TypeHelloAck, Error: err.Error()}, s.cfg.HandshakeTimeout)
		return
	}
	if old != nil {
		s.logger.Info("replacing stale client session", "client", name, "remote", remote)
		_ = old.session.Close()
	}
	ack := &protocol.Message{Type: protocol.TypeHelloAck}
	if s.cfg.Direct == "auto" {
		ack.Direct = true
		ack.UDPPort = s.directUDPPort()
	}
	if err := writeControlTo(ctrl, ack, s.cfg.HandshakeTimeout); err != nil {
		s.logger.Warn("send registration acknowledgement failed", "client", name, "error", err)
		return
	}
	// Registration is complete: from here on the session is bounded by
	// cfg.MaxClients, not by the unauthenticated handshake pool.
	releaseHandshake()
	_ = ctrl.Close()
	s.logger.Info("client registered", "client", name, "remote", remote, "services", len(exposes))
	s.notifyStatus()

	for {
		stream, err := sess.AcceptStream()
		if err != nil {
			if !errors.Is(err, yamux.ErrSessionShutdown) && !errors.Is(err, net.ErrClosed) {
				s.logger.Debug("session accept ended", "client", name, "error", err)
			}
			return
		}
		select {
		case cs.streams <- struct{}{}:
			s.notifyStreams()
			go func() {
				defer func() {
					<-cs.streams
					s.notifyStreams()
				}()
				s.handleBStream(ctx, cs, stream)
			}()
		default:
			s.logger.Warn("relay stream limit reached", "client", name)
			_ = stream.Close()
		}
	}
}

func (s *Server) readHello(ctx context.Context, sess *yamux.Session) (*protocol.Message, *yamux.Stream, error) {
	hsCtx, cancel := context.WithTimeout(ctx, s.cfg.HandshakeTimeout)
	defer cancel()
	stream, err := sess.AcceptStreamWithContext(hsCtx)
	if err != nil {
		return nil, nil, fmt.Errorf("accept control stream: %w", err)
	}
	_ = stream.SetDeadline(time.Now().Add(s.cfg.HandshakeTimeout))
	defer stream.SetDeadline(time.Time{})
	msg, err := protocol.ReadMessage(stream)
	if err != nil {
		_ = stream.Close()
		return nil, nil, err
	}
	if msg.Type != protocol.TypeHello {
		_ = stream.Close()
		return nil, nil, fmt.Errorf("expected hello, got %q", msg.Type)
	}
	if !protocol.ValidClientName(msg.Name) {
		_ = stream.Close()
		return nil, nil, fmt.Errorf("invalid client name %q", msg.Name)
	}
	return msg, stream, nil
}

func (s *Server) register(cs *clientSession) (*clientSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.sessions[cs.name]
	if old == nil && len(s.sessions) >= s.cfg.MaxClients {
		return nil, fmt.Errorf("maximum client count %d reached", s.cfg.MaxClients)
	}
	s.sessions[cs.name] = cs
	return old, nil
}

func (s *Server) unregister(cs *clientSession) {
	s.mu.Lock()
	removed := s.sessions[cs.name] == cs
	if removed {
		delete(s.sessions, cs.name)
	}
	s.mu.Unlock()
	if removed {
		s.notifyStatus()
	}
}

func (s *Server) lookup(name string) *clientSession {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessions[name]
}

func (s *Server) closeAll() {
	s.mu.Lock()
	sessions := make([]*clientSession, 0, len(s.sessions))
	for _, cs := range s.sessions {
		sessions = append(sessions, cs)
	}
	s.mu.Unlock()
	for _, cs := range sessions {
		_ = cs.session.Close()
	}
}

func (s *Server) handleBStream(ctx context.Context, from *clientSession, stream *yamux.Stream) {
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(s.cfg.HandshakeTimeout))
	msg, err := protocol.ReadMessage(stream)
	_ = stream.SetDeadline(time.Time{})
	if err != nil {
		s.logger.Warn("read relay request failed", "from", from.name, "error", err)
		return
	}
	if msg.Type == protocol.TypeDirectRequest {
		s.handleDirectSignaling(ctx, from, stream, msg)
		return
	}
	if msg.Type != protocol.TypeRelay {
		s.logger.Warn("unexpected relay message", "from", from.name, "type", msg.Type)
		_ = writeRelayError(stream, "unexpected message", s.cfg.HandshakeTimeout)
		return
	}
	if !protocol.ValidClientName(msg.Target) || !protocol.ValidServiceName(msg.Service) {
		_ = writeRelayError(stream, "invalid target or service", s.cfg.HandshakeTimeout)
		return
	}

	target := s.lookup(msg.Target)
	if target == nil {
		s.logger.Warn("relay target offline", "from", from.name, "target", msg.Target, "service", msg.Service)
		_ = writeRelayError(stream, "target offline", s.cfg.HandshakeTimeout)
		return
	}
	if _, ok := target.exposes[msg.Service]; !ok {
		s.logger.Warn("relay service not exposed", "from", from.name, "target", msg.Target, "service", msg.Service)
		_ = writeRelayError(stream, "service not exposed", s.cfg.HandshakeTimeout)
		return
	}

	upstream, err := target.session.OpenStream()
	if err != nil {
		s.logger.Warn("open upstream stream failed", "from", from.name, "target", msg.Target, "error", err)
		_ = writeRelayError(stream, "target unavailable", s.cfg.HandshakeTimeout)
		return
	}
	defer upstream.Close()
	open := &protocol.Message{Type: protocol.TypeOpen, From: from.name, Service: msg.Service}
	if err := writeControlTo(upstream, open, s.cfg.HandshakeTimeout); err != nil {
		s.logger.Warn("contact target failed", "from", from.name, "target", msg.Target, "error", err)
		_ = writeRelayError(stream, "target unavailable", s.cfg.HandshakeTimeout)
		return
	}
	if err := writeControlTo(stream, &protocol.Message{Type: protocol.TypeRelayAck}, s.cfg.HandshakeTimeout); err != nil {
		s.logger.Debug("send relay ack failed", "from", from.name, "error", err)
		return
	}
	s.logger.Info("relay started", "from", from.name, "target", msg.Target, "service", msg.Service)
	started := time.Now()
	res := proxy.Relay(upstream, stream)
	s.logger.Info("relay finished",
		"from", from.name,
		"target", msg.Target,
		"service", msg.Service,
		"from_bytes", res.FromB,
		"to_bytes", res.FromA,
		"duration", time.Since(started).Round(time.Millisecond).String(),
		"error", res.Err,
	)
}

func writeRelayError(stream net.Conn, message string, timeout time.Duration) error {
	return writeControlTo(stream, &protocol.Message{Type: protocol.TypeRelayAck, Error: message}, timeout)
}

func writeControlTo(conn net.Conn, msg *protocol.Message, timeout time.Duration) error {
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	defer conn.SetWriteDeadline(time.Time{})
	return protocol.WriteMessage(conn, msg)
}
