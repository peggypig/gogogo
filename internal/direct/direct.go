// Package direct implements transparent peer-to-peer QUIC connectivity. A
// manager listens on one UDP socket, learns host and server-reflexive
// candidates, exchanges them through relay signaling, punches NAT mappings,
// and exposes a stream interface that the client can use instead of a relay
// stream. Failure is never fatal: callers fall back to the relay.
package direct

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"gogogo/internal/pki"
	"gogogo/internal/protocol"
	"gogogo/internal/transport"
)

// ErrUnavailable means no healthy direct connection exists for the peer.
var ErrUnavailable = errors.New("direct path unavailable")

const (
	// helloTimeout bounds the application-level hello on a fresh QUIC
	// connection.
	helloTimeout = 5 * time.Second
	// dialTimeout bounds a single candidate probe.
	dialTimeout = 4 * time.Second
	// probeWindow bounds one full candidate round.
	probeWindow = 6 * time.Second
	// fallbackHelloDelay lets the preferred initiator's dial win before the
	// other side tries its own outgoing connection.
	fallbackHelloDelay = 2 * time.Second
	// maxPendingIncoming bounds half-open direct connections.
	maxPendingIncoming = 64
)

// Config describes a direct manager. TLS configurations are built by the
// caller so certificate validation happens once, in client.New.
type Config struct {
	LocalName      string
	Listen         string
	ConnectTimeout time.Duration
	MaxStreams     int
	Logger         *slog.Logger

	DirectServerTLS *tls.Config
	DirectClientTLS *tls.Config
	STUNClientTLS   *tls.Config

	RevokedSerials map[string]struct{}
	OnStream       func(peer string, conn net.Conn)
}

// Manager owns the UDP socket, QUIC listener, candidate state and selected
// peer connections.
type Manager struct {
	cfg Config

	ctx    context.Context
	cancel context.CancelFunc

	udp *net.UDPConn
	tr  *quic.Transport
	ln  *quic.Listener

	host     []string
	pending  chan struct{}
	streams  chan struct{}
	started  bool
	startMu  sync.Mutex
	conns    map[*quic.Conn]struct{}
	connsMu  sync.Mutex
	closed   bool
	closedMu sync.Mutex

	mu       sync.Mutex
	observed string
	peers    map[string]*peerState
}

type peerState struct {
	candidates []string
	conn       *quic.Conn
	ready      chan struct{}
	probing    bool
}

// New validates the manager configuration. Start performs the actual bind.
func New(cfg Config) (*Manager, error) {
	if !protocol.ValidClientName(cfg.LocalName) {
		return nil, fmt.Errorf("invalid local name %q", cfg.LocalName)
	}
	if cfg.DirectServerTLS == nil || cfg.DirectClientTLS == nil {
		return nil, errors.New("direct TLS configuration is required")
	}
	if cfg.Listen == "" {
		cfg.Listen = ":0"
	}
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = 10 * time.Second
	}
	if cfg.MaxStreams <= 0 {
		cfg.MaxStreams = 256
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Manager{
		cfg:     cfg,
		pending: make(chan struct{}, maxPendingIncoming),
		streams: make(chan struct{}, cfg.MaxStreams),
		conns:   make(map[*quic.Conn]struct{}),
		peers:   make(map[string]*peerState),
	}, nil
}

// Start binds the UDP socket and starts accepting direct connections. A bind
// failure is returned so the client can disable direct mode and stay on the
// relay.
func (m *Manager) Start(parent context.Context) error {
	m.startMu.Lock()
	defer m.startMu.Unlock()
	if m.started {
		return errors.New("direct manager already started")
	}
	m.closedMu.Lock()
	if m.closed {
		m.closedMu.Unlock()
		return errors.New("direct manager closed")
	}
	m.closedMu.Unlock()

	addr, err := net.ResolveUDPAddr("udp", m.cfg.Listen)
	if err != nil {
		return fmt.Errorf("resolve direct listen address: %w", err)
	}
	udp, err := net.ListenUDP("udp", addr)
	if err != nil {
		return fmt.Errorf("listen direct UDP %s: %w", m.cfg.Listen, err)
	}
	tr := transport.NewQUICTransport(udp)
	ln, err := tr.Listen(m.cfg.DirectServerTLS, transport.DirectQUICConfig())
	if err != nil {
		_ = tr.Close()
		return fmt.Errorf("listen direct QUIC: %w", err)
	}
	m.udp = udp
	m.tr = tr
	m.ln = ln
	m.host = hostCandidates(udp)
	m.ctx, m.cancel = context.WithCancel(parent)
	m.started = true
	go m.acceptLoop()
	m.cfg.Logger.Info("direct listening", "addr", udp.LocalAddr().String(), "candidates", len(m.host))
	return nil
}

// Close stops the listener and all direct connections.
func (m *Manager) Close() error {
	m.closedMu.Lock()
	if m.closed {
		m.closedMu.Unlock()
		return nil
	}
	m.closed = true
	m.closedMu.Unlock()

	if m.cancel != nil {
		m.cancel()
	}
	if m.ln != nil {
		_ = m.ln.Close()
	}
	m.connsMu.Lock()
	conns := make([]*quic.Conn, 0, len(m.conns))
	for conn := range m.conns {
		conns = append(conns, conn)
	}
	m.connsMu.Unlock()
	for _, conn := range conns {
		_ = conn.CloseWithError(0, "shutdown")
	}
	if m.tr != nil {
		return m.tr.Close()
	}
	return nil
}

// Candidates returns the current host and reflexive candidates, normalized.
func (m *Manager) Candidates() []string {
	m.mu.Lock()
	observed := m.observed
	m.mu.Unlock()
	out := append([]string(nil), m.host...)
	if observed != "" {
		out = append(out, observed)
	}
	normalized, err := protocol.NormalizeCandidates(out)
	if err != nil {
		return nil
	}
	return normalized
}

// SetObserved installs the server-reflexive candidate learned from the relay.
func (m *Manager) SetObserved(candidate string) {
	if !protocol.ValidCandidate(candidate) {
		return
	}
	host, port, _ := net.SplitHostPort(candidate)
	normalized := net.JoinHostPort(net.ParseIP(host).String(), port)
	m.mu.Lock()
	changed := m.observed != normalized
	m.observed = normalized
	m.mu.Unlock()
	if changed {
		m.cfg.Logger.Debug("reflexive candidate updated")
	}
}

// Observed returns the last server-reflexive candidate.
func (m *Manager) Observed() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.observed
}

// GatherReflexive asks the relay's QUIC address observer for this socket's
// public address. The probe uses the same UDP socket as direct connections, so
// the observed mapping is the one peers can actually reach.
func (m *Manager) GatherReflexive(ctx context.Context, relayAddr string) (string, error) {
	if m.tr == nil || m.cfg.STUNClientTLS == nil {
		return "", errors.New("direct transport is not started")
	}
	addr, err := net.ResolveUDPAddr("udp", relayAddr)
	if err != nil {
		return "", fmt.Errorf("resolve relay UDP address: %w", err)
	}
	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	conn, err := m.tr.Dial(dialCtx, addr, m.cfg.STUNClientTLS.Clone(), transport.STUNQUICConfig())
	if err != nil {
		return "", fmt.Errorf("STUN dial: %w", err)
	}
	defer conn.CloseWithError(0, "")
	stream, err := conn.OpenStreamSync(dialCtx)
	if err != nil {
		return "", fmt.Errorf("STUN stream: %w", err)
	}
	_ = stream.SetDeadline(time.Now().Add(helloTimeout))
	data, err := io.ReadAll(io.LimitReader(stream, 256))
	if err != nil {
		return "", fmt.Errorf("STUN response: %w", err)
	}
	observed := strings.TrimSpace(string(data))
	if !protocol.ValidCandidate(observed) {
		return "", fmt.Errorf("STUN returned invalid address %q", observed)
	}
	return observed, nil
}

// SetCandidates updates a peer's candidates and starts a background probe when
// needed. Repeating the same candidates is cheap.
func (m *Manager) SetCandidates(peer string, candidates []string) {
	if !protocol.ValidClientName(peer) || peer == m.cfg.LocalName {
		return
	}
	normalized, err := protocol.NormalizeCandidates(candidates)
	if err != nil {
		m.cfg.Logger.Debug("rejecting invalid candidates", "peer", peer, "error", err)
		return
	}
	if len(normalized) == 0 {
		return
	}
	m.mu.Lock()
	ps := m.peerLocked(peer)
	ps.candidates = normalized
	alive := ps.conn != nil && ps.conn.Context().Err() == nil
	if alive {
		m.mu.Unlock()
		return
	}
	ps.conn = nil
	if ps.probing {
		m.mu.Unlock()
		return
	}
	ps.probing = true
	m.mu.Unlock()

	go m.probe(peer)
}

// Ready reports whether a healthy selected connection exists.
func (m *Manager) Ready(peer string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	ps := m.peers[peer]
	return ps != nil && ps.conn != nil && ps.conn.Context().Err() == nil
}

// WaitReady blocks until a healthy connection for peer is selected or ctx
// ends. It lets the client's background signaling loop watch a probe without
// exposing any timing to local forward connections.
func (m *Manager) WaitReady(ctx context.Context, peer string) bool {
	return m.waitReady(ctx, peer)
}

// OpenStream opens a bidirectional stream on the selected peer connection.
func (m *Manager) OpenStream(ctx context.Context, peer string) (net.Conn, error) {
	m.mu.Lock()
	ps := m.peers[peer]
	var conn *quic.Conn
	if ps != nil {
		conn = ps.conn
	}
	m.mu.Unlock()
	if conn == nil || conn.Context().Err() != nil {
		return nil, ErrUnavailable
	}
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		m.dropConn(peer, conn)
		return nil, fmt.Errorf("open direct stream: %w", err)
	}
	return newStreamConn(stream, conn), nil
}

// Drop closes the selected connection for peer, if any.
func (m *Manager) Drop(peer string) {
	m.mu.Lock()
	ps := m.peers[peer]
	var conn *quic.Conn
	if ps != nil {
		conn = ps.conn
	}
	m.mu.Unlock()
	if conn != nil {
		m.dropConn(peer, conn)
	}
}

// waitReady waits until a peer connection is selected or ctx ends.
func (m *Manager) waitReady(ctx context.Context, peer string) bool {
	for {
		m.mu.Lock()
		ps := m.peerLocked(peer)
		conn := ps.conn
		ready := ps.ready
		m.mu.Unlock()
		if conn != nil && conn.Context().Err() == nil {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-ready:
		}
	}
}

func (m *Manager) peerLocked(peer string) *peerState {
	ps := m.peers[peer]
	if ps == nil {
		ps = &peerState{ready: make(chan struct{})}
		m.peers[peer] = ps
	}
	return ps
}

func (m *Manager) probe(peer string) {
	defer func() {
		m.mu.Lock()
		if ps := m.peers[peer]; ps != nil {
			ps.probing = false
		}
		m.mu.Unlock()
	}()

	m.mu.Lock()
	ps := m.peers[peer]
	if ps == nil || len(ps.candidates) == 0 {
		m.mu.Unlock()
		return
	}
	candidates := append([]string(nil), ps.candidates...)
	alive := ps.conn != nil && ps.conn.Context().Err() == nil
	m.mu.Unlock()
	if alive {
		return
	}

	ctx, cancel := context.WithTimeout(m.ctx, probeWindow)
	defer cancel()
	preferred := m.cfg.LocalName < peer
	var wg sync.WaitGroup
	for _, candidate := range candidates {
		wg.Add(1)
		go func(candidate string) {
			defer wg.Done()
			m.dialCandidate(ctx, peer, candidate, preferred)
		}(candidate)
	}
	wg.Wait()
}

func (m *Manager) dialCandidate(ctx context.Context, peer, candidate string, preferred bool) {
	addr, err := net.ResolveUDPAddr("udp", candidate)
	if err != nil {
		return
	}
	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	tlsConf := m.cfg.DirectClientTLS.Clone()
	tlsConf.ServerName = peer + transport.InternalSuffix
	conn, err := m.tr.Dial(dialCtx, addr, tlsConf, transport.DirectQUICConfig())
	if err != nil {
		return
	}
	if err := m.verifyPeer(conn, peer); err != nil {
		_ = conn.CloseWithError(0, "peer verification")
		return
	}
	m.trackConn(conn)
	defer m.untrackConn(conn)

	if preferred {
		m.sendHello(peer, conn)
		return
	}
	// Punching only: keep the mapping alive long enough for the preferred
	// side's dial, then close. If the preferred side never arrives, try our
	// own hello as a fallback.
	waitCtx, waitCancel := context.WithTimeout(m.ctx, fallbackHelloDelay)
	ready := m.waitReady(waitCtx, peer)
	waitCancel()
	if ready {
		_ = conn.CloseWithError(0, "punch complete")
		return
	}
	m.sendHello(peer, conn)
}

func (m *Manager) sendHello(peer string, conn *quic.Conn) {
	ctx, cancel := context.WithTimeout(m.ctx, helloTimeout)
	defer cancel()
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		_ = conn.CloseWithError(0, "hello failed")
		return
	}
	_ = stream.SetDeadline(time.Now().Add(helloTimeout))
	msg := &protocol.Message{Type: protocol.TypeDirectHello, From: m.cfg.LocalName, To: peer}
	if err := protocol.WriteMessage(stream, msg); err != nil {
		_ = stream.Close()
		_ = conn.CloseWithError(0, "hello failed")
		return
	}
	ack, err := protocol.ReadMessage(stream)
	_ = stream.Close()
	if err != nil || ack.Type != protocol.TypeDirectHelloAck || ack.Error != "" {
		_ = conn.CloseWithError(0, "hello rejected")
		return
	}
	if !m.selectConn(peer, conn) {
		_ = conn.CloseWithError(0, "duplicate")
	}
}

func (m *Manager) acceptLoop() {
	for {
		conn, err := m.ln.Accept(m.ctx)
		if err != nil {
			return
		}
		select {
		case m.pending <- struct{}{}:
			go func() {
				defer func() { <-m.pending }()
				m.handleIncoming(conn)
			}()
		default:
			_ = conn.CloseWithError(0, "too many pending connections")
		}
	}
}

func (m *Manager) handleIncoming(conn *quic.Conn) {
	peer, err := transport.PeerName(conn.ConnectionState().TLS)
	if err != nil || !protocol.ValidClientName(peer) || peer == m.cfg.LocalName {
		_ = conn.CloseWithError(0, "invalid peer")
		return
	}
	if err := m.verifyPeer(conn, peer); err != nil {
		_ = conn.CloseWithError(0, "peer verification")
		return
	}
	m.trackConn(conn)
	defer m.untrackConn(conn)

	ctx, cancel := context.WithTimeout(m.ctx, helloTimeout)
	defer cancel()
	stream, err := conn.AcceptStream(ctx)
	if err != nil {
		_ = conn.CloseWithError(0, "no hello")
		return
	}
	_ = stream.SetDeadline(time.Now().Add(helloTimeout))
	msg, err := protocol.ReadMessage(stream)
	if err != nil || msg.Type != protocol.TypeDirectHello || msg.From != peer || msg.To != m.cfg.LocalName {
		_ = stream.Close()
		_ = conn.CloseWithError(0, "bad hello")
		return
	}
	if err := protocol.WriteMessage(stream, &protocol.Message{Type: protocol.TypeDirectHelloAck}); err != nil {
		_ = stream.Close()
		_ = conn.CloseWithError(0, "hello ack failed")
		return
	}
	_ = stream.Close()
	if !m.selectConn(peer, conn) {
		_ = conn.CloseWithError(0, "duplicate")
	}
}

func (m *Manager) selectConn(peer string, conn *quic.Conn) bool {
	m.mu.Lock()
	ps := m.peerLocked(peer)
	if ps.conn != nil && ps.conn.Context().Err() == nil {
		m.mu.Unlock()
		return false
	}
	old := ps.conn
	ps.conn = conn
	close(ps.ready)
	m.mu.Unlock()
	if old != nil {
		_ = old.CloseWithError(0, "replaced")
	}
	m.cfg.Logger.Info("direct path ready", "peer", peer, "remote", conn.RemoteAddr().String())
	go m.acceptStreams(peer, conn)
	return true
}

func (m *Manager) acceptStreams(peer string, conn *quic.Conn) {
	defer m.dropConn(peer, conn)
	for {
		stream, err := conn.AcceptStream(m.ctx)
		if err != nil {
			return
		}
		select {
		case m.streams <- struct{}{}:
			go func() {
				defer func() { <-m.streams }()
				if m.cfg.OnStream != nil {
					m.cfg.OnStream(peer, newStreamConn(stream, conn))
					return
				}
				_ = stream.Close()
			}()
		default:
			m.cfg.Logger.Warn("direct stream limit reached", "peer", peer)
			_ = stream.Close()
		}
	}
}

func (m *Manager) dropConn(peer string, conn *quic.Conn) {
	m.mu.Lock()
	ps := m.peers[peer]
	wasSelected := ps != nil && ps.conn == conn
	if wasSelected {
		ps.conn = nil
		ps.ready = make(chan struct{})
	}
	m.mu.Unlock()
	_ = conn.CloseWithError(0, "closed")
	if wasSelected {
		m.cfg.Logger.Info("direct path lost", "peer", peer)
	}
}

func (m *Manager) verifyPeer(conn *quic.Conn, peer string) error {
	state := conn.ConnectionState()
	if state.TLS.NegotiatedProtocol != transport.DirectALPN {
		return fmt.Errorf("unexpected ALPN %q", state.TLS.NegotiatedProtocol)
	}
	name, err := transport.PeerName(state.TLS)
	if err != nil {
		return err
	}
	if name != peer {
		return fmt.Errorf("peer CN %q does not match %q", name, peer)
	}
	cert, err := transport.PeerCertificate(state.TLS)
	if err != nil {
		return err
	}
	if transport.IsRevoked(cert, m.cfg.RevokedSerials) {
		return fmt.Errorf("peer certificate %s is revoked", pki.SerialString(cert.SerialNumber))
	}
	return nil
}

func (m *Manager) trackConn(conn *quic.Conn) {
	m.connsMu.Lock()
	m.conns[conn] = struct{}{}
	m.connsMu.Unlock()
}

func (m *Manager) untrackConn(conn *quic.Conn) {
	m.connsMu.Lock()
	delete(m.conns, conn)
	m.connsMu.Unlock()
}

// hostCandidates enumerates addresses that share the QUIC socket's port.
// Loopback addresses are omitted: peers reject them so one node cannot make
// another probe its own local services. A nil result means direct connections
// have no usable local candidate and fall back to the relay.
func hostCandidates(conn *net.UDPConn) []string {
	la, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || la.Port == 0 {
		return nil
	}
	port := strconv.Itoa(la.Port)
	var ips []net.IP

	if !la.IP.IsUnspecified() {
		if !la.IP.IsLoopback() {
			ips = append(ips, la.IP)
		}
	} else {
		ipv4Only := la.IP.To4() != nil
		ifaces, err := net.Interfaces()
		if err == nil {
			for _, iface := range ifaces {
				addrs, err := iface.Addrs()
				if err != nil {
					continue
				}
				for _, a := range addrs {
					var ip net.IP
					switch v := a.(type) {
					case *net.IPNet:
						ip = v.IP
					case *net.IPAddr:
						ip = v.IP
					default:
						continue
					}
					if ip == nil || ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() ||
						ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
						continue
					}
					if ipv4Only && ip.To4() == nil {
						continue
					}
					ips = append(ips, ip)
				}
			}
		}
	}

	seen := make(map[string]struct{}, len(ips))
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
		candidate := net.JoinHostPort(ip.String(), port)
		if _, ok := seen[candidate]; ok {
			continue
		}
		seen[candidate] = struct{}{}
		out = append(out, candidate)
	}
	sort.Strings(out)
	return out
}

// streamConn adapts a QUIC stream to net.Conn for tls.Conn and proxy.Relay.
type streamConn struct {
	*quic.Stream
	local  net.Addr
	remote net.Addr
}

func newStreamConn(stream *quic.Stream, conn *quic.Conn) *streamConn {
	return &streamConn{Stream: stream, local: conn.LocalAddr(), remote: conn.RemoteAddr()}
}

func (s *streamConn) LocalAddr() net.Addr  { return s.local }
func (s *streamConn) RemoteAddr() net.Addr { return s.remote }

// Close closes both directions. quic.Stream.Close only closes the send side;
// net.Conn callers expect a full close.
func (s *streamConn) Close() error {
	s.Stream.CancelRead(0)
	return s.Stream.Close()
}

// CloseWrite sends FIN without tearing down the receive side, preserving
// TCP half-close semantics across the direct path.
func (s *streamConn) CloseWrite() error {
	return s.Stream.Close()
}
