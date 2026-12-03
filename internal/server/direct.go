package server

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/quic-go/quic-go"

	"gogogo/internal/protocol"
	"gogogo/internal/transport"
)

const (
	// directSignalTTL bounds one complete offer/answer exchange. A stalled
	// client must not pin relay streams or the target's accept loop.
	directSignalTTL = 12 * time.Second
	// directSignalsPerMinute bounds direct signaling per client. Successful
	// direct paths are long-lived, so normal use is far below this.
	directSignalsPerMinute = 60
	// maxObserverHandshakes bounds concurrent reflexive-address probes.
	maxObserverHandshakes = 32
	// observerTTL bounds one reflexive-address probe.
	observerTTL = 5 * time.Second
)

// startDirectObserver binds the relay's UDP socket and QUIC listener used only
// to observe client source addresses. Failure is not fatal: the relay keeps
// serving relay traffic and simply stops advertising direct support.
func (s *Server) startDirectObserver(ctx context.Context, tcpAddr net.Addr) {
	if s.cfg.Direct != "auto" {
		return
	}
	listen := s.cfg.UDPListen
	if listen == "" {
		host, port, ok := splitListenerAddr(tcpAddr)
		if !ok {
			s.logger.Warn("cannot derive direct UDP listen address", "tcp", tcpAddr.String())
			return
		}
		listen = net.JoinHostPort(host, port)
	}
	addr, err := net.ResolveUDPAddr("udp", listen)
	if err != nil {
		s.logger.Warn("resolve direct UDP listen address failed", "addr", listen, "error", err)
		return
	}
	udp, err := net.ListenUDP("udp", addr)
	if err != nil {
		s.logger.Warn("direct UDP listen failed; continuing relay-only", "addr", listen, "error", err)
		return
	}
	tlsConfig, err := transport.STUNServerTLS(s.cfg.CertFile, s.cfg.KeyFile, s.cfg.ClientCAFile)
	if err != nil {
		_ = udp.Close()
		s.logger.Warn("direct observer TLS setup failed; continuing relay-only", "error", err)
		return
	}
	tr := transport.NewQUICTransport(udp)
	ln, err := tr.Listen(tlsConfig, transport.STUNQUICConfig())
	if err != nil {
		_ = tr.Close()
		s.logger.Warn("direct observer QUIC listen failed; continuing relay-only", "error", err)
		return
	}
	s.setDirectPort(strconv.Itoa(udp.LocalAddr().(*net.UDPAddr).Port))
	s.logger.Info("direct address observer listening", "addr", udp.LocalAddr().String())

	go func() {
		<-ctx.Done()
		_ = ln.Close()
		_ = tr.Close()
	}()
	go s.acceptObserver(ctx, ln)
}

func splitListenerAddr(addr net.Addr) (string, string, bool) {
	if tcp, ok := addr.(*net.TCPAddr); ok {
		host := ""
		if tcp.IP != nil {
			host = tcp.IP.String()
		}
		return host, strconv.Itoa(tcp.Port), true
	}
	host, port, err := net.SplitHostPort(addr.String())
	if err != nil {
		return "", "", false
	}
	return host, port, true
}

func (s *Server) setDirectPort(port string) {
	s.directMu.Lock()
	s.directPort = port
	s.directMu.Unlock()
}

func (s *Server) directUDPPort() string {
	s.directMu.RLock()
	defer s.directMu.RUnlock()
	return s.directPort
}

func (s *Server) acceptObserver(ctx context.Context, ln *quic.Listener) {
	slots := make(chan struct{}, maxObserverHandshakes)
	for {
		conn, err := ln.Accept(ctx)
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				s.handleObserver(ctx, conn)
			}()
		default:
			_ = conn.CloseWithError(0, "observer busy")
		}
	}
}

// handleObserver returns the peer's UDP source address. The client uses the
// same socket for direct connections, so this is its server-reflexive
// candidate. The connection is authenticated by mTLS like every other gogogo
// endpoint.
func (s *Server) handleObserver(ctx context.Context, conn *quic.Conn) {
	defer conn.CloseWithError(0, "")
	state := conn.ConnectionState()
	if state.TLS.NegotiatedProtocol != transport.STUNALPN {
		return
	}
	name, err := transport.PeerName(state.TLS)
	if err != nil || !protocol.ValidClientName(name) {
		return
	}
	if len(s.cfg.AllowedClients) > 0 {
		if _, ok := s.cfg.AllowedClients[name]; !ok {
			return
		}
	}
	cert, err := transport.PeerCertificate(state.TLS)
	if err != nil || transport.IsRevoked(cert, s.cfg.RevokedSerials) {
		return
	}

	hsCtx, cancel := context.WithTimeout(ctx, observerTTL)
	defer cancel()
	stream, err := conn.AcceptStream(hsCtx)
	if err != nil {
		return
	}
	defer stream.Close()
	_ = stream.SetWriteDeadline(time.Now().Add(observerTTL))
	if _, err := fmt.Fprintln(stream, conn.RemoteAddr().String()); err != nil {
		stream.CancelWrite(0)
		return
	}
}

// handleDirectSignaling performs the relay-side half of the direct candidate
// exchange. Both endpoints are authenticated sessions, the relay derives the
// requester identity itself, and every message is checked for type, identity
// and signal ID before it is forwarded. Candidates are normalized before they
// leave the relay, so malformed or oversized lists never reach a peer.
func (s *Server) handleDirectSignaling(_ context.Context, from *clientSession, stream *yamux.Stream, req *protocol.Message) {
	defer stream.Close()
	deadline := time.Now().Add(directSignalTTL)
	_ = stream.SetDeadline(deadline)

	fail := func(target, id, reason string) {
		_ = writeControlTo(stream, &protocol.Message{
			Type:   protocol.TypeDirectOffer,
			From:   target,
			To:     from.name,
			ID:     id,
			Accept: false,
			Error:  reason,
		}, directSignalTTL)
	}

	if s.cfg.Direct != "auto" {
		fail(req.Target, req.ID, "direct connectivity disabled")
		return
	}
	if !from.allowDirectSignal(time.Now()) {
		s.logger.Warn("direct signaling rate limit reached", "from", from.name)
		fail(req.Target, req.ID, "direct signaling rate limit reached")
		return
	}
	if !protocol.ValidClientName(req.Target) || !protocol.ValidServiceName(req.Service) ||
		!protocol.ValidSignalID(req.ID) || req.Target == from.name {
		fail(req.Target, req.ID, "invalid direct request")
		return
	}

	target := s.lookup(req.Target)
	if target == nil {
		fail(req.Target, req.ID, "target offline")
		return
	}
	if _, ok := target.exposes[req.Service]; !ok {
		fail(req.Target, req.ID, "service not exposed")
		return
	}

	upstream, err := target.session.OpenStream()
	if err != nil {
		fail(req.Target, req.ID, "target unavailable")
		return
	}
	defer upstream.Close()
	_ = upstream.SetDeadline(deadline)

	out := &protocol.Message{
		Type:    protocol.TypeDirectRequest,
		From:    from.name,
		To:      target.name,
		Service: req.Service,
		ID:      req.ID,
		Serial:  from.serial,
	}
	if err := writeControlTo(upstream, out, directSignalTTL); err != nil {
		fail(req.Target, req.ID, "target unavailable")
		return
	}
	offer, err := readControlTo(upstream, deadline)
	if err != nil {
		fail(req.Target, req.ID, "target did not answer direct signaling")
		return
	}
	if offer.Type != protocol.TypeDirectOffer || offer.From != target.name ||
		offer.To != from.name || offer.ID != req.ID {
		s.logger.Warn("invalid direct offer from target", "from", from.name, "target", target.name)
		fail(req.Target, req.ID, "invalid direct offer")
		return
	}
	if offer.Accept {
		candidates, err := protocol.NormalizeCandidates(offer.Candidates)
		if err != nil || len(candidates) == 0 {
			s.logger.Warn("target supplied invalid direct candidates", "from", from.name, "target", target.name, "error", err)
			fail(req.Target, req.ID, "invalid direct candidates")
			return
		}
		offer.Candidates = candidates
	} else {
		offer.Candidates = nil
		if offer.Error == "" {
			offer.Error = "target declined direct connectivity"
		}
	}
	if err := writeControlTo(stream, offer, directSignalTTL); err != nil {
		return
	}
	if !offer.Accept {
		s.logger.Debug("direct signaling declined", "from", from.name, "target", target.name, "service", req.Service, "reason", offer.Error)
		return
	}

	answer, err := readControlTo(stream, deadline)
	if err != nil {
		return
	}
	if answer.Type != protocol.TypeDirectAnswer || answer.From != from.name ||
		answer.To != target.name || answer.ID != req.ID {
		s.logger.Warn("invalid direct answer from requester", "from", from.name, "target", target.name)
		return
	}
	candidates, err := protocol.NormalizeCandidates(answer.Candidates)
	if err != nil || len(candidates) == 0 {
		s.logger.Warn("requester supplied invalid direct candidates", "from", from.name, "target", target.name, "error", err)
		_ = writeControlTo(upstream, &protocol.Message{
			Type: protocol.TypeDirectAnswer, From: target.name, To: from.name,
			ID: req.ID, Error: "invalid candidates",
		}, directSignalTTL)
		return
	}
	answer.Candidates = candidates
	if err := writeControlTo(upstream, answer, directSignalTTL); err != nil {
		return
	}

	ack, err := readControlTo(upstream, deadline)
	if err != nil || ack.Type != protocol.TypeDirectAnswer || !ack.Accept ||
		ack.From != target.name || ack.To != from.name || ack.ID != req.ID {
		return
	}
	ack.Candidates = nil
	_ = writeControlTo(stream, ack, directSignalTTL)
	s.logger.Debug("direct signaling exchanged", "from", from.name, "target", target.name, "service", req.Service)
}

func readControlTo(conn net.Conn, deadline time.Time) (*protocol.Message, error) {
	_ = conn.SetReadDeadline(deadline)
	defer conn.SetReadDeadline(time.Time{})
	msg, err := protocol.ReadMessage(conn)
	if err != nil {
		return nil, fmt.Errorf("read control: %w", err)
	}
	return msg, nil
}

func (cs *clientSession) allowDirectSignal(now time.Time) bool {
	cs.signalMu.Lock()
	defer cs.signalMu.Unlock()
	if cs.signalWindow.IsZero() || now.Sub(cs.signalWindow) >= time.Minute {
		cs.signalWindow = now
		cs.signalCount = 0
	}
	if cs.signalCount >= directSignalsPerMinute {
		return false
	}
	cs.signalCount++
	return true
}
