package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/yamux"

	"gogogo/internal/config"
	"gogogo/internal/pki"
	"gogogo/internal/protocol"
	"gogogo/internal/proxy"
	"gogogo/internal/transport"
)

const (
	// directSignalTimeout bounds one complete offer/answer exchange.
	directSignalTimeout = 10 * time.Second
	// directProbeTimeout bounds the wait for a usable QUIC connection after
	// candidates are exchanged. It stays off the local connection path.
	directProbeTimeout = 8 * time.Second
	// directOpenTimeout bounds a per-connection attempt on an already-ready
	// path. A ready path has already completed a probe handshake, so this only
	// has to cover one inner-TLS handshake plus the open acknowledgement. If
	// the path died since the readiness check, the local connection falls back
	// to the relay within this bound instead of stalling for ConnectTimeout.
	directOpenTimeout = 3 * time.Second
	// directRetryInitial and directRetryMax bound background retries. Direct
	// connectivity is an optimization, so failures must stay quiet and cheap.
	directRetryInitial = 3 * time.Second
	directRetryMax     = time.Minute
	// directMonitorInterval is how often a ready path is re-checked.
	directMonitorInterval = 3 * time.Second
	// reflexiveRefreshInterval keeps the NAT mapping warm and follows address
	// changes without any relay traffic beyond the small observer handshake.
	reflexiveRefreshInterval = 30 * time.Second
	// directCapabilityPoll bounds how often a client re-checks a relay that
	// does not support direct connectivity.
	directCapabilityPoll = 5 * time.Second
)

// StartDirectWorkers launches background direct path negotiation for each
// configured forward. Local connections never wait for these workers: they use
// the relay immediately and switch only once a path is already ready.
func (c *Client) startDirectWorkers(ctx context.Context) {
	if c.direct == nil || !c.directUp.Load() {
		return
	}
	go c.reflexiveLoop(ctx)
	seen := make(map[string]struct{})
	for _, fwd := range c.cfg.Forwards {
		key := fwd.Target + "\x00" + fwd.Service
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		go c.directLoop(ctx, fwd.Target, fwd.Service)
	}
}

func (c *Client) directLoop(ctx context.Context, target, service string) {
	backoff := directRetryInitial
	for {
		if ctx.Err() != nil {
			return
		}
		if c.direct == nil || !c.directUp.Load() {
			return
		}
		if c.direct.Ready(target) {
			if !sleepContext(ctx, directMonitorInterval) {
				return
			}
			continue
		}

		sess, err := c.waitSession(ctx)
		if err != nil {
			return
		}
		enabled, port := c.relayFeatures()
		if !enabled {
			if !sleepContext(ctx, directCapabilityPoll) {
				return
			}
			continue
		}
		if port != "" {
			if err := c.refreshReflexive(ctx); err != nil {
				c.logger.Debug("reflexive address refresh failed", "error", err)
			}
		}

		candidates, err := c.signalDirect(sess, target, service)
		if err != nil {
			if sess.IsClosed() {
				continue
			}
			c.logger.Debug("direct negotiation failed; relay remains available",
				"target", target, "service", service, "error", err)
			if !sleepContext(ctx, jitter(backoff)) {
				return
			}
			backoff *= 2
			if backoff > directRetryMax {
				backoff = directRetryMax
			}
			continue
		}

		c.direct.SetCandidates(target, candidates)
		waitCtx, cancel := context.WithTimeout(ctx, directProbeTimeout)
		ready := c.direct.WaitReady(waitCtx, target)
		cancel()
		if !ready {
			c.logger.Debug("direct probe timed out; relay remains available", "target", target)
			c.direct.Drop(target)
			if !sleepContext(ctx, jitter(backoff)) {
				return
			}
			backoff *= 2
			if backoff > directRetryMax {
				backoff = directRetryMax
			}
			continue
		}

		backoff = directRetryInitial
		for c.direct.Ready(target) {
			if !sleepContext(ctx, directMonitorInterval) {
				return
			}
		}
		c.logger.Debug("direct path lost; re-negotiating", "target", target)
	}
}

// signalDirect exchanges candidates through the authenticated relay session.
// The relay derives both identities from the TLS sessions and validates every
// message, so candidates cannot be attributed to a different client.
func (c *Client) signalDirect(sess *yamux.Session, target, service string) ([]string, error) {
	if target == c.cfg.Name {
		return nil, errors.New("direct target is the local client")
	}
	id, err := protocol.NewSignalID()
	if err != nil {
		return nil, err
	}
	stream, err := sess.OpenStream()
	if err != nil {
		return nil, fmt.Errorf("open signaling stream: %w", err)
	}
	defer stream.Close()
	deadline := time.Now().Add(directSignalTimeout)
	_ = stream.SetDeadline(deadline)
	defer stream.SetDeadline(time.Time{})

	req := &protocol.Message{Type: protocol.TypeDirectRequest, Target: target, Service: service, ID: id}
	if err := protocol.WriteMessage(stream, req); err != nil {
		return nil, fmt.Errorf("send direct request: %w", err)
	}
	offer, err := protocol.ReadMessage(stream)
	if err != nil {
		return nil, fmt.Errorf("read direct offer: %w", err)
	}
	if offer.Type != protocol.TypeDirectOffer || offer.From != target ||
		offer.To != c.cfg.Name || offer.ID != id {
		return nil, errors.New("invalid direct offer")
	}
	if offer.Error != "" {
		return nil, errors.New(offer.Error)
	}
	if !offer.Accept {
		return nil, errors.New("direct offer not accepted")
	}
	candidates, err := protocol.NormalizeCandidates(offer.Candidates)
	if err != nil || len(candidates) == 0 {
		return nil, errors.New("direct offer has no usable candidates")
	}

	answer := &protocol.Message{
		Type:       protocol.TypeDirectAnswer,
		From:       c.cfg.Name,
		To:         target,
		ID:         id,
		Candidates: c.direct.Candidates(),
	}
	if err := protocol.WriteMessage(stream, answer); err != nil {
		return nil, fmt.Errorf("send direct answer: %w", err)
	}
	ack, err := protocol.ReadMessage(stream)
	if err != nil {
		return nil, fmt.Errorf("read direct answer acknowledgement: %w", err)
	}
	if ack.Type != protocol.TypeDirectAnswer || ack.From != target ||
		ack.To != c.cfg.Name || ack.ID != id || !ack.Accept {
		return nil, errors.New("direct answer was not accepted")
	}
	if ack.Error != "" {
		return nil, errors.New(ack.Error)
	}
	return candidates, nil
}

// handleDirectRequest is the A-side signaling handler. It checks the peer's
// authorization before revealing any candidate, so signaling cannot be used
// to map a service that the peer may not access.
func (c *Client) handleDirectRequest(_ context.Context, stream net.Conn, msg *protocol.Message) {
	_ = stream.SetDeadline(time.Now().Add(directSignalTimeout))
	defer stream.SetDeadline(time.Time{})

	reject := func(reason string) {
		_ = protocol.WriteMessage(stream, &protocol.Message{
			Type:   protocol.TypeDirectOffer,
			From:   c.cfg.Name,
			To:     msg.From,
			ID:     msg.ID,
			Accept: false,
			Error:  reason,
		})
		c.logger.Debug("direct signaling rejected", "from", msg.From, "service", msg.Service, "reason", reason)
	}

	if c.direct == nil || !c.directUp.Load() {
		reject("direct connectivity unavailable")
		return
	}
	if msg.To != c.cfg.Name || !protocol.ValidClientName(msg.From) || msg.From == c.cfg.Name ||
		!protocol.ValidServiceName(msg.Service) || !protocol.ValidSignalID(msg.ID) {
		reject("invalid direct request")
		return
	}
	if len(c.cfg.AllowClients) > 0 {
		if _, ok := c.cfg.AllowClients[msg.From]; !ok {
			reject("client not allowed to access exposed service")
			return
		}
	}
	if msg.Serial == "" {
		reject("direct request is missing the peer certificate serial")
		return
	}
	if _, ok := c.cfg.RevokedSerials[msg.Serial]; ok {
		reject("client certificate revoked")
		return
	}
	if _, ok := c.cfg.Exposes[msg.Service]; !ok {
		reject("service not exposed")
		return
	}
	candidates := c.direct.Candidates()
	if len(candidates) == 0 {
		reject("no direct candidates available")
		return
	}
	offer := &protocol.Message{
		Type:       protocol.TypeDirectOffer,
		From:       c.cfg.Name,
		To:         msg.From,
		Service:    msg.Service,
		ID:         msg.ID,
		Accept:     true,
		Candidates: candidates,
	}
	if err := protocol.WriteMessage(stream, offer); err != nil {
		return
	}

	answer, err := protocol.ReadMessage(stream)
	if err != nil {
		return
	}
	if answer.Type != protocol.TypeDirectAnswer || answer.From != msg.From ||
		answer.To != c.cfg.Name || answer.ID != msg.ID {
		return
	}
	peerCandidates, err := protocol.NormalizeCandidates(answer.Candidates)
	if err != nil || len(peerCandidates) == 0 {
		return
	}
	c.direct.SetCandidates(msg.From, peerCandidates)
	ack := &protocol.Message{
		Type:   protocol.TypeDirectAnswer,
		From:   c.cfg.Name,
		To:     msg.From,
		ID:     msg.ID,
		Accept: true,
	}
	_ = protocol.WriteMessage(stream, ack)
	c.logger.Debug("direct candidates exchanged", "from", msg.From, "service", msg.Service)
}

// openDirect opens one inner-TLS session over the selected QUIC path. The
// relay never sees the service name or the end-to-end TLS records.
func (c *Client) openDirect(ctx context.Context, fwd config.Forward) (net.Conn, error) {
	if c.direct == nil || !c.directUp.Load() {
		return nil, errors.New("direct path unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, directOpenTimeout)
	defer cancel()
	raw, err := c.direct.OpenStream(ctx, fwd.Target)
	if err != nil {
		return nil, err
	}
	inner := c.innerClient.Clone()
	inner.ServerName = fwd.Target + transport.InternalSuffix
	tlsConn := tls.Client(raw, inner)
	_ = tlsConn.SetDeadline(time.Now().Add(directOpenTimeout))
	hsCtx, hsCancel := context.WithTimeout(ctx, directOpenTimeout)
	defer hsCancel()
	if err := tlsConn.HandshakeContext(hsCtx); err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("direct inner TLS handshake: %w", err)
	}
	state := tlsConn.ConnectionState()
	if state.NegotiatedProtocol != transport.InnerALPN {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("direct peer negotiated unexpected inner ALPN %q", state.NegotiatedProtocol)
	}
	peer, err := transport.PeerName(state)
	if err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	if peer != fwd.Target {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("direct inner peer CN %q does not match target %q", peer, fwd.Target)
	}
	peerCert, err := transport.PeerCertificate(state)
	if err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	if transport.IsRevoked(peerCert, c.cfg.RevokedSerials) {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("direct target certificate %s is revoked", pki.SerialString(peerCert.SerialNumber))
	}

	open := &protocol.Message{
		Type:    protocol.TypeDirectOpen,
		From:    c.cfg.Name,
		To:      fwd.Target,
		Service: fwd.Service,
	}
	if err := protocol.WriteMessage(tlsConn, open); err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("send direct open: %w", err)
	}
	ack, err := protocol.ReadMessage(tlsConn)
	if err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("read direct open acknowledgement: %w", err)
	}
	if ack.Type != protocol.TypeDirectOpenAck {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("unexpected direct open response %q", ack.Type)
	}
	if ack.Error != "" {
		_ = tlsConn.Close()
		return nil, errors.New(ack.Error)
	}
	_ = tlsConn.SetDeadline(time.Time{})
	return tlsConn, nil
}

// handleDirectIncoming serves one stream accepted on a direct QUIC connection.
// Outer QUIC mTLS, inner TLS, revocation and allowlists are all enforced here
// exactly as on the relay path.
func (c *Client) handleDirectIncoming(peer string, raw net.Conn) {
	defer raw.Close()
	if c.direct == nil || !c.directUp.Load() {
		return
	}
	select {
	case c.streams <- struct{}{}:
		defer func() { <-c.streams }()
	default:
		c.logger.Warn("forward stream limit reached", "target", peer)
		return
	}

	tlsConn := tls.Server(raw, c.innerServer)
	_ = tlsConn.SetDeadline(time.Now().Add(c.cfg.ConnectTimeout))
	hsCtx, cancel := context.WithTimeout(context.Background(), c.cfg.ConnectTimeout)
	defer cancel()
	if err := tlsConn.HandshakeContext(hsCtx); err != nil {
		c.logger.Debug("direct inner TLS handshake failed", "from", peer, "error", err)
		return
	}
	reject := func(reason string, args ...any) {
		_ = tlsConn.Close()
		c.logger.Warn(reason, args...)
	}

	state := tlsConn.ConnectionState()
	if state.NegotiatedProtocol != transport.InnerALPN {
		reject("direct peer negotiated unexpected inner ALPN", "from", peer, "alpn", state.NegotiatedProtocol)
		return
	}
	cert, err := transport.PeerCertificate(state)
	if err != nil {
		reject("direct inner peer certificate missing", "from", peer, "error", err)
		return
	}
	if cert.Subject.CommonName != peer {
		reject("direct inner peer CN does not match QUIC identity", "quic", peer, "cn", cert.Subject.CommonName)
		return
	}
	if transport.IsRevoked(cert, c.cfg.RevokedSerials) {
		reject("direct inner peer certificate revoked", "from", peer, "serial", pki.SerialString(cert.SerialNumber))
		return
	}
	if len(c.cfg.AllowClients) > 0 {
		if _, ok := c.cfg.AllowClients[peer]; !ok {
			reject("client not allowed to access exposed service", "from", peer)
			return
		}
	}

	_ = tlsConn.SetReadDeadline(time.Now().Add(c.cfg.ConnectTimeout))
	open, err := protocol.ReadMessage(tlsConn)
	if err != nil {
		reject("read direct open failed", "from", peer, "error", err)
		return
	}
	if open.Type != protocol.TypeDirectOpen || open.From != peer ||
		open.To != c.cfg.Name || !protocol.ValidServiceName(open.Service) {
		reject("invalid direct open", "from", peer, "service", open.Service)
		return
	}
	targetAddr, ok := c.cfg.Exposes[open.Service]
	if !ok {
		_ = protocol.WriteMessage(tlsConn, &protocol.Message{
			Type: protocol.TypeDirectOpenAck, From: c.cfg.Name, To: peer, Error: "service not exposed",
		})
		reject("direct open for unexposed service", "from", peer, "service", open.Service)
		return
	}

	dialer := &net.Dialer{Timeout: c.cfg.ConnectTimeout, KeepAlive: 30 * time.Second}
	target, err := dialer.DialContext(context.Background(), "tcp", targetAddr)
	if err != nil {
		_ = protocol.WriteMessage(tlsConn, &protocol.Message{
			Type: protocol.TypeDirectOpenAck, From: c.cfg.Name, To: peer, Error: "local service unavailable",
		})
		reject("dial local service failed", "from", peer, "service", open.Service, "address", targetAddr, "error", err)
		return
	}
	if tcp, ok := target.(*net.TCPConn); ok {
		_ = tcp.SetKeepAlive(true)
		_ = tcp.SetKeepAlivePeriod(30 * time.Second)
	}
	defer target.Close()

	if err := protocol.WriteMessage(tlsConn, &protocol.Message{
		Type: protocol.TypeDirectOpenAck, From: c.cfg.Name, To: peer,
	}); err != nil {
		reject("send direct open acknowledgement failed", "from", peer, "error", err)
		return
	}
	_ = tlsConn.SetDeadline(time.Time{})

	c.logger.Info("direct accepted", "from", peer, "service", open.Service, "address", targetAddr)
	started := time.Now()
	res := proxy.Relay(tlsConn, target)
	c.logger.Info("direct served",
		"path", "direct",
		"from", peer,
		"service", open.Service,
		"address", targetAddr,
		"from_bytes", res.FromB,
		"to_bytes", res.FromA,
		"duration", time.Since(started).Round(time.Millisecond).String(),
		"error", res.Err,
	)
}

// relayFeatures returns whether the relay advertised direct support and the
// port of its reflexive-address observer.
func (c *Client) relayFeatures() (bool, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.relayDirect, c.relayUDP
}

func (c *Client) setRelayFeatures(direct bool, udpPort string) {
	if direct {
		if n, err := strconv.Atoi(udpPort); err != nil || n <= 0 || n > 65535 {
			udpPort = ""
		}
	} else {
		udpPort = ""
	}
	c.mu.Lock()
	c.relayDirect = direct
	c.relayUDP = udpPort
	c.mu.Unlock()
}

func (c *Client) reflexiveLoop(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		enabled, port := c.relayFeatures()
		if !enabled || port == "" {
			if !sleepContext(ctx, directCapabilityPoll) {
				return
			}
			continue
		}
		if err := c.refreshReflexive(ctx); err != nil {
			c.logger.Debug("reflexive address refresh failed", "error", err)
		}
		interval := reflexiveRefreshInterval
		if c.direct != nil && c.direct.Observed() == "" {
			interval = directCapabilityPoll
		}
		if !sleepContext(ctx, interval) {
			return
		}
	}
}

// refreshReflexive asks the relay's observer for this UDP socket's public
// address. The same socket carries direct connections, so the result is a
// candidate peers can actually reach.
func (c *Client) refreshReflexive(ctx context.Context) error {
	if c.direct == nil || !c.directUp.Load() {
		return nil
	}
	c.reflexiveMu.Lock()
	defer c.reflexiveMu.Unlock()
	if !c.reflexiveLast.IsZero() && time.Since(c.reflexiveLast) < 5*time.Second &&
		c.direct.Observed() != "" {
		return nil
	}
	_, port := c.relayFeatures()
	if port == "" {
		return errors.New("relay does not advertise a UDP observer")
	}
	host, _, err := net.SplitHostPort(c.cfg.Server)
	if err != nil {
		return err
	}
	host = strings.Trim(host, "[]")
	observed, err := c.direct.GatherReflexive(ctx, net.JoinHostPort(host, port))
	if err != nil {
		return err
	}
	c.direct.SetObserved(observed)
	c.reflexiveLast = time.Now()
	return nil
}

// DirectReady reports whether the background manager has a direct path to
// target. It is used by tests and health checks; local connections only consult
// it at the instant they are created.
func (c *Client) DirectReady(target string) bool {
	return c.direct != nil && c.directUp.Load() && c.direct.Ready(target)
}

// DropDirect discards the selected direct path to target, if any. Background
// workers re-negotiate it; connections that already chose a path are not
// migrated.
func (c *Client) DropDirect(target string) {
	if c.direct != nil && c.directUp.Load() {
		c.direct.Drop(target)
	}
}
