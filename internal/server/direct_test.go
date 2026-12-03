package server

import (
	"context"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/hashicorp/yamux"

	"gogogo/internal/config"
	"gogogo/internal/protocol"
	"gogogo/internal/transport"
)

type signalTestPair struct {
	server *Server
	from   *clientSession
	target *clientSession
	b      *yamux.Session
	a      *yamux.Session
}

// newSignalTestPair wires two in-memory yamux sessions to a relay. Nothing is
// authenticated here; the test exercises the relay's post-authentication
// signaling validation and forwarding logic.
func newSignalTestPair(t *testing.T, direct string) *signalTestPair {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	server := &Server{
		cfg: &config.ServerConfig{
			Direct:           direct,
			HandshakeTimeout: 2 * time.Second,
		},
		logger:   logger,
		sessions: make(map[string]*clientSession),
	}
	from, b := newPipeClient(t, server, "b", "123")
	target, a := newPipeClient(t, server, "a", "456")
	target.exposes["echo"] = struct{}{}
	server.sessions["b"] = from
	server.sessions["a"] = target
	return &signalTestPair{server: server, from: from, target: target, b: b, a: a}
}

func newPipeClient(t *testing.T, s *Server, name, serial string) (*clientSession, *yamux.Session) {
	t.Helper()
	relayConn, peerConn := net.Pipe()
	relaySess, err := yamux.Server(relayConn, transport.YamuxConfig())
	if err != nil {
		t.Fatalf("yamux server: %v", err)
	}
	peerSess, err := yamux.Client(peerConn, transport.YamuxConfig())
	if err != nil {
		t.Fatalf("yamux client: %v", err)
	}
	t.Cleanup(func() {
		_ = relaySess.Close()
		_ = peerSess.Close()
	})
	cs := &clientSession{
		name:    name,
		serial:  serial,
		session: relaySess,
		exposes: make(map[string]struct{}),
		streams: make(chan struct{}, 8),
	}
	return cs, peerSess
}

func mustSignalID(t *testing.T) string {
	t.Helper()
	id, err := protocol.NewSignalID()
	if err != nil {
		t.Fatalf("NewSignalID: %v", err)
	}
	return id
}

func startSignaling(t *testing.T, p *signalTestPair, req *protocol.Message) (*yamux.Stream, chan struct{}) {
	t.Helper()
	relayStream, err := p.from.session.OpenStream()
	if err != nil {
		t.Fatalf("open relay-side stream: %v", err)
	}
	t.Cleanup(func() { _ = relayStream.Close() })
	peerStream, err := p.b.AcceptStream()
	if err != nil {
		t.Fatalf("accept requester stream: %v", err)
	}
	t.Cleanup(func() { _ = peerStream.Close() })

	done := make(chan struct{})
	go func() {
		defer close(done)
		p.server.handleDirectSignaling(context.Background(), p.from, relayStream, req)
	}()
	return peerStream, done
}

func TestDirectSignalingRejectsInvalidTargetCandidates(t *testing.T) {
	p := newSignalTestPair(t, "auto")
	req := &protocol.Message{Type: protocol.TypeDirectRequest, Target: "a", Service: "echo", ID: mustSignalID(t)}
	requester, done := startSignaling(t, p, req)

	upstream, err := p.a.AcceptStream()
	if err != nil {
		t.Fatalf("target accept stream: %v", err)
	}
	defer upstream.Close()
	forwarded, err := protocol.ReadMessage(upstream)
	if err != nil {
		t.Fatalf("read forwarded request: %v", err)
	}
	if forwarded.Type != protocol.TypeDirectRequest || forwarded.From != "b" ||
		forwarded.To != "a" || forwarded.Service != "echo" || forwarded.Serial != "123" {
		t.Fatalf("forwarded request = %+v", forwarded)
	}
	if err := protocol.WriteMessage(upstream, &protocol.Message{
		Type:       protocol.TypeDirectOffer,
		From:       "a",
		To:         "b",
		Service:    "echo",
		ID:         req.ID,
		Accept:     true,
		Candidates: []string{"0.0.0.0:5000"},
	}); err != nil {
		t.Fatalf("write offer: %v", err)
	}
	resp, err := protocol.ReadMessage(requester)
	if err != nil {
		t.Fatalf("read relay response: %v", err)
	}
	if resp.Type != protocol.TypeDirectOffer || resp.From != "a" || resp.To != "b" ||
		resp.ID != req.ID || resp.Accept || resp.Error != "invalid direct candidates" {
		t.Fatalf("relay response = %+v", resp)
	}
	if len(resp.Candidates) != 0 {
		t.Fatalf("rejected response leaked candidates: %v", resp.Candidates)
	}
	<-done
}

func TestDirectSignalingRejectsInvalidRequesterCandidates(t *testing.T) {
	p := newSignalTestPair(t, "auto")
	req := &protocol.Message{Type: protocol.TypeDirectRequest, Target: "a", Service: "echo", ID: mustSignalID(t)}
	requester, done := startSignaling(t, p, req)

	upstream, err := p.a.AcceptStream()
	if err != nil {
		t.Fatalf("target accept stream: %v", err)
	}
	defer upstream.Close()
	if _, err := protocol.ReadMessage(upstream); err != nil {
		t.Fatalf("read forwarded request: %v", err)
	}
	offer := &protocol.Message{
		Type: protocol.TypeDirectOffer, From: "a", To: "b", Service: "echo", ID: req.ID,
		Accept: true, Candidates: []string{"192.0.2.10:5000"},
	}
	if err := protocol.WriteMessage(upstream, offer); err != nil {
		t.Fatalf("write offer: %v", err)
	}
	resp, err := protocol.ReadMessage(requester)
	if err != nil {
		t.Fatalf("read relay offer: %v", err)
	}
	if resp.Type != protocol.TypeDirectOffer || !resp.Accept || len(resp.Candidates) != 1 ||
		resp.Candidates[0] != "192.0.2.10:5000" {
		t.Fatalf("relay offer = %+v", resp)
	}

	if err := protocol.WriteMessage(requester, &protocol.Message{
		Type: protocol.TypeDirectAnswer, From: "b", To: "a", ID: req.ID,
		Candidates: []string{"not-a-candidate"},
	}); err != nil {
		t.Fatalf("write answer: %v", err)
	}
	rejected, err := protocol.ReadMessage(upstream)
	if err != nil {
		t.Fatalf("read requester rejection: %v", err)
	}
	if rejected.Type != protocol.TypeDirectAnswer || rejected.From != "a" ||
		rejected.To != "b" || rejected.ID != req.ID || rejected.Error != "invalid candidates" {
		t.Fatalf("requester rejection = %+v", rejected)
	}
	<-done
}

func TestDirectSignalingRejectsSpoofedOffer(t *testing.T) {
	p := newSignalTestPair(t, "auto")
	req := &protocol.Message{Type: protocol.TypeDirectRequest, Target: "a", Service: "echo", ID: mustSignalID(t)}
	requester, done := startSignaling(t, p, req)

	upstream, err := p.a.AcceptStream()
	if err != nil {
		t.Fatalf("target accept stream: %v", err)
	}
	defer upstream.Close()
	if _, err := protocol.ReadMessage(upstream); err != nil {
		t.Fatalf("read forwarded request: %v", err)
	}
	if err := protocol.WriteMessage(upstream, &protocol.Message{
		Type: protocol.TypeDirectOffer, From: "evil", To: "b", Service: "echo", ID: req.ID,
		Accept: true, Candidates: []string{"192.0.2.10:5000"},
	}); err != nil {
		t.Fatalf("write offer: %v", err)
	}
	resp, err := protocol.ReadMessage(requester)
	if err != nil {
		t.Fatalf("read relay response: %v", err)
	}
	if resp.Accept || resp.Error != "invalid direct offer" {
		t.Fatalf("relay response = %+v", resp)
	}
	<-done
}

func TestDirectSignalingRejectsBadRequests(t *testing.T) {
	validID := func() string { return mustSignalID(t) }
	cases := []struct {
		name   string
		direct string
		req    *protocol.Message
		reason string
	}{
		{
			name: "relay disabled", direct: "off",
			req:    &protocol.Message{Type: protocol.TypeDirectRequest, Target: "a", Service: "echo", ID: validID()},
			reason: "direct connectivity disabled",
		},
		{
			name: "self target", direct: "auto",
			req:    &protocol.Message{Type: protocol.TypeDirectRequest, Target: "b", Service: "echo", ID: validID()},
			reason: "invalid direct request",
		},
		{
			name: "invalid id", direct: "auto",
			req:    &protocol.Message{Type: protocol.TypeDirectRequest, Target: "a", Service: "echo", ID: "bad"},
			reason: "invalid direct request",
		},
		{
			name: "invalid service", direct: "auto",
			req:    &protocol.Message{Type: protocol.TypeDirectRequest, Target: "a", Service: "bad service", ID: validID()},
			reason: "invalid direct request",
		},
		{
			name: "target offline", direct: "auto",
			req:    &protocol.Message{Type: protocol.TypeDirectRequest, Target: "c", Service: "echo", ID: validID()},
			reason: "target offline",
		},
		{
			name: "service not exposed", direct: "auto",
			req:    &protocol.Message{Type: protocol.TypeDirectRequest, Target: "a", Service: "web", ID: validID()},
			reason: "service not exposed",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newSignalTestPair(t, tc.direct)
			requester, done := startSignaling(t, p, tc.req)
			resp, err := protocol.ReadMessage(requester)
			if err != nil {
				t.Fatalf("read relay response: %v", err)
			}
			if resp.Accept || resp.Error != tc.reason {
				t.Fatalf("relay response = %+v, want reason %q", resp, tc.reason)
			}
			<-done
		})
	}
}

func TestDirectSignalRateLimit(t *testing.T) {
	cs := &clientSession{}
	now := time.Unix(1000, 0)
	for i := 0; i < directSignalsPerMinute; i++ {
		if !cs.allowDirectSignal(now) {
			t.Fatalf("signal %d rejected below the limit", i+1)
		}
	}
	if cs.allowDirectSignal(now) {
		t.Fatal("signal above the limit accepted")
	}
	if !cs.allowDirectSignal(now.Add(time.Minute)) {
		t.Fatal("signal after the window reset rejected")
	}
}
