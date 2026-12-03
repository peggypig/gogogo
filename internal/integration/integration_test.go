package integration_test

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/yamux"

	"gogogo/internal/client"
	"gogogo/internal/config"
	"gogogo/internal/pki"
	"gogogo/internal/protocol"
	"gogogo/internal/server"
	"gogogo/internal/transport"
)

type certPaths struct {
	cert string
	key  string
}

type relay struct {
	t        testing.TB
	addr     string
	cancel   context.CancelFunc
	done     chan error
	stopOnce sync.Once
}

func testLogger() *slog.Logger {
	if os.Getenv("GOGOGO_TEST_LOG") != "" {
		return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func initCA(t *testing.T) certPaths {
	t.Helper()
	dir := t.TempDir() + "/ca"
	if _, err := pki.InitCA(dir); err != nil {
		t.Fatalf("init CA: %v", err)
	}
	return certPaths{cert: dir + "/" + pki.CACertFile, key: dir + "/" + pki.CAKeyFile}
}

func issueCert(t *testing.T, ca certPaths, dir, name string, dns []string, ips []net.IP) certPaths {
	t.Helper()
	issued, err := pki.Issue(pki.IssueOptions{
		CACertFile: ca.cert,
		CAKeyFile:  ca.key,
		Name:       name,
		DNSNames:   dns,
		IPs:        ips,
		Days:       30,
		OutDir:     t.TempDir() + "/" + dir,
	})
	if err != nil {
		t.Fatalf("issue %s: %v", name, err)
	}
	return certPaths{cert: issued.CertFile, key: issued.KeyFile}
}

func startRelay(t *testing.T, cfg *config.ServerConfig) *relay {
	t.Helper()
	return startRelayAt(t, "127.0.0.1:0", cfg)
}

func startRelayAt(t *testing.T, addr string, cfg *config.ServerConfig) *relay {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen %s: %v", addr, err)
	}
	srv, err := server.New(cfg, testLogger())
	if err != nil {
		_ = ln.Close()
		t.Fatalf("new server: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()
	r := &relay{t: t, addr: ln.Addr().String(), cancel: cancel, done: done}
	t.Cleanup(r.stop)
	return r
}

func (r *relay) stop() {
	r.stopOnce.Do(func() {
		r.cancel()
		select {
		case err := <-r.done:
			if err != nil {
				r.t.Errorf("server stopped: %v", err)
			}
		case <-time.After(5 * time.Second):
			r.t.Error("server did not stop")
		}
	})
}

type runningClient struct {
	t      testing.TB
	name   string
	client *client.Client
	cancel context.CancelFunc
	done   chan error
	once   sync.Once
}

func startClient(t *testing.T, cfg *config.ClientConfig) *runningClient {
	t.Helper()
	c, err := client.New(cfg, testLogger())
	if err != nil {
		t.Fatalf("new client %s: %v", cfg.Name, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()
	rc := &runningClient{t: t, name: cfg.Name, client: c, cancel: cancel, done: done}
	t.Cleanup(rc.stop)
	return rc
}

func (rc *runningClient) stop() {
	rc.once.Do(func() {
		rc.cancel()
		select {
		case err := <-rc.done:
			if err != nil {
				rc.t.Errorf("client %s stopped: %v", rc.name, err)
			}
		case <-time.After(5 * time.Second):
			rc.t.Errorf("client %s did not stop", rc.name)
		}
	})
}

func waitReady(t *testing.T, c *client.Client) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.WaitReady(ctx); err != nil {
		t.Fatalf("client not ready: %v", err)
	}
}

func startEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	return ln.Addr().String()
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func echoOnce(addr string, payload []byte) error {
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(payload); err != nil {
		return err
	}
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.CloseWrite()
	}
	got, err := io.ReadAll(conn)
	if err != nil {
		return err
	}
	if string(got) != string(payload) {
		return errors.New("echo payload mismatch")
	}
	return nil
}

func waitEcho(t *testing.T, addr string, payload []byte, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last error
	for time.Now().Before(deadline) {
		if err := echoOnce(addr, payload); err == nil {
			return
		} else {
			last = err
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("forward did not recover within %s: %v", timeout, last)
}

func TestEndToEndForward(t *testing.T) {
	ca := initCA(t)
	serverCert := issueCert(t, ca, "server", "server", []string{"relay.test"}, nil)
	aCert := issueCert(t, ca, "a", "a", nil, nil)
	bCert := issueCert(t, ca, "b", "b", nil, nil)
	echoAddr := startEcho(t)

	relay := startRelay(t, &config.ServerConfig{
		CertFile:         serverCert.cert,
		KeyFile:          serverCert.key,
		ClientCAFile:     ca.cert,
		MaxClients:       10,
		MaxStreams:       32,
		HandshakeTimeout: 3 * time.Second,
	})

	a := startClient(t, &config.ClientConfig{
		Server:         relay.addr,
		Name:           "a",
		CertFile:       aCert.cert,
		KeyFile:        aCert.key,
		CAFile:         ca.cert,
		ServerName:     "relay.test",
		Exposes:        map[string]string{"echo": echoAddr},
		MaxStreams:     32,
		ConnectTimeout: 3 * time.Second,
	})
	waitReady(t, a.client)

	listenAddr := freeAddr(t)
	b := startClient(t, &config.ClientConfig{
		Server:         relay.addr,
		Name:           "b",
		CertFile:       bCert.cert,
		KeyFile:        bCert.key,
		CAFile:         ca.cert,
		ServerName:     "relay.test",
		Forwards:       []config.Forward{{Listen: listenAddr, Target: "a", Service: "echo"}},
		MaxStreams:     32,
		ConnectTimeout: 3 * time.Second,
	})
	waitReady(t, b.client)

	conn, err := net.DialTimeout("tcp", listenAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial forward: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	payload := []byte("hello through the relay")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	if tcp, ok := conn.(*net.TCPConn); ok {
		if err := tcp.CloseWrite(); err != nil {
			t.Fatalf("close write: %v", err)
		}
	}
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != string(payload) {
		t.Fatalf("echo = %q, want %q", got, payload)
	}
}

func TestReconnectAfterServerRestart(t *testing.T) {
	ca := initCA(t)
	serverCert := issueCert(t, ca, "server", "server", []string{"relay.test"}, nil)
	aCert := issueCert(t, ca, "a", "a", nil, nil)
	bCert := issueCert(t, ca, "b", "b", nil, nil)
	echoAddr := startEcho(t)
	serverCfg := &config.ServerConfig{
		CertFile:         serverCert.cert,
		KeyFile:          serverCert.key,
		ClientCAFile:     ca.cert,
		MaxClients:       10,
		MaxStreams:       32,
		HandshakeTimeout: 3 * time.Second,
	}
	r := startRelay(t, serverCfg)

	a := startClient(t, &config.ClientConfig{
		Server: r.addr, Name: "a", CertFile: aCert.cert, KeyFile: aCert.key, CAFile: ca.cert,
		ServerName: "relay.test", Exposes: map[string]string{"echo": echoAddr},
		MaxStreams: 32, ConnectTimeout: 2 * time.Second,
	})
	waitReady(t, a.client)
	listenAddr := freeAddr(t)
	b := startClient(t, &config.ClientConfig{
		Server: r.addr, Name: "b", CertFile: bCert.cert, KeyFile: bCert.key, CAFile: ca.cert,
		ServerName: "relay.test", Forwards: []config.Forward{{Listen: listenAddr, Target: "a", Service: "echo"}},
		MaxStreams: 32, ConnectTimeout: 2 * time.Second,
	})
	waitReady(t, b.client)
	payload := []byte("before restart")
	waitEcho(t, listenAddr, payload, 5*time.Second)

	r.stop()
	newRelay := startRelayAt(t, r.addr, serverCfg)
	if newRelay.addr != r.addr {
		t.Fatalf("relay restarted on %s, want %s", newRelay.addr, r.addr)
	}
	waitEcho(t, listenAddr, []byte("after restart"), 20*time.Second)
}

func TestReconnectAfterClientRestart(t *testing.T) {
	ca := initCA(t)
	serverCert := issueCert(t, ca, "server", "server", []string{"relay.test"}, nil)
	aCert := issueCert(t, ca, "a", "a", nil, nil)
	bCert := issueCert(t, ca, "b", "b", nil, nil)
	echoAddr := startEcho(t)
	r := startRelay(t, &config.ServerConfig{
		CertFile:         serverCert.cert,
		KeyFile:          serverCert.key,
		ClientCAFile:     ca.cert,
		MaxClients:       10,
		MaxStreams:       32,
		HandshakeTimeout: 3 * time.Second,
	})
	aCfg := &config.ClientConfig{
		Server: r.addr, Name: "a", CertFile: aCert.cert, KeyFile: aCert.key, CAFile: ca.cert,
		ServerName: "relay.test", Exposes: map[string]string{"echo": echoAddr},
		MaxStreams: 32, ConnectTimeout: 2 * time.Second,
	}
	a := startClient(t, aCfg)
	waitReady(t, a.client)
	listenAddr := freeAddr(t)
	b := startClient(t, &config.ClientConfig{
		Server: r.addr, Name: "b", CertFile: bCert.cert, KeyFile: bCert.key, CAFile: ca.cert,
		ServerName: "relay.test", Forwards: []config.Forward{{Listen: listenAddr, Target: "a", Service: "echo"}},
		MaxStreams: 32, ConnectTimeout: 2 * time.Second,
	})
	waitReady(t, b.client)
	waitEcho(t, listenAddr, []byte("before client restart"), 5*time.Second)

	a.stop()
	a2 := startClient(t, aCfg)
	waitReady(t, a2.client)
	waitEcho(t, listenAddr, []byte("after client restart"), 10*time.Second)
}

func TestAuthenticationFailures(t *testing.T) {
	ca := initCA(t)
	serverCert := issueCert(t, ca, "server", "server", []string{"relay.test"}, nil)
	bCert := issueCert(t, ca, "b", "b", nil, nil)

	newRelay := func(cfg *config.ServerConfig) *relay {
		if cfg.CertFile == "" {
			cfg.CertFile = serverCert.cert
			cfg.KeyFile = serverCert.key
			cfg.ClientCAFile = ca.cert
		}
		if cfg.MaxClients == 0 {
			cfg.MaxClients = 10
			cfg.MaxStreams = 32
			cfg.HandshakeTimeout = 2 * time.Second
		}
		return startRelay(t, cfg)
	}

	t.Run("mismatched hello name", func(t *testing.T) {
		r := newRelay(&config.ServerConfig{})
		conn := dialAs(t, r.addr, bCert, ca, "relay.test")
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		sess, err := yamux.Client(conn, transport.YamuxConfig())
		if err != nil {
			t.Fatalf("yamux: %v", err)
		}
		defer sess.Close()
		stream, err := sess.OpenStream()
		if err != nil {
			t.Fatalf("open stream: %v", err)
		}
		if err := protocol.WriteMessage(stream, &protocol.Message{Type: protocol.TypeHello, Name: "a"}); err != nil {
			t.Fatalf("write hello: %v", err)
		}
		if _, err := protocol.ReadMessage(stream); err == nil {
			t.Fatal("server accepted hello name that does not match certificate CN")
		}
	})

	t.Run("client signed by another CA", func(t *testing.T) {
		ca2 := initCA(t)
		server2 := issueCert(t, ca2, "server2", "server", []string{"relay.test"}, nil)
		r := newRelay(&config.ServerConfig{
			CertFile:     server2.cert,
			KeyFile:      server2.key,
			ClientCAFile: ca2.cert,
		})
		cfg, err := transport.ClientTLS(bCert.cert, bCert.key, ca2.cert, "relay.test")
		if err != nil {
			t.Fatalf("client TLS: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		conn, err := transport.DialTLS(ctx, r.addr, cfg, 2*time.Second)
		if err != nil {
			return
		}
		defer conn.Close()
		// In TLS 1.3 the client can finish its side before the server rejects
		// the client certificate, so require that the connection is closed.
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		var one [1]byte
		_, err = conn.Read(one[:])
		if err == nil {
			t.Fatal("server accepted a client certificate signed by a different CA")
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatal("server did not reject a client certificate signed by a different CA")
		}
	})

	t.Run("revoked serial", func(t *testing.T) {
		info, err := pki.Inspect(bCert.cert)
		if err != nil {
			t.Fatalf("inspect b: %v", err)
		}
		r := newRelay(&config.ServerConfig{
			RevokedSerials: map[string]struct{}{pki.SerialString(info.Serial): {}},
		})
		cfg, err := transport.ClientTLS(bCert.cert, bCert.key, ca.cert, "relay.test")
		if err != nil {
			t.Fatalf("client TLS: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		conn, err := transport.DialTLS(ctx, r.addr, cfg, 2*time.Second)
		if err != nil {
			return // rejecting during/after the handshake is acceptable
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		var one [1]byte
		_, err = conn.Read(one[:])
		if err == nil {
			t.Fatal("revoked client was not disconnected")
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatal("server did not close revoked client connection")
		}
	})

	t.Run("server not trusted by client", func(t *testing.T) {
		ca2 := initCA(t)
		r := newRelay(&config.ServerConfig{})
		cfg, err := transport.ClientTLS(bCert.cert, bCert.key, ca2.cert, "relay.test")
		if err != nil {
			t.Fatalf("client TLS: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if _, err := transport.DialTLS(ctx, r.addr, cfg, 2*time.Second); err == nil {
			t.Fatal("client trusted a server certificate from the wrong CA")
		}
	})

	t.Run("client rejects revoked relay", func(t *testing.T) {
		r := newRelay(&config.ServerConfig{})
		info, err := pki.Inspect(serverCert.cert)
		if err != nil {
			t.Fatalf("inspect server: %v", err)
		}
		b := startClient(t, &config.ClientConfig{
			Server: r.addr, Name: "b", CertFile: bCert.cert, KeyFile: bCert.key, CAFile: ca.cert,
			ServerName:     "relay.test",
			RevokedSerials: map[string]struct{}{pki.SerialString(info.Serial): {}},
			MaxStreams:     8, ConnectTimeout: time.Second,
		})
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		if err := b.client.WaitReady(ctx); err == nil {
			t.Fatal("client trusted a revoked relay certificate")
		}
	})
}

func dialAs(t *testing.T, addr string, c certPaths, ca certPaths, serverName string) *tls.Conn {
	t.Helper()
	cfg, err := transport.ClientTLS(c.cert, c.key, ca.cert, serverName)
	if err != nil {
		t.Fatalf("client TLS: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := transport.DialTLS(ctx, addr, cfg, 2*time.Second)
	if err != nil {
		t.Fatalf("dial relay: %v", err)
	}
	return conn
}

func TestMissingServiceRejected(t *testing.T) {
	ca := initCA(t)
	serverCert := issueCert(t, ca, "server", "server", []string{"relay.test"}, nil)
	aCert := issueCert(t, ca, "a", "a", nil, nil)
	bCert := issueCert(t, ca, "b", "b", nil, nil)
	relay := startRelay(t, &config.ServerConfig{
		CertFile:         serverCert.cert,
		KeyFile:          serverCert.key,
		ClientCAFile:     ca.cert,
		MaxClients:       10,
		MaxStreams:       32,
		HandshakeTimeout: 3 * time.Second,
	})
	a := startClient(t, &config.ClientConfig{
		Server: relay.addr, Name: "a", CertFile: aCert.cert, KeyFile: aCert.key, CAFile: ca.cert,
		ServerName: "relay.test", Exposes: map[string]string{"echo": "127.0.0.1:1"},
		MaxStreams: 8, ConnectTimeout: 2 * time.Second,
	})
	waitReady(t, a.client)
	listenAddr := freeAddr(t)
	b := startClient(t, &config.ClientConfig{
		Server: relay.addr, Name: "b", CertFile: bCert.cert, KeyFile: bCert.key, CAFile: ca.cert,
		ServerName: "relay.test", Forwards: []config.Forward{{Listen: listenAddr, Target: "a", Service: "missing"}},
		MaxStreams: 8, ConnectTimeout: 2 * time.Second,
	})
	waitReady(t, b.client)

	expectForwardClosed(t, listenAddr)
}

func TestMaxClientsRejected(t *testing.T) {
	ca := initCA(t)
	serverCert := issueCert(t, ca, "server", "server", []string{"relay.test"}, nil)
	aCert := issueCert(t, ca, "a", "a", nil, nil)
	cCert := issueCert(t, ca, "c", "c", nil, nil)
	relay := startRelay(t, &config.ServerConfig{
		CertFile:         serverCert.cert,
		KeyFile:          serverCert.key,
		ClientCAFile:     ca.cert,
		MaxClients:       1,
		MaxStreams:       8,
		HandshakeTimeout: 3 * time.Second,
	})
	a := startClient(t, &config.ClientConfig{
		Server: relay.addr, Name: "a", CertFile: aCert.cert, KeyFile: aCert.key, CAFile: ca.cert,
		ServerName: "relay.test", MaxStreams: 8, ConnectTimeout: 2 * time.Second,
	})
	waitReady(t, a.client)

	conn := dialAs(t, relay.addr, cCert, ca, "relay.test")
	defer conn.Close()
	sess, err := yamux.Client(conn, transport.YamuxConfig())
	if err != nil {
		t.Fatalf("yamux: %v", err)
	}
	defer sess.Close()
	stream, err := sess.OpenStream()
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	if err := protocol.WriteMessage(stream, &protocol.Message{Type: protocol.TypeHello, Name: "c"}); err != nil {
		t.Fatalf("write hello: %v", err)
	}
	ack, err := protocol.ReadMessage(stream)
	if err != nil {
		t.Fatalf("read hello_ack: %v", err)
	}
	if ack.Type != protocol.TypeHelloAck {
		t.Fatalf("ack type = %q", ack.Type)
	}
	if ack.Error == "" {
		t.Fatal("relay did not report the connection limit")
	}
}

func TestAllowlistEnforcedByA(t *testing.T) {
	ca := initCA(t)
	serverCert := issueCert(t, ca, "server", "server", []string{"relay.test"}, nil)
	aCert := issueCert(t, ca, "a", "a", nil, nil)
	bCert := issueCert(t, ca, "b", "b", nil, nil)
	echoAddr := startEcho(t)
	relay := startRelay(t, &config.ServerConfig{
		CertFile:         serverCert.cert,
		KeyFile:          serverCert.key,
		ClientCAFile:     ca.cert,
		MaxClients:       10,
		MaxStreams:       32,
		HandshakeTimeout: 3 * time.Second,
	})
	a := startClient(t, &config.ClientConfig{
		Server: relay.addr, Name: "a", CertFile: aCert.cert, KeyFile: aCert.key, CAFile: ca.cert,
		ServerName: "relay.test", Exposes: map[string]string{"echo": echoAddr},
		AllowClients: map[string]struct{}{"c": {}},
		MaxStreams:   8, ConnectTimeout: 2 * time.Second,
	})
	waitReady(t, a.client)
	listenAddr := freeAddr(t)
	b := startClient(t, &config.ClientConfig{
		Server: relay.addr, Name: "b", CertFile: bCert.cert, KeyFile: bCert.key, CAFile: ca.cert,
		ServerName: "relay.test", Forwards: []config.Forward{{Listen: listenAddr, Target: "a", Service: "echo"}},
		MaxStreams: 8, ConnectTimeout: 2 * time.Second,
	})
	waitReady(t, b.client)

	expectForwardClosed(t, listenAddr)
}

func TestRevocationEnforcedByA(t *testing.T) {
	ca := initCA(t)
	serverCert := issueCert(t, ca, "server", "server", []string{"relay.test"}, nil)
	aCert := issueCert(t, ca, "a", "a", nil, nil)
	bCert := issueCert(t, ca, "b", "b", nil, nil)
	bInfo, err := pki.Inspect(bCert.cert)
	if err != nil {
		t.Fatalf("inspect b: %v", err)
	}
	echoAddr := startEcho(t)
	relay := startRelay(t, &config.ServerConfig{
		CertFile:         serverCert.cert,
		KeyFile:          serverCert.key,
		ClientCAFile:     ca.cert,
		MaxClients:       10,
		MaxStreams:       32,
		HandshakeTimeout: 3 * time.Second,
	})
	a := startClient(t, &config.ClientConfig{
		Server: relay.addr, Name: "a", CertFile: aCert.cert, KeyFile: aCert.key, CAFile: ca.cert,
		ServerName: "relay.test", Exposes: map[string]string{"echo": echoAddr},
		RevokedSerials: map[string]struct{}{pki.SerialString(bInfo.Serial): {}},
		MaxStreams:     8, ConnectTimeout: 2 * time.Second,
	})
	waitReady(t, a.client)
	listenAddr := freeAddr(t)
	b := startClient(t, &config.ClientConfig{
		Server: relay.addr, Name: "b", CertFile: bCert.cert, KeyFile: bCert.key, CAFile: ca.cert,
		ServerName: "relay.test", Forwards: []config.Forward{{Listen: listenAddr, Target: "a", Service: "echo"}},
		MaxStreams: 8, ConnectTimeout: 2 * time.Second,
	})
	waitReady(t, b.client)

	expectForwardClosed(t, listenAddr)
}

func waitDirectReady(t *testing.T, c *client.Client, target string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if c.DirectReady(target) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("direct path to %s did not become ready within %s", target, timeout)
}

var (
	directListenOnce  sync.Once
	directListenValue string
)

// directListenAddr returns a loopback-free UDP listen address for direct-path
// tests. Peers reject loopback candidates, so tests must bind the QUIC socket
// to a real interface and advertise that address.
func directListenAddr(t *testing.T) string {
	t.Helper()
	directListenOnce.Do(func() {
		ifaces, err := net.Interfaces()
		if err != nil {
			return
		}
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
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
				}
				if ip4 := ip.To4(); ip4 != nil && !ip4.IsLoopback() && !ip4.IsLinkLocalUnicast() {
					directListenValue = net.JoinHostPort(ip4.String(), "0")
					return
				}
			}
		}
	})
	if directListenValue == "" {
		t.Skip("no non-loopback IPv4 interface for direct-path tests")
	}
	return directListenValue
}

func TestDirectPathUsedWhenReady(t *testing.T) {
	ca := initCA(t)
	serverCert := issueCert(t, ca, "server", "server", []string{"relay.test"}, nil)
	aCert := issueCert(t, ca, "a", "a", nil, nil)
	bCert := issueCert(t, ca, "b", "b", nil, nil)
	echoAddr := startEcho(t)
	relay := startRelay(t, &config.ServerConfig{
		CertFile:         serverCert.cert,
		KeyFile:          serverCert.key,
		ClientCAFile:     ca.cert,
		Direct:           "auto",
		MaxClients:       10,
		MaxStreams:       32,
		HandshakeTimeout: 3 * time.Second,
	})

	a := startClient(t, &config.ClientConfig{
		Server: relay.addr, Name: "a", CertFile: aCert.cert, KeyFile: aCert.key, CAFile: ca.cert,
		ServerName: "relay.test", Exposes: map[string]string{"echo": echoAddr},
		Direct: "auto", DirectListen: directListenAddr(t), MaxStreams: 32, ConnectTimeout: 3 * time.Second,
	})
	waitReady(t, a.client)
	listenAddr := freeAddr(t)
	b := startClient(t, &config.ClientConfig{
		Server: relay.addr, Name: "b", CertFile: bCert.cert, KeyFile: bCert.key, CAFile: ca.cert,
		ServerName: "relay.test", Forwards: []config.Forward{{Listen: listenAddr, Target: "a", Service: "echo"}},
		Direct: "auto", DirectListen: directListenAddr(t), MaxStreams: 32, ConnectTimeout: 3 * time.Second,
	})
	waitReady(t, b.client)

	waitDirectReady(t, b.client, "a", 20*time.Second)
	waitEcho(t, listenAddr, []byte("direct"), 5*time.Second)
	if stats := b.client.Stats(); stats.DirectForwards == 0 {
		t.Fatalf("forward did not use the ready direct path: %+v", stats)
	}
}

func TestDirectSurvivesRelayOutage(t *testing.T) {
	ca := initCA(t)
	serverCert := issueCert(t, ca, "server", "server", []string{"relay.test"}, nil)
	aCert := issueCert(t, ca, "a", "a", nil, nil)
	bCert := issueCert(t, ca, "b", "b", nil, nil)
	echoAddr := startEcho(t)
	relay := startRelay(t, &config.ServerConfig{
		CertFile:         serverCert.cert,
		KeyFile:          serverCert.key,
		ClientCAFile:     ca.cert,
		Direct:           "auto",
		MaxClients:       10,
		MaxStreams:       32,
		HandshakeTimeout: 3 * time.Second,
	})

	a := startClient(t, &config.ClientConfig{
		Server: relay.addr, Name: "a", CertFile: aCert.cert, KeyFile: aCert.key, CAFile: ca.cert,
		ServerName: "relay.test", Exposes: map[string]string{"echo": echoAddr},
		Direct: "auto", DirectListen: directListenAddr(t), MaxStreams: 32, ConnectTimeout: 3 * time.Second,
	})
	waitReady(t, a.client)
	listenAddr := freeAddr(t)
	b := startClient(t, &config.ClientConfig{
		Server: relay.addr, Name: "b", CertFile: bCert.cert, KeyFile: bCert.key, CAFile: ca.cert,
		ServerName: "relay.test", Forwards: []config.Forward{{Listen: listenAddr, Target: "a", Service: "echo"}},
		Direct: "auto", DirectListen: directListenAddr(t), MaxStreams: 32, ConnectTimeout: 3 * time.Second,
	})
	waitReady(t, b.client)

	waitDirectReady(t, b.client, "a", 20*time.Second)
	waitEcho(t, listenAddr, []byte("before relay outage"), 5*time.Second)

	// The relay is only the signaling plane once a direct path is ready.
	// Stopping it must not tear down established or new direct connections.
	relay.stop()
	if !b.client.DirectReady("a") {
		t.Fatal("direct path was lost when the relay stopped")
	}
	waitEcho(t, listenAddr, []byte("during relay outage"), 5*time.Second)
	if stats := b.client.Stats(); stats.DirectForwards < 2 {
		t.Fatalf("forward did not stay on the direct path: %+v", stats)
	}
}

func TestDirectFallsBackWhenPeerDisablesIt(t *testing.T) {
	ca := initCA(t)
	serverCert := issueCert(t, ca, "server", "server", []string{"relay.test"}, nil)
	aCert := issueCert(t, ca, "a", "a", nil, nil)
	bCert := issueCert(t, ca, "b", "b", nil, nil)
	echoAddr := startEcho(t)
	relay := startRelay(t, &config.ServerConfig{
		CertFile:         serverCert.cert,
		KeyFile:          serverCert.key,
		ClientCAFile:     ca.cert,
		Direct:           "auto",
		MaxClients:       10,
		MaxStreams:       32,
		HandshakeTimeout: 3 * time.Second,
	})

	// A has direct disabled, so B must never expose a direct path and every
	// connection must silently use the relay.
	a := startClient(t, &config.ClientConfig{
		Server: relay.addr, Name: "a", CertFile: aCert.cert, KeyFile: aCert.key, CAFile: ca.cert,
		ServerName: "relay.test", Exposes: map[string]string{"echo": echoAddr},
		Direct: "off", MaxStreams: 32, ConnectTimeout: 3 * time.Second,
	})
	waitReady(t, a.client)
	listenAddr := freeAddr(t)
	b := startClient(t, &config.ClientConfig{
		Server: relay.addr, Name: "b", CertFile: bCert.cert, KeyFile: bCert.key, CAFile: ca.cert,
		ServerName: "relay.test", Forwards: []config.Forward{{Listen: listenAddr, Target: "a", Service: "echo"}},
		Direct: "auto", DirectListen: directListenAddr(t), MaxStreams: 32, ConnectTimeout: 3 * time.Second,
	})
	waitReady(t, b.client)

	waitEcho(t, listenAddr, []byte("relay fallback"), 5*time.Second)
	if b.client.DirectReady("a") {
		t.Fatal("direct path became ready with a peer that disabled direct")
	}
	if stats := b.client.Stats(); stats.RelayForwards == 0 || stats.DirectForwards != 0 {
		t.Fatalf("unexpected path counters: %+v", stats)
	}
}

func TestDirectRelayDisabledKeepsTunnelWorking(t *testing.T) {
	ca := initCA(t)
	serverCert := issueCert(t, ca, "server", "server", []string{"relay.test"}, nil)
	aCert := issueCert(t, ca, "a", "a", nil, nil)
	bCert := issueCert(t, ca, "b", "b", nil, nil)
	echoAddr := startEcho(t)
	relay := startRelay(t, &config.ServerConfig{
		CertFile:         serverCert.cert,
		KeyFile:          serverCert.key,
		ClientCAFile:     ca.cert,
		Direct:           "off",
		MaxClients:       10,
		MaxStreams:       32,
		HandshakeTimeout: 3 * time.Second,
	})

	a := startClient(t, &config.ClientConfig{
		Server: relay.addr, Name: "a", CertFile: aCert.cert, KeyFile: aCert.key, CAFile: ca.cert,
		ServerName: "relay.test", Exposes: map[string]string{"echo": echoAddr},
		Direct: "auto", DirectListen: directListenAddr(t), MaxStreams: 32, ConnectTimeout: 3 * time.Second,
	})
	waitReady(t, a.client)
	listenAddr := freeAddr(t)
	b := startClient(t, &config.ClientConfig{
		Server: relay.addr, Name: "b", CertFile: bCert.cert, KeyFile: bCert.key, CAFile: ca.cert,
		ServerName: "relay.test", Forwards: []config.Forward{{Listen: listenAddr, Target: "a", Service: "echo"}},
		Direct: "auto", DirectListen: directListenAddr(t), MaxStreams: 32, ConnectTimeout: 3 * time.Second,
	})
	waitReady(t, b.client)

	waitEcho(t, listenAddr, []byte("relay only"), 5*time.Second)
	if b.client.DirectReady("a") {
		t.Fatal("direct path became ready while the relay disabled direct support")
	}
}

func TestDirectAllowlistPreventsCandidates(t *testing.T) {
	ca := initCA(t)
	serverCert := issueCert(t, ca, "server", "server", []string{"relay.test"}, nil)
	aCert := issueCert(t, ca, "a", "a", nil, nil)
	bCert := issueCert(t, ca, "b", "b", nil, nil)
	echoAddr := startEcho(t)
	relay := startRelay(t, &config.ServerConfig{
		CertFile:         serverCert.cert,
		KeyFile:          serverCert.key,
		ClientCAFile:     ca.cert,
		Direct:           "auto",
		MaxClients:       10,
		MaxStreams:       32,
		HandshakeTimeout: 3 * time.Second,
	})
	a := startClient(t, &config.ClientConfig{
		Server: relay.addr, Name: "a", CertFile: aCert.cert, KeyFile: aCert.key, CAFile: ca.cert,
		ServerName: "relay.test", Exposes: map[string]string{"echo": echoAddr},
		AllowClients: map[string]struct{}{"c": {}},
		Direct:       "auto", DirectListen: directListenAddr(t), MaxStreams: 32, ConnectTimeout: 2 * time.Second,
	})
	waitReady(t, a.client)
	listenAddr := freeAddr(t)
	b := startClient(t, &config.ClientConfig{
		Server: relay.addr, Name: "b", CertFile: bCert.cert, KeyFile: bCert.key, CAFile: ca.cert,
		ServerName: "relay.test", Forwards: []config.Forward{{Listen: listenAddr, Target: "a", Service: "echo"}},
		Direct: "auto", DirectListen: directListenAddr(t), MaxStreams: 32, ConnectTimeout: 2 * time.Second,
	})
	waitReady(t, b.client)

	time.Sleep(500 * time.Millisecond)
	if b.client.DirectReady("a") {
		t.Fatal("direct path was established despite the peer allowlist")
	}
	expectForwardClosed(t, listenAddr)
}

func expectForwardClosed(t *testing.T, addr string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial forward: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("probe")); err != nil {
		return // the forward may already have been torn down
	}
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.CloseWrite()
	}
	var one [1]byte
	_, err = conn.Read(one[:])
	if err == nil {
		t.Fatal("forward unexpectedly accepted the connection")
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("forward neither served nor closed the connection")
	}
}

func waitDirectNotReady(t *testing.T, c *client.Client, target string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if !c.DirectReady(target) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("direct path to %s did not go down within %s", target, timeout)
}

func TestDirectRenegotiatesAfterLoss(t *testing.T) {
	ca := initCA(t)
	serverCert := issueCert(t, ca, "server", "server", []string{"relay.test"}, nil)
	aCert := issueCert(t, ca, "a", "a", nil, nil)
	bCert := issueCert(t, ca, "b", "b", nil, nil)
	echoAddr := startEcho(t)
	relay := startRelay(t, &config.ServerConfig{
		CertFile:         serverCert.cert,
		KeyFile:          serverCert.key,
		ClientCAFile:     ca.cert,
		Direct:           "auto",
		MaxClients:       10,
		MaxStreams:       32,
		HandshakeTimeout: 3 * time.Second,
	})
	a := startClient(t, &config.ClientConfig{
		Server: relay.addr, Name: "a", CertFile: aCert.cert, KeyFile: aCert.key, CAFile: ca.cert,
		ServerName: "relay.test", Exposes: map[string]string{"echo": echoAddr},
		Direct: "auto", DirectListen: directListenAddr(t), MaxStreams: 32, ConnectTimeout: 3 * time.Second,
	})
	waitReady(t, a.client)
	listenAddr := freeAddr(t)
	b := startClient(t, &config.ClientConfig{
		Server: relay.addr, Name: "b", CertFile: bCert.cert, KeyFile: bCert.key, CAFile: ca.cert,
		ServerName: "relay.test", Forwards: []config.Forward{{Listen: listenAddr, Target: "a", Service: "echo"}},
		Direct: "auto", DirectListen: directListenAddr(t), MaxStreams: 32, ConnectTimeout: 3 * time.Second,
	})
	waitReady(t, b.client)

	waitDirectReady(t, b.client, "a", 20*time.Second)
	waitEcho(t, listenAddr, []byte("before drop"), 5*time.Second)

	b.client.DropDirect("a")
	waitDirectNotReady(t, b.client, "a", 5*time.Second)
	// A local connection created while no direct path is ready must be served
	// immediately by the relay, not wait for re-negotiation.
	waitEcho(t, listenAddr, []byte("during renegotiation"), 5*time.Second)
	waitDirectReady(t, b.client, "a", 30*time.Second)
	waitEcho(t, listenAddr, []byte("after drop"), 5*time.Second)
}

func TestDirectRevocationPreventsPath(t *testing.T) {
	ca := initCA(t)
	serverCert := issueCert(t, ca, "server", "server", []string{"relay.test"}, nil)
	aCert := issueCert(t, ca, "a", "a", nil, nil)
	bCert := issueCert(t, ca, "b", "b", nil, nil)
	bLeaf, err := pki.LoadCertificate(bCert.cert)
	if err != nil {
		t.Fatalf("load b certificate: %v", err)
	}
	echoAddr := startEcho(t)
	relay := startRelay(t, &config.ServerConfig{
		CertFile:         serverCert.cert,
		KeyFile:          serverCert.key,
		ClientCAFile:     ca.cert,
		Direct:           "auto",
		MaxClients:       10,
		MaxStreams:       32,
		HandshakeTimeout: 3 * time.Second,
	})
	a := startClient(t, &config.ClientConfig{
		Server: relay.addr, Name: "a", CertFile: aCert.cert, KeyFile: aCert.key, CAFile: ca.cert,
		ServerName: "relay.test", Exposes: map[string]string{"echo": echoAddr},
		RevokedSerials: map[string]struct{}{pki.SerialString(bLeaf.SerialNumber): {}},
		Direct:         "auto", DirectListen: directListenAddr(t), MaxStreams: 32, ConnectTimeout: 3 * time.Second,
	})
	waitReady(t, a.client)
	listenAddr := freeAddr(t)
	b := startClient(t, &config.ClientConfig{
		Server: relay.addr, Name: "b", CertFile: bCert.cert, KeyFile: bCert.key, CAFile: ca.cert,
		ServerName: "relay.test", Forwards: []config.Forward{{Listen: listenAddr, Target: "a", Service: "echo"}},
		Direct: "auto", DirectListen: directListenAddr(t), MaxStreams: 32, ConnectTimeout: 2 * time.Second,
	})
	waitReady(t, b.client)

	time.Sleep(1500 * time.Millisecond)
	if b.client.DirectReady("a") {
		t.Fatal("direct path was established to a peer that revoked this certificate")
	}
	expectForwardClosed(t, listenAddr)
}
