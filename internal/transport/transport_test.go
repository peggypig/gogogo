package transport

import (
	"crypto/tls"
	"net"
	"testing"

	"gogogo/internal/pki"
)

func TestServerNameFromAddr(t *testing.T) {
	cases := []struct {
		addr string
		want string
	}{
		{"relay.example.com:7000", "relay.example.com"},
		{"127.0.0.1:7000", "127.0.0.1"},
		{"[::1]:7000", "::1"},
	}
	for _, tc := range cases {
		got, err := ServerNameFromAddr(tc.addr)
		if err != nil {
			t.Fatalf("ServerNameFromAddr(%q): %v", tc.addr, err)
		}
		if got != tc.want {
			t.Fatalf("ServerNameFromAddr(%q) = %q, want %q", tc.addr, got, tc.want)
		}
	}
	for _, addr := range []string{"", "relay", "relay:", ":7000"} {
		if _, err := ServerNameFromAddr(addr); err == nil {
			t.Fatalf("ServerNameFromAddr(%q) accepted", addr)
		}
	}
}

func TestIsRevoked(t *testing.T) {
	if IsRevoked(nil, map[string]struct{}{"1": {}}) {
		t.Fatal("nil certificate reported as revoked")
	}

	root := t.TempDir()
	caDir := root + "/ca"
	if _, err := pki.InitCA(caDir); err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	issued, err := pki.Issue(pki.IssueOptions{
		CACertFile: caDir + "/" + pki.CACertFile,
		CAKeyFile:  caDir + "/" + pki.CAKeyFile,
		Name:       "a",
		Days:       1,
		OutDir:     root + "/a",
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	cert, err := pki.LoadCertificate(issued.CertFile)
	if err != nil {
		t.Fatalf("LoadCertificate: %v", err)
	}
	if IsRevoked(cert, nil) {
		t.Fatal("nil revocation set reported as revoked")
	}
	if IsRevoked(cert, map[string]struct{}{"1": {}}) {
		t.Fatal("unrelated serial reported as revoked")
	}
	if !IsRevoked(cert, map[string]struct{}{pki.SerialString(cert.SerialNumber): {}}) {
		t.Fatal("matching serial not reported as revoked")
	}
}

func TestTLSConfigPolicy(t *testing.T) {
	root := t.TempDir()
	caDir := root + "/ca"
	if _, err := pki.InitCA(caDir); err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	issue := func(name string) (string, string) {
		t.Helper()
		issued, err := pki.Issue(pki.IssueOptions{
			CACertFile: caDir + "/" + pki.CACertFile,
			CAKeyFile:  caDir + "/" + pki.CAKeyFile,
			Name:       name,
			Days:       1,
			OutDir:     root + "/" + name,
		})
		if err != nil {
			t.Fatalf("Issue %s: %v", name, err)
		}
		return issued.CertFile, issued.KeyFile
	}
	caFile := caDir + "/" + pki.CACertFile
	serverCert, serverKey := issue("server")
	clientCert, clientKey := issue("b")

	server, err := ServerTLS(serverCert, serverKey, caFile)
	if err != nil {
		t.Fatalf("ServerTLS: %v", err)
	}
	if server.MinVersion != tls.VersionTLS13 {
		t.Fatalf("server MinVersion = %x, want TLS 1.3", server.MinVersion)
	}
	if server.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatal("server does not require client certificates")
	}
	if len(server.NextProtos) != 1 || server.NextProtos[0] != OuterALPN {
		t.Fatalf("server ALPN = %v", server.NextProtos)
	}

	client, err := ClientTLS(clientCert, clientKey, caFile, "relay.test")
	if err != nil {
		t.Fatalf("ClientTLS: %v", err)
	}
	if client.MinVersion != tls.VersionTLS13 || client.ServerName != "relay.test" {
		t.Fatalf("client TLS config = %+v", client)
	}
	if len(client.NextProtos) != 1 || client.NextProtos[0] != OuterALPN {
		t.Fatalf("client ALPN = %v", client.NextProtos)
	}

	inner, err := InnerClientTLSConfig(clientCert, clientKey, caFile)
	if err != nil {
		t.Fatalf("InnerClientTLSConfig: %v", err)
	}
	if len(inner.NextProtos) != 1 || inner.NextProtos[0] != InnerALPN {
		t.Fatalf("inner ALPN = %v", inner.NextProtos)
	}
	if inner.MinVersion != tls.VersionTLS13 {
		t.Fatal("inner TLS allows versions below 1.3")
	}
}

func TestYamuxConfig(t *testing.T) {
	cfg := YamuxConfig()
	if !cfg.EnableKeepAlive {
		t.Fatal("keepalive disabled")
	}
	if cfg.AcceptBacklog <= 0 || cfg.MaxStreamWindowSize <= 0 {
		t.Fatalf("invalid yamux limits: %+v", cfg)
	}
	if cfg.LogOutput == nil {
		t.Fatal("yamux log output is nil; yamux would log to stderr")
	}
}

func TestALPNsDiffer(t *testing.T) {
	if OuterALPN == InnerALPN {
		t.Fatal("outer and inner ALPN must differ")
	}
	if InternalSuffix != pki.InternalSuffix {
		t.Fatal("internal suffix constants diverged")
	}
	if _, _, err := net.SplitHostPort("relay.example.com:7000"); err != nil {
		t.Fatalf("sanity: %v", err)
	}
}
