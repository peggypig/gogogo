// Package transport contains the TLS and yamux setup shared by the relay and
// clients.
package transport

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/quic-go/quic-go"

	"gogogo/internal/pki"
)

const (
	OuterALPN  = "gogogo/1"
	InnerALPN  = "gogogo-inner/1"
	DirectALPN = "gogogo-direct/1"
	STUNALPN   = "gogogo-stun/1"

	// InternalSuffix is appended to a client name for the inner TLS server
	// identity used by A.
	InternalSuffix = pki.InternalSuffix
)

// ServerTLS builds the relay's outward-facing mTLS configuration.
func ServerTLS(certFile, keyFile, clientCAFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load server certificate: %w", err)
	}
	pool, err := pki.LoadCAPool(clientCAFile)
	if err != nil {
		return nil, fmt.Errorf("load client CA: %w", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{OuterALPN},
	}, nil
}

// ClientTLS builds the outward-facing client mTLS configuration.
func ClientTLS(certFile, keyFile, caFile, serverName string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load client certificate: %w", err)
	}
	pool, err := pki.LoadCAPool(caFile)
	if err != nil {
		return nil, fmt.Errorf("load CA: %w", err)
	}
	if serverName == "" {
		return nil, errors.New("TLS server name is required")
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      pool,
		ServerName:   serverName,
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{OuterALPN},
	}, nil
}

// InnerServerTLS builds the A-side end-to-end TLS configuration. The relay
// server only sees the resulting TLS records.
func InnerServerTLS(certFile, keyFile, caFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load inner server certificate: %w", err)
	}
	pool, err := pki.LoadCAPool(caFile)
	if err != nil {
		return nil, fmt.Errorf("load inner CA: %w", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{InnerALPN},
	}, nil
}

// InnerClientTLSConfig builds the B-side end-to-end TLS configuration. The
// caller clones it and sets ServerName to <target>.gogogo.internal.
func InnerClientTLSConfig(certFile, keyFile, caFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load inner client certificate: %w", err)
	}
	pool, err := pki.LoadCAPool(caFile)
	if err != nil {
		return nil, fmt.Errorf("load inner CA: %w", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      pool,
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{InnerALPN},
	}, nil
}

// DirectServerTLS builds the A-side mTLS configuration for the QUIC direct
// listener. It is independent from the relay's outer TLS configuration.
func DirectServerTLS(certFile, keyFile, caFile string) (*tls.Config, error) {
	return nodeTLS(certFile, keyFile, caFile, true, DirectALPN, "")
}

// DirectClientTLS builds the B-side QUIC mTLS configuration. The caller clones
// it and sets ServerName to <target>.gogogo.internal.
func DirectClientTLS(certFile, keyFile, caFile string) (*tls.Config, error) {
	return nodeTLS(certFile, keyFile, caFile, false, DirectALPN, "")
}

// STUNServerTLS builds the relay's reflexive-address observer TLS config.
func STUNServerTLS(certFile, keyFile, caFile string) (*tls.Config, error) {
	return nodeTLS(certFile, keyFile, caFile, true, STUNALPN, "")
}

// STUNClientTLS builds the client's reflexive-address observer TLS config.
func STUNClientTLS(certFile, keyFile, caFile, serverName string) (*tls.Config, error) {
	if serverName == "" {
		return nil, errors.New("STUN TLS server name is required")
	}
	return nodeTLS(certFile, keyFile, caFile, false, STUNALPN, serverName)
}

func nodeTLS(certFile, keyFile, caFile string, server bool, alpn, serverName string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load certificate: %w", err)
	}
	pool, err := pki.LoadCAPool(caFile)
	if err != nil {
		return nil, fmt.Errorf("load CA: %w", err)
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{alpn},
	}
	if server {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = pool
	} else {
		cfg.RootCAs = pool
		cfg.ServerName = serverName
	}
	return cfg, nil
}

// DirectQUICConfig is the shared QUIC policy for direct peer connections.
func DirectQUICConfig() *quic.Config {
	return &quic.Config{
		HandshakeIdleTimeout:  5 * time.Second,
		MaxIdleTimeout:        60 * time.Second,
		KeepAlivePeriod:       15 * time.Second,
		MaxIncomingStreams:    256,
		MaxIncomingUniStreams: -1,
		Allow0RTT:             false,
	}
}

// STUNQUICConfig is the short-lived QUIC policy used by the relay's
// reflexive-address observer.
func STUNQUICConfig() *quic.Config {
	return &quic.Config{
		HandshakeIdleTimeout:  5 * time.Second,
		MaxIdleTimeout:        10 * time.Second,
		MaxIncomingStreams:    1,
		MaxIncomingUniStreams: -1,
		Allow0RTT:             false,
	}
}

// NewQUICTransport wraps a UDP socket. Address verification (QUIC Retry) is
// always enabled: all QUIC listeners in gogogo authenticate peers with mTLS,
// and Retry reduces spoofed-Initial amplification while the listener is under
// load or exposed to the Internet.
func NewQUICTransport(conn net.PacketConn) *quic.Transport {
	tr := &quic.Transport{
		Conn:                conn,
		VerifySourceAddress: func(net.Addr) bool { return true },
	}
	var key quic.StatelessResetKey
	if _, err := rand.Read(key[:]); err == nil {
		tr.StatelessResetKey = &key
	}
	return tr
}

// DialTLS dials addr and completes a TLS handshake within timeout.
func DialTLS(ctx context.Context, addr string, cfg *tls.Config, timeout time.Duration) (*tls.Conn, error) {
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	raw, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	conn := tls.Client(raw, cfg)
	hsCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if err := conn.HandshakeContext(hsCtx); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("TLS handshake: %w", err)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// Handshake completes a server-side TLS handshake and clears deadlines.
func Handshake(ctx context.Context, conn *tls.Conn, timeout time.Duration) error {
	hsCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if err := conn.HandshakeContext(hsCtx); err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Time{})
	return nil
}

// PeerName returns the CN of the verified peer leaf certificate.
func PeerName(state tls.ConnectionState) (string, error) {
	if len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return "", errors.New("TLS peer has no verified certificate chain")
	}
	cn := state.VerifiedChains[0][0].Subject.CommonName
	if cn == "" {
		return "", errors.New("TLS peer certificate has an empty CN")
	}
	return cn, nil
}

// PeerCertificate returns the verified leaf certificate.
func PeerCertificate(state tls.ConnectionState) (*x509.Certificate, error) {
	if len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return nil, errors.New("TLS peer has no verified certificate chain")
	}
	return state.VerifiedChains[0][0], nil
}

// ServerNameFromAddr extracts the host part of a host:port address.
func ServerNameFromAddr(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("invalid server address %q: %w", addr, err)
	}
	host = strings.Trim(host, "[]")
	if host == "" || port == "" {
		return "", fmt.Errorf("invalid server address %q", addr)
	}
	return host, nil
}

// IsRevoked reports whether cert's serial is in the revoked set.
func IsRevoked(cert *x509.Certificate, revoked map[string]struct{}) bool {
	if cert == nil || len(revoked) == 0 {
		return false
	}
	_, ok := revoked[serialKey(cert.SerialNumber)]
	return ok
}

func serialKey(n *big.Int) string {
	if n == nil {
		return ""
	}
	return n.String()
}

// YamuxConfig returns the shared multiplexer policy.
func YamuxConfig() *yamux.Config {
	cfg := yamux.DefaultConfig()
	cfg.AcceptBacklog = 256
	cfg.EnableKeepAlive = true
	cfg.KeepAliveInterval = 15 * time.Second
	cfg.ConnectionWriteTimeout = 10 * time.Second
	cfg.StreamOpenTimeout = 10 * time.Second
	cfg.MaxStreamWindowSize = 256 * 1024
	// yamux otherwise writes directly to stderr, bypassing slog and the
	// configured log level. gogogo does its own metadata-only logging.
	cfg.LogOutput = io.Discard
	return cfg
}
