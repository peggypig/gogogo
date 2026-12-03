// Package pki creates and validates the offline CA and node certificates used
// by gogogo. CA private keys are never read by the server or client runtime.
package pki

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"gogogo/internal/protocol"
)

const (
	InternalSuffix = ".gogogo.internal"
	CACertFile     = "ca.crt"
	CAKeyFile      = "ca.key"
	NodeCertFile   = "tls.crt"
	NodeKeyFile    = "tls.key"
	caCommonName   = "gogogo-ca"
)

// IssueOptions controls node certificate issuance.
type IssueOptions struct {
	CACertFile string
	CAKeyFile  string
	Name       string
	DNSNames   []string
	IPs        []net.IP
	Days       int
	OutDir     string
}

// Issued describes a certificate written by Issue.
type Issued struct {
	CertFile    string
	KeyFile     string
	Serial      *big.Int
	Fingerprint string
	DNSNames    []string
	IPs         []net.IP
	NotAfter    time.Time
}

// CertInfo is the read-only description printed by pki inspect.
type CertInfo struct {
	Subject     string
	Issuer      string
	Serial      *big.Int
	NotBefore   time.Time
	NotAfter    time.Time
	IsCA        bool
	DNSNames    []string
	IPs         []net.IP
	KeyUsage    x509.KeyUsage
	ExtKeyUsage []x509.ExtKeyUsage
	Fingerprint string
}

// InitCA creates ca.crt and ca.key in outDir. It refuses to overwrite an
// existing CA.
func InitCA(outDir string) (*x509.Certificate, error) {
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return nil, fmt.Errorf("create CA directory: %w", err)
	}
	certPath := filepath.Join(outDir, CACertFile)
	keyPath := filepath.Join(outDir, CAKeyFile)
	if _, err := os.Stat(certPath); err == nil {
		return nil, fmt.Errorf("CA certificate already exists: %s", certPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("stat CA certificate: %w", err)
	}
	if _, err := os.Stat(keyPath); err == nil {
		return nil, fmt.Errorf("CA private key already exists: %s", keyPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("stat CA key: %w", err)
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate CA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: caCommonName, Organization: []string{"gogogo"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	// A stable SubjectKeyId makes issued certificates easier to chain and
	// inspect with OpenSSL.
	pub := priv.Public().(ed25519.PublicKey)
	sum := sha256.Sum256(pub)
	tmpl.SubjectKeyId = sum[:20]

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return nil, fmt.Errorf("create CA certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse created CA certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal CA key: %w", err)
	}
	if err := writePEMExclusive(certPath, "CERTIFICATE", der, 0o644); err != nil {
		return nil, err
	}
	if err := writePEMExclusive(keyPath, "PRIVATE KEY", keyDER, 0o600); err != nil {
		_ = os.Remove(certPath)
		return nil, err
	}
	return cert, nil
}

// Issue signs a new Ed25519 node certificate.
func Issue(opts IssueOptions) (*Issued, error) {
	if !protocol.ValidClientName(opts.Name) {
		return nil, fmt.Errorf("invalid certificate name %q: use lowercase letters, digits and '-', up to 63 characters", opts.Name)
	}
	if opts.Days <= 0 {
		opts.Days = 365
	}
	if opts.Days > 3650 {
		return nil, errors.New("certificate validity cannot exceed 3650 days")
	}
	caCert, caKey, err := loadCA(opts.CACertFile, opts.CAKeyFile)
	if err != nil {
		return nil, err
	}
	if err := checkPrivateKeyPermissions(opts.CAKeyFile); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(opts.OutDir, 0o700); err != nil {
		return nil, fmt.Errorf("create output directory: %w", err)
	}
	certPath := filepath.Join(opts.OutDir, NodeCertFile)
	keyPath := filepath.Join(opts.OutDir, NodeKeyFile)
	for _, p := range []string{certPath, keyPath} {
		if _, err := os.Stat(p); err == nil {
			return nil, fmt.Errorf("refusing to overwrite %s", p)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("stat %s: %w", p, err)
		}
	}

	dnsNames := dedupeStrings(append([]string{opts.Name + InternalSuffix}, opts.DNSNames...))
	ips := dedupeIPs(opts.IPs)
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate node key: %w", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: opts.Name, Organization: []string{"gogogo"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(time.Duration(opts.Days) * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
		AuthorityKeyId:        caCert.SubjectKeyId,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, pub, caKey)
	if err != nil {
		return nil, fmt.Errorf("create node certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse created node certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal node key: %w", err)
	}
	if err := writePEMExclusive(certPath, "CERTIFICATE", der, 0o644); err != nil {
		return nil, err
	}
	if err := writePEMExclusive(keyPath, "PRIVATE KEY", keyDER, 0o600); err != nil {
		_ = os.Remove(certPath)
		return nil, err
	}
	return &Issued{
		CertFile:    certPath,
		KeyFile:     keyPath,
		Serial:      serial,
		Fingerprint: Fingerprint(cert),
		DNSNames:    dnsNames,
		IPs:         ips,
		NotAfter:    cert.NotAfter,
	}, nil
}

// ValidateNode checks the startup invariants for a node certificate. name may
// be empty for the relay server. requireClient and requireServer select the
// extended key usages that must be present.
func ValidateNode(certFile, keyFile, caFile, name string, requireClient, requireServer bool) (*x509.Certificate, error) {
	if certFile == "" || keyFile == "" || caFile == "" {
		return nil, errors.New("certificate, key and CA paths are required")
	}
	if err := checkPrivateKeyPermissions(keyFile); err != nil {
		return nil, err
	}
	if _, err := tls.LoadX509KeyPair(certFile, keyFile); err != nil {
		return nil, fmt.Errorf("certificate/key mismatch or unreadable: %w", err)
	}
	leaf, err := LoadCertificate(certFile)
	if err != nil {
		return nil, err
	}
	if leaf.IsCA {
		return nil, errors.New("certificate is a CA certificate; a node certificate is required")
	}
	caCert, err := LoadCertificate(caFile)
	if err != nil {
		return nil, fmt.Errorf("load CA: %w", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	now := time.Now()
	if now.Before(leaf.NotBefore) {
		return nil, fmt.Errorf("certificate is not valid before %s", leaf.NotBefore.Format(time.RFC3339))
	}
	if now.After(leaf.NotAfter) {
		return nil, fmt.Errorf("certificate expired at %s", leaf.NotAfter.Format(time.RFC3339))
	}
	usages := make([]x509.ExtKeyUsage, 0, 2)
	if requireServer {
		usages = append(usages, x509.ExtKeyUsageServerAuth)
	}
	if requireClient {
		usages = append(usages, x509.ExtKeyUsageClientAuth)
	}
	if len(usages) == 0 {
		usages = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: usages}); err != nil {
		return nil, fmt.Errorf("certificate chain verification failed: %w", err)
	}
	if requireServer && !hasExtKeyUsage(leaf, x509.ExtKeyUsageServerAuth) {
		return nil, errors.New("certificate lacks serverAuth extended key usage")
	}
	if requireClient && !hasExtKeyUsage(leaf, x509.ExtKeyUsageClientAuth) {
		return nil, errors.New("certificate lacks clientAuth extended key usage")
	}
	if name != "" && leaf.Subject.CommonName != name {
		return nil, fmt.Errorf("certificate CN %q does not match configured name %q", leaf.Subject.CommonName, name)
	}
	if name != "" {
		// Every node certificate doubles as the inner TLS server identity for
		// <name>.gogogo.internal. Reject certificates that would only fail
		// later during an end-to-end handshake.
		if err := leaf.VerifyHostname(name + InternalSuffix); err != nil {
			return nil, fmt.Errorf("certificate is not valid for %s%s: %w", name, InternalSuffix, err)
		}
	}
	return leaf, nil
}

// LoadCertificate reads the first CERTIFICATE block in path.
func LoadCertificate(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read certificate %s: %w", path, err)
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("no CERTIFICATE block in %s", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse certificate %s: %w", path, err)
	}
	return cert, nil
}

// LoadCAPool reads a CA certificate and returns a pool containing it.
func LoadCAPool(path string) (*x509.CertPool, error) {
	cert, err := LoadCertificate(path)
	if err != nil {
		return nil, err
	}
	if !cert.IsCA {
		return nil, fmt.Errorf("certificate %s is not a CA", path)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return pool, nil
}

// VerifyChain checks that certFile chains to caFile and, when provided, that
// the certificate is valid for dnsName.
func VerifyChain(caFile, certFile, dnsName string) error {
	caCert, err := LoadCertificate(caFile)
	if err != nil {
		return err
	}
	if !caCert.IsCA {
		return fmt.Errorf("certificate %s is not a CA", caFile)
	}
	leaf, err := LoadCertificate(certFile)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	opts := x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}
	if dnsName != "" {
		opts.DNSName = dnsName
	}
	if _, err := leaf.Verify(opts); err != nil {
		return fmt.Errorf("verify certificate: %w", err)
	}
	if dnsName != "" {
		if err := leaf.VerifyHostname(dnsName); err != nil {
			return fmt.Errorf("hostname verification: %w", err)
		}
	}
	return nil
}

// Inspect returns a human-readable certificate description.
func Inspect(certFile string) (*CertInfo, error) {
	cert, err := LoadCertificate(certFile)
	if err != nil {
		return nil, err
	}
	return &CertInfo{
		Subject:     cert.Subject.CommonName,
		Issuer:      cert.Issuer.CommonName,
		Serial:      cert.SerialNumber,
		NotBefore:   cert.NotBefore,
		NotAfter:    cert.NotAfter,
		IsCA:        cert.IsCA,
		DNSNames:    append([]string(nil), cert.DNSNames...),
		IPs:         append([]net.IP(nil), cert.IPAddresses...),
		KeyUsage:    cert.KeyUsage,
		ExtKeyUsage: append([]x509.ExtKeyUsage(nil), cert.ExtKeyUsage...),
		Fingerprint: Fingerprint(cert),
	}, nil
}

// Fingerprint returns the SHA-256 fingerprint of a certificate.
func Fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return formatFingerprint(sum[:])
}

// ParseSerial parses a decimal or 0x-prefixed serial number used by
// --revoked-serial.
func ParseSerial(s string) (*big.Int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty serial number")
	}
	base := 10
	if strings.HasPrefix(strings.ToLower(s), "0x") {
		base = 16
		s = s[2:]
	}
	n, ok := new(big.Int).SetString(s, base)
	if !ok || n.Sign() <= 0 {
		return nil, fmt.Errorf("invalid serial number %q", s)
	}
	return n, nil
}

// SerialString returns the canonical decimal serial string.
func SerialString(n *big.Int) string {
	if n == nil {
		return ""
	}
	return n.String()
}

func loadCA(certFile, keyFile string) (*x509.Certificate, ed25519.PrivateKey, error) {
	cert, err := LoadCertificate(certFile)
	if err != nil {
		return nil, nil, fmt.Errorf("load CA certificate: %w", err)
	}
	if !cert.IsCA {
		return nil, nil, fmt.Errorf("certificate %s is not a CA", certFile)
	}
	data, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, nil, fmt.Errorf("read CA key: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, nil, fmt.Errorf("no PRIVATE KEY block in %s", keyFile)
	}
	keyAny, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse CA key: %w", err)
	}
	key, ok := keyAny.(ed25519.PrivateKey)
	if !ok {
		return nil, nil, errors.New("CA key is not Ed25519")
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok || !pub.Equal(key.Public()) {
		return nil, nil, errors.New("CA certificate and CA key do not match")
	}
	return cert, key, nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate serial number: %w", err)
	}
	if n.Sign() == 0 {
		return big.NewInt(1), nil
	}
	return n, nil
}

func writePEMExclusive(path, blockType string, der []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	ok := false
	defer func() {
		_ = f.Close()
		if !ok {
			_ = os.Remove(path)
		}
	}()
	if err := f.Chmod(perm); err != nil {
		return fmt.Errorf("set permissions on %s: %w", path, err)
	}
	if err := pem.Encode(f, &pem.Block{Type: blockType, Bytes: der}); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", path, err)
	}
	ok = true
	return nil
}

func checkPrivateKeyPermissions(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	st, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat private key %s: %w", path, err)
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("private key %s is not a regular file", path)
	}
	if st.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("private key %s has overly broad permissions %04o; chmod 0600 it", path, st.Mode().Perm())
	}
	return nil
}

func hasExtKeyUsage(cert *x509.Certificate, want x509.ExtKeyUsage) bool {
	for _, u := range cert.ExtKeyUsage {
		if u == want {
			return true
		}
	}
	return false
}

func formatFingerprint(raw []byte) string {
	var b strings.Builder
	for i, v := range raw {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(strings.ToUpper(hex.EncodeToString([]byte{v})))
	}
	return b.String()
}

func dedupeStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		key := strings.ToLower(s)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, s)
	}
	return out
}

func dedupeIPs(in []net.IP) []net.IP {
	seen := make(map[string]struct{}, len(in))
	out := make([]net.IP, 0, len(in))
	for _, ip := range in {
		if ip == nil {
			continue
		}
		key := ip.String()
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, ip)
	}
	return out
}
