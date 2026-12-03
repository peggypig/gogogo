// Package config parses runtime configuration. All non-certificate settings
// are supplied as command-line flags; there is intentionally no config file.
package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gogogo/internal/pki"
	"gogogo/internal/protocol"
)

// ServerConfig is the relay server's runtime configuration.
type ServerConfig struct {
	Listen           string
	CertFile         string
	KeyFile          string
	ClientCAFile     string
	AllowedClients   map[string]struct{}
	RevokedSerials   map[string]struct{}
	Direct           string
	UDPListen        string
	Daemon           bool
	MaxClients       int
	MaxStreams       int
	HandshakeTimeout time.Duration
	StatusFile       string
	LogLevel         string
	LogFormat        string
}

// Forward maps one B-side local listener to a remote named service.
type Forward struct {
	Listen  string
	Target  string
	Service string
}

// ClientConfig is the runtime configuration shared by A and B. Clients are
// symmetric: a single process may both expose services and create forwards.
type ClientConfig struct {
	Server         string
	Name           string
	CertFile       string
	KeyFile        string
	CAFile         string
	ServerName     string
	Exposes        map[string]string
	ExposeModes    map[string]string
	ExposeCAFiles  []string
	Forwards       []Forward
	AllowClients   map[string]struct{}
	RevokedSerials map[string]struct{}
	Direct         string
	DirectListen   string
	Daemon         bool
	MaxStreams     int
	ConnectTimeout time.Duration
	LogLevel       string
	LogFormat      string
}

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

// ParseServer parses flags for the server subcommand.
func ParseServer(args []string, out io.Writer) (*ServerConfig, error) {
	fs := flag.NewFlagSet("server", flag.ContinueOnError)
	fs.SetOutput(out)
	var allowed, revoked stringList
	var verbose bool
	cfg := &ServerConfig{}
	fs.StringVar(&cfg.Listen, "listen", ":7000", "TCP listen address, e.g. :7000")
	fs.StringVar(&cfg.CertFile, "cert", "", "server certificate PEM file")
	fs.StringVar(&cfg.KeyFile, "key", "", "server private key PEM file (0600)")
	fs.StringVar(&cfg.ClientCAFile, "client-ca", "", "CA certificate used to verify clients")
	fs.Var(&allowed, "allowed-client", "allow only this client name (repeatable)")
	fs.Var(&revoked, "revoked-serial", "revoke this certificate serial, decimal or 0x-hex (repeatable)")
	fs.StringVar(&cfg.Direct, "direct", "auto", "direct-connect signaling and UDP address observer: auto or off")
	fs.StringVar(&cfg.UDPListen, "udp-listen", "", "UDP address observer listen address (default: same host/port as --listen)")
	fs.BoolVar(&cfg.Daemon, "d", false, "run in background")
	fs.BoolVar(&cfg.Daemon, "daemon", false, "run in background (same as -d)")
	fs.IntVar(&cfg.MaxClients, "max-clients", 100, "maximum concurrently registered clients")
	fs.IntVar(&cfg.MaxStreams, "max-streams", 256, "maximum active relay streams per client")
	fs.DurationVar(&cfg.HandshakeTimeout, "handshake-timeout", 10*time.Second, "TLS/yamux/control handshake timeout")
	fs.StringVar(&cfg.StatusFile, "status-file", "", "write relay status JSON to this file (absolute path)")
	fs.StringVar(&cfg.LogLevel, "log-level", "off", "log level: off, debug, info, warn, error")
	fs.StringVar(&cfg.LogFormat, "log-format", "text", "log format: text or json")
	fs.BoolVar(&verbose, "v", false, "enable info logs (shorthand for --log-level info)")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() != 0 {
		return nil, fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	if verbose && !flagProvided(fs, "log-level") {
		cfg.LogLevel = "info"
	}
	if cfg.CertFile == "" || cfg.KeyFile == "" || cfg.ClientCAFile == "" {
		return nil, errors.New("--cert, --key and --client-ca are required")
	}
	if err := validateListen(cfg.Listen, true); err != nil {
		return nil, fmt.Errorf("--listen: %w", err)
	}
	if cfg.MaxClients <= 0 {
		return nil, errors.New("--max-clients must be greater than zero")
	}
	if cfg.MaxStreams <= 0 {
		return nil, errors.New("--max-streams must be greater than zero")
	}
	if cfg.HandshakeTimeout <= 0 {
		return nil, errors.New("--handshake-timeout must be greater than zero")
	}
	var err error
	cfg.Direct, err = NormalizeDirect(cfg.Direct)
	if err != nil {
		return nil, fmt.Errorf("--direct: %w", err)
	}
	if cfg.UDPListen != "" {
		if err := validateListenAnyPort(cfg.UDPListen); err != nil {
			return nil, fmt.Errorf("--udp-listen: %w", err)
		}
	}
	if cfg.StatusFile != "" && !filepath.IsAbs(cfg.StatusFile) {
		return nil, errors.New("--status-file must be an absolute path")
	}
	if err := validateLog(cfg.LogLevel, cfg.LogFormat); err != nil {
		return nil, err
	}
	cfg.AllowedClients, err = parseNameSet(allowed)
	if err != nil {
		return nil, fmt.Errorf("--allowed-client: %w", err)
	}
	cfg.RevokedSerials, err = parseSerialSet(revoked)
	if err != nil {
		return nil, fmt.Errorf("--revoked-serial: %w", err)
	}
	return cfg, nil
}

// ParseClient parses flags for the client subcommand.
func ParseClient(args []string, out io.Writer) (*ClientConfig, error) {
	fs := flag.NewFlagSet("client", flag.ContinueOnError)
	fs.SetOutput(out)
	var exposes, exposeModes, exposeCAs, forwards, allowed, revoked stringList
	var verbose bool
	cfg := &ClientConfig{}
	fs.StringVar(&cfg.Server, "server", "", "relay server address, e.g. relay.example.com:7000")
	fs.StringVar(&cfg.Name, "name", "", "client name; must equal the certificate CN")
	fs.StringVar(&cfg.CertFile, "cert", "", "client certificate PEM file")
	fs.StringVar(&cfg.KeyFile, "key", "", "client private key PEM file (0600)")
	fs.StringVar(&cfg.CAFile, "ca", "", "CA certificate used to verify the relay and peers")
	fs.StringVar(&cfg.ServerName, "server-name", "", "override the relay TLS server name")
	fs.Var(&exposes, "expose", "expose a named service: name=host:port (repeatable)")
	fs.Var(&exposeModes, "expose-mode", "per-service mode: name=auto|http|https|tcp (repeatable)")
	fs.Var(&exposeCAs, "expose-ca", "extra CA certificate used to verify HTTPS upstreams (repeatable)")
	fs.Var(&forwards, "forward", "local forward: listen=target/service (repeatable)")
	fs.Var(&allowed, "allow-client", "allow only this client to access exposed services (repeatable)")
	fs.Var(&revoked, "revoked-serial", "revoke this client certificate serial, decimal or 0x-hex (repeatable)")
	fs.StringVar(&cfg.Direct, "direct", "auto", "direct connectivity: auto or off")
	fs.StringVar(&cfg.DirectListen, "direct-listen", ":0", "UDP listen address for direct connections")
	fs.BoolVar(&cfg.Daemon, "d", false, "run in background")
	fs.BoolVar(&cfg.Daemon, "daemon", false, "run in background (same as -d)")
	fs.IntVar(&cfg.MaxStreams, "max-streams", 256, "maximum active local/forward relay streams")
	fs.DurationVar(&cfg.ConnectTimeout, "connect-timeout", 10*time.Second, "relay connection and handshake timeout")
	fs.StringVar(&cfg.LogLevel, "log-level", "off", "log level: off, debug, info, warn, error")
	fs.StringVar(&cfg.LogFormat, "log-format", "text", "log format: text or json")
	fs.BoolVar(&verbose, "v", false, "enable info logs (shorthand for --log-level info)")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() != 0 {
		return nil, fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	if verbose && !flagProvided(fs, "log-level") {
		cfg.LogLevel = "info"
	}
	if cfg.Server == "" || cfg.Name == "" || cfg.CertFile == "" || cfg.KeyFile == "" || cfg.CAFile == "" {
		return nil, errors.New("--server, --name, --cert, --key and --ca are required")
	}
	if !protocol.ValidClientName(cfg.Name) {
		return nil, fmt.Errorf("--name %q must be lowercase letters, digits and '-', up to 63 characters", cfg.Name)
	}
	if err := validateHostPort(cfg.Server, false); err != nil {
		return nil, fmt.Errorf("--server: %w", err)
	}
	if cfg.ServerName != "" {
		if strings.ContainsAny(cfg.ServerName, " \t\r\n/") {
			return nil, errors.New("--server-name contains invalid characters")
		}
	}
	if cfg.MaxStreams <= 0 {
		return nil, errors.New("--max-streams must be greater than zero")
	}
	if cfg.ConnectTimeout <= 0 {
		return nil, errors.New("--connect-timeout must be greater than zero")
	}
	var err error
	cfg.Direct, err = NormalizeDirect(cfg.Direct)
	if err != nil {
		return nil, fmt.Errorf("--direct: %w", err)
	}
	if cfg.DirectListen != "" {
		if err := validateListenAnyPort(cfg.DirectListen); err != nil {
			return nil, fmt.Errorf("--direct-listen: %w", err)
		}
	}
	if err := validateLog(cfg.LogLevel, cfg.LogFormat); err != nil {
		return nil, err
	}
	cfg.Exposes, err = parseExposes(exposes)
	if err != nil {
		return nil, fmt.Errorf("--expose: %w", err)
	}
	cfg.ExposeModes, err = parseExposeModes(exposeModes, cfg.Exposes)
	if err != nil {
		return nil, fmt.Errorf("--expose-mode: %w", err)
	}
	cfg.ExposeCAFiles = []string(exposeCAs)
	cfg.Forwards, err = parseForwards(forwards)
	if err != nil {
		return nil, fmt.Errorf("--forward: %w", err)
	}
	cfg.AllowClients, err = parseNameSet(allowed)
	if err != nil {
		return nil, fmt.Errorf("--allow-client: %w", err)
	}
	cfg.RevokedSerials, err = parseSerialSet(revoked)
	if err != nil {
		return nil, fmt.Errorf("--revoked-serial: %w", err)
	}
	return cfg, nil
}

func parseExposes(values []string) (map[string]string, error) {
	out := make(map[string]string, len(values))
	for _, raw := range values {
		name, addr, ok := strings.Cut(raw, "=")
		if !ok {
			return nil, fmt.Errorf("%q must be name=host:port", raw)
		}
		name = strings.TrimSpace(name)
		addr = strings.TrimSpace(addr)
		if !protocol.ValidServiceName(name) {
			return nil, fmt.Errorf("invalid service name %q", name)
		}
		if err := validateHostPort(addr, false); err != nil {
			return nil, fmt.Errorf("service %q: %w", name, err)
		}
		host, _, _ := net.SplitHostPort(addr)
		if err := validateExposeHost(host); err != nil {
			return nil, fmt.Errorf("service %q: %w", name, err)
		}
		if _, exists := out[name]; exists {
			return nil, fmt.Errorf("duplicate service name %q", name)
		}
		out[name] = addr
	}
	return out, nil
}

func parseExposeModes(values []string, exposes map[string]string) (map[string]string, error) {
	if len(values) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(values))
	for _, raw := range values {
		name, mode, ok := strings.Cut(raw, "=")
		if !ok {
			return nil, fmt.Errorf("%q must be name=mode", raw)
		}
		name = strings.TrimSpace(name)
		mode = strings.ToLower(strings.TrimSpace(mode))
		if !protocol.ValidServiceName(name) {
			return nil, fmt.Errorf("invalid service name %q", name)
		}
		switch mode {
		case "auto", "http", "https", "tcp":
		default:
			return nil, fmt.Errorf("service %q: invalid mode %q (want auto, http, https or tcp)", name, mode)
		}
		if _, ok := exposes[name]; !ok {
			return nil, fmt.Errorf("service %q is not declared with --expose", name)
		}
		if _, exists := out[name]; exists {
			return nil, fmt.Errorf("duplicate mode for service %q", name)
		}
		out[name] = mode
	}
	return out, nil
}

func validateExposeHost(host string) error {
	if host == "" {
		return errors.New("missing host")
	}
	if net.ParseIP(host) != nil {
		return nil
	}
	if strings.ContainsAny(host, " \t\r\n/\\") {
		return fmt.Errorf("invalid host %q", host)
	}
	return nil
}

func parseForwards(values []string) ([]Forward, error) {
	out := make([]Forward, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, raw := range values {
		listen, target, ok := strings.Cut(raw, "=")
		if !ok {
			return nil, fmt.Errorf("%q must be listen=target/service", raw)
		}
		listen = strings.TrimSpace(listen)
		target = strings.TrimSpace(target)
		host, port, err := net.SplitHostPort(listen)
		if err != nil {
			return nil, fmt.Errorf("invalid listen address %q: %w", listen, err)
		}
		if host == "" {
			host = "127.0.0.1"
		}
		if err := validateHostPort(net.JoinHostPort(host, port), false); err != nil {
			return nil, fmt.Errorf("invalid listen address %q: %w", listen, err)
		}
		listen = net.JoinHostPort(host, port)
		client, service, ok := strings.Cut(target, "/")
		if !ok || client == "" || service == "" {
			return nil, fmt.Errorf("target %q must be client/service", target)
		}
		if !protocol.ValidClientName(client) {
			return nil, fmt.Errorf("invalid target client name %q", client)
		}
		if !protocol.ValidServiceName(service) {
			return nil, fmt.Errorf("invalid target service name %q", service)
		}
		if _, exists := seen[listen]; exists {
			return nil, fmt.Errorf("duplicate listen address %q", listen)
		}
		seen[listen] = struct{}{}
		out = append(out, Forward{Listen: listen, Target: client, Service: service})
	}
	return out, nil
}

func parseNameSet(values []string) (map[string]struct{}, error) {
	out := make(map[string]struct{}, len(values))
	for _, v := range values {
		v = strings.TrimSpace(v)
		if !protocol.ValidClientName(v) {
			return nil, fmt.Errorf("invalid client name %q", v)
		}
		out[v] = struct{}{}
	}
	return out, nil
}

func parseSerialSet(values []string) (map[string]struct{}, error) {
	out := make(map[string]struct{}, len(values))
	for _, v := range values {
		n, err := pki.ParseSerial(v)
		if err != nil {
			return nil, err
		}
		out[pki.SerialString(n)] = struct{}{}
	}
	return out, nil
}

// NormalizeDirect validates and normalizes a direct-connect mode. An empty
// value means off so callers constructing ClientConfig/ServerConfig directly
// (not through the CLI) retain relay-only behavior.
func NormalizeDirect(v string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "off":
		return "off", nil
	case "auto":
		return "auto", nil
	default:
		return "", fmt.Errorf("invalid mode %q (want auto or off)", v)
	}
}

func flagProvided(fs *flag.FlagSet, name string) bool {
	provided := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			provided = true
		}
	})
	return provided
}

func validateLog(level, format string) error {
	switch strings.ToLower(level) {
	case "off", "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("invalid --log-level %q", level)
	}
	switch strings.ToLower(format) {
	case "text", "json":
	default:
		return fmt.Errorf("invalid --log-format %q", format)
	}
	return nil
}

func validateListen(addr string, allowEmptyHost bool) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if host == "" && !allowEmptyHost {
		return errors.New("missing listen host")
	}
	return validatePort(port)
}

func validateHostPort(addr string, allowEmptyHost bool) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if host == "" && !allowEmptyHost {
		return errors.New("missing host")
	}
	return validatePort(port)
}

func validatePort(port string) error {
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("invalid port %q", port)
	}
	return nil
}

func validateListenAnyPort(addr string) error {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 0 || n > 65535 {
		return fmt.Errorf("invalid port %q", port)
	}
	return nil
}
