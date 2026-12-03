package config

import (
	"io"
	"strings"
	"testing"
)

func baseClientArgs() []string {
	return []string{
		"--server", "relay.example.com:7000",
		"--name", "b",
		"--cert", "/tmp/b.crt",
		"--key", "/tmp/b.key",
		"--ca", "/tmp/ca.crt",
	}
}

func TestParseServer(t *testing.T) {
	cfg, err := ParseServer([]string{
		"--listen", ":7000",
		"--cert", "/tmp/server.crt",
		"--key", "/tmp/server.key",
		"--client-ca", "/tmp/ca.crt",
		"--allowed-client", "a",
		"--allowed-client", "b",
		"--revoked-serial", "0x7b",
		"--max-clients", "20",
		"--max-streams", "64",
		"--handshake-timeout", "5s",
		"--status-file", "/var/run/gogogo/status.json",
		"--log-level", "debug",
		"--log-format", "json",
	}, io.Discard)
	if err != nil {
		t.Fatalf("ParseServer: %v", err)
	}
	if cfg.Listen != ":7000" || cfg.MaxClients != 20 || cfg.MaxStreams != 64 {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	if cfg.StatusFile != "/var/run/gogogo/status.json" {
		t.Fatalf("status file = %q", cfg.StatusFile)
	}
	if _, ok := cfg.AllowedClients["a"]; !ok {
		t.Fatal("allowed client a missing")
	}
	if _, ok := cfg.RevokedSerials["123"]; !ok {
		t.Fatal("revoked serial 123 missing")
	}
}

func TestDirectFlags(t *testing.T) {
	serverCfg, err := ParseServer([]string{
		"--cert", "/tmp/server.crt",
		"--key", "/tmp/server.key",
		"--client-ca", "/tmp/ca.crt",
	}, io.Discard)
	if err != nil {
		t.Fatalf("ParseServer defaults: %v", err)
	}
	if serverCfg.Direct != "auto" || serverCfg.UDPListen != "" {
		t.Fatalf("server direct defaults = %q/%q", serverCfg.Direct, serverCfg.UDPListen)
	}
	serverCfg, err = ParseServer([]string{
		"--cert", "/tmp/server.crt",
		"--key", "/tmp/server.key",
		"--client-ca", "/tmp/ca.crt",
		"--direct", "off",
		"--udp-listen", "127.0.0.1:7001",
	}, io.Discard)
	if err != nil {
		t.Fatalf("ParseServer direct flags: %v", err)
	}
	if serverCfg.Direct != "off" || serverCfg.UDPListen != "127.0.0.1:7001" {
		t.Fatalf("server direct config = %q/%q", serverCfg.Direct, serverCfg.UDPListen)
	}

	clientCfg, err := ParseClient(baseClientArgs(), io.Discard)
	if err != nil {
		t.Fatalf("ParseClient defaults: %v", err)
	}
	if clientCfg.Direct != "auto" || clientCfg.DirectListen != ":0" {
		t.Fatalf("client direct defaults = %q/%q", clientCfg.Direct, clientCfg.DirectListen)
	}
	clientCfg, err = ParseClient(append(baseClientArgs(),
		"--direct", "off", "--direct-listen", "127.0.0.1:0"), io.Discard)
	if err != nil {
		t.Fatalf("ParseClient direct flags: %v", err)
	}
	if clientCfg.Direct != "off" || clientCfg.DirectListen != "127.0.0.1:0" {
		t.Fatalf("client direct config = %q/%q", clientCfg.Direct, clientCfg.DirectListen)
	}

	if mode, err := NormalizeDirect(""); err != nil || mode != "off" {
		t.Fatalf("NormalizeDirect(empty) = %q, %v", mode, err)
	}
	if _, err := NormalizeDirect("always"); err == nil {
		t.Fatal("invalid direct mode accepted")
	}
}

func TestDaemonFlag(t *testing.T) {
	serverArgs := []string{
		"--cert", "/tmp/server.crt",
		"--key", "/tmp/server.key",
		"--client-ca", "/tmp/ca.crt",
	}
	serverCfg, err := ParseServer(serverArgs, io.Discard)
	if err != nil {
		t.Fatalf("ParseServer defaults: %v", err)
	}
	if serverCfg.Daemon {
		t.Fatal("server daemon defaults to true")
	}
	serverCfg, err = ParseServer(append(serverArgs, "-d"), io.Discard)
	if err != nil {
		t.Fatalf("ParseServer -d: %v", err)
	}
	if !serverCfg.Daemon {
		t.Fatal("server -d was not parsed")
	}

	clientCfg, err := ParseClient(baseClientArgs(), io.Discard)
	if err != nil {
		t.Fatalf("ParseClient defaults: %v", err)
	}
	if clientCfg.Daemon {
		t.Fatal("client daemon defaults to true")
	}
	clientCfg, err = ParseClient(append(baseClientArgs(), "--daemon"), io.Discard)
	if err != nil {
		t.Fatalf("ParseClient --daemon: %v", err)
	}
	if !clientCfg.Daemon {
		t.Fatal("client --daemon was not parsed")
	}
}

func TestParseServerValidation(t *testing.T) {
	base := []string{
		"--cert", "/tmp/server.crt",
		"--key", "/tmp/server.key",
		"--client-ca", "/tmp/ca.crt",
	}
	cases := []struct {
		name string
		args []string
	}{
		{"missing cert", []string{"--key", "/tmp/k", "--client-ca", "/tmp/ca"}},
		{"bad listen", append(append([]string{}, base...), "--listen", "no-port")},
		{"bad max clients", append(append([]string{}, base...), "--max-clients", "0")},
		{"bad max streams", append(append([]string{}, base...), "--max-streams", "-1")},
		{"bad timeout", append(append([]string{}, base...), "--handshake-timeout", "0s")},
		{"bad log level", append(append([]string{}, base...), "--log-level", "trace")},
		{"bad log format", append(append([]string{}, base...), "--log-format", "xml")},
		{"bad allow name", append(append([]string{}, base...), "--allowed-client", "A")},
		{"bad serial", append(append([]string{}, base...), "--revoked-serial", "nope")},
		{"bad direct", append(append([]string{}, base...), "--direct", "always")},
		{"bad udp listen", append(append([]string{}, base...), "--udp-listen", "no-port")},
		{"relative status file", append(append([]string{}, base...), "--status-file", "status.json")},
		{"positional", append(append([]string{}, base...), "extra")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseServer(tc.args, io.Discard); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestParseClient(t *testing.T) {
	args := append(baseClientArgs(),
		"--expose", "ssh=192.168.1.50:22",
		"--expose", "web=[::1]:8080",
		"--forward", ":2222=a/ssh",
		"--forward", "127.0.0.1:3306=a/mysql",
		"--allow-client", "a",
		"--revoked-serial", "42",
		"--server-name", "relay.example.com",
		"--max-streams", "10",
		"--connect-timeout", "3s",
	)
	cfg, err := ParseClient(args, io.Discard)
	if err != nil {
		t.Fatalf("ParseClient: %v", err)
	}
	if cfg.Exposes["ssh"] != "192.168.1.50:22" || cfg.Exposes["web"] != "[::1]:8080" {
		t.Fatalf("exposes = %+v", cfg.Exposes)
	}
	if len(cfg.Forwards) != 2 {
		t.Fatalf("forwards = %d", len(cfg.Forwards))
	}
	if cfg.Forwards[0].Listen != "127.0.0.1:2222" {
		t.Fatalf("default listen host = %q", cfg.Forwards[0].Listen)
	}
	if cfg.Forwards[0].Target != "a" || cfg.Forwards[0].Service != "ssh" {
		t.Fatalf("forward = %+v", cfg.Forwards[0])
	}
	if _, ok := cfg.AllowClients["a"]; !ok {
		t.Fatal("allow client missing")
	}
	if _, ok := cfg.RevokedSerials["42"]; !ok {
		t.Fatal("revoked serial missing")
	}
}

func TestParseExposeModesAndCAs(t *testing.T) {
	cfg, err := ParseClient(append(baseClientArgs(),
		"--expose", "web=example.com:443",
		"--expose", "raw=127.0.0.1:22",
		"--expose", "plain=example.com:80",
		"--expose-mode", "web=https",
		"--expose-mode", "raw=tcp",
		"--expose-ca", "/tmp/extra-ca.pem",
		"--expose-ca", "/tmp/other-ca.pem",
	), io.Discard)
	if err != nil {
		t.Fatalf("ParseClient: %v", err)
	}
	if cfg.ExposeModes["web"] != "https" || cfg.ExposeModes["raw"] != "tcp" {
		t.Fatalf("expose modes = %+v", cfg.ExposeModes)
	}
	if _, ok := cfg.ExposeModes["plain"]; ok {
		t.Fatal("plain should default to auto")
	}
	if len(cfg.ExposeCAFiles) != 2 || cfg.ExposeCAFiles[0] != "/tmp/extra-ca.pem" {
		t.Fatalf("expose CAs = %+v", cfg.ExposeCAFiles)
	}
}

func TestParseClientValidation(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{"missing server", []string{"--name", "b", "--cert", "/c", "--key", "/k", "--ca", "/ca"}},
		{"bad name", append(baseClientArgs(), "--name", "B")},
		{"bad service", append(baseClientArgs(), "--expose", "bad name=127.0.0.1:22")},
		{"duplicate service", append(baseClientArgs(), "--expose", "ssh=127.0.0.1:22", "--expose", "ssh=127.0.0.1:23")},
		{"bad target port", append(baseClientArgs(), "--expose", "ssh=127.0.0.1:70000")},
		{"missing target host", append(baseClientArgs(), "--expose", "ssh=:22")},
		{"bad target host", append(baseClientArgs(), "--expose", "ssh=bad host:22")},
		{"mode without expose", append(baseClientArgs(), "--expose-mode", "web=https")},
		{"bad mode", append(baseClientArgs(), "--expose", "web=example.com:443", "--expose-mode", "web=udp")},
		{"mode missing value", append(baseClientArgs(), "--expose", "web=example.com:443", "--expose-mode", "web")},
		{"duplicate mode", append(baseClientArgs(), "--expose", "web=example.com:443", "--expose-mode", "web=http", "--expose-mode", "web=https")},
		{"bad forward", append(baseClientArgs(), "--forward", "127.0.0.1:2222")},
		{"bad forward client", append(baseClientArgs(), "--forward", "127.0.0.1:2222=A/ssh")},
		{"bad forward service", append(baseClientArgs(), "--forward", "127.0.0.1:2222=a/")},
		{"duplicate listen", append(baseClientArgs(), "--forward", "127.0.0.1:2222=a/ssh", "--forward", "127.0.0.1:2222=a/web")},
		{"bad max streams", append(baseClientArgs(), "--max-streams", "0")},
		{"bad timeout", append(baseClientArgs(), "--connect-timeout", "-1s")},
		{"bad direct", append(baseClientArgs(), "--direct", "always")},
		{"bad direct listen", append(baseClientArgs(), "--direct-listen", "no-port")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseClient(tc.args, io.Discard); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestVerboseLogging(t *testing.T) {
	serverArgs := []string{
		"--cert", "/tmp/server.crt",
		"--key", "/tmp/server.key",
		"--client-ca", "/tmp/ca.crt",
	}
	cfg, err := ParseServer(serverArgs, io.Discard)
	if err != nil {
		t.Fatalf("ParseServer: %v", err)
	}
	if cfg.LogLevel != "off" {
		t.Fatalf("default server log level = %q, want off", cfg.LogLevel)
	}
	cfg, err = ParseServer(append(append([]string{}, serverArgs...), "-v"), io.Discard)
	if err != nil {
		t.Fatalf("ParseServer -v: %v", err)
	}
	if cfg.LogLevel != "info" {
		t.Fatalf("server -v log level = %q, want info", cfg.LogLevel)
	}
	cfg, err = ParseServer(append(append([]string{}, serverArgs...), "-v", "--log-level", "debug"), io.Discard)
	if err != nil {
		t.Fatalf("ParseServer -v --log-level: %v", err)
	}
	if cfg.LogLevel != "debug" {
		t.Fatalf("explicit log level = %q, want debug", cfg.LogLevel)
	}

	clientCfg, err := ParseClient(baseClientArgs(), io.Discard)
	if err != nil {
		t.Fatalf("ParseClient: %v", err)
	}
	if clientCfg.LogLevel != "off" {
		t.Fatalf("default client log level = %q, want off", clientCfg.LogLevel)
	}
	clientCfg, err = ParseClient(append(baseClientArgs(), "-v"), io.Discard)
	if err != nil {
		t.Fatalf("ParseClient -v: %v", err)
	}
	if clientCfg.LogLevel != "info" {
		t.Fatalf("client -v log level = %q, want info", clientCfg.LogLevel)
	}
}

func TestParseClientRequiresCA(t *testing.T) {
	args := []string{"--server", "relay:7000", "--name", "b", "--cert", "/c", "--key", "/k"}
	_, err := ParseClient(args, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "--ca") {
		t.Fatalf("error = %v", err)
	}
}
