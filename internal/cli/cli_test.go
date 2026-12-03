package cli

import (
	"bytes"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func run(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	err := Run(args, &stdout, &stderr)
	return stdout.String(), stderr.String(), err
}

func TestVersionAndUsage(t *testing.T) {
	stdout, _, err := run(t, "version")
	if err != nil || !strings.Contains(stdout, "gogogo") {
		t.Fatalf("version: %q, %v", stdout, err)
	}
	oldVersion, oldBuildTime := Version, BuildTime
	Version, BuildTime = "1.2.3", "2026-12-02T10:00:00Z"
	t.Cleanup(func() { Version, BuildTime = oldVersion, oldBuildTime })
	stdout, _, err = run(t, "version")
	if err != nil || stdout != "gogogo 1.2.3 (built 2026-12-02T10:00:00Z)\n" {
		t.Fatalf("version with build time: %q, %v", stdout, err)
	}
	stdout, _, err = run(t, "--help")
	if err != nil || !strings.Contains(stdout, "pki") {
		t.Fatalf("help: %q, %v", stdout, err)
	}
	_, _, err = run(t)
	if !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("no-args error = %v, want flag.ErrHelp", err)
	}
	_, _, err = run(t, "bogus")
	if err == nil {
		t.Fatal("unknown command accepted")
	}
	_, _, err = run(t, "pki")
	if !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("bare pki error = %v, want flag.ErrHelp", err)
	}
}

func TestPKIWorkflow(t *testing.T) {
	root := t.TempDir()
	caDir := filepath.Join(root, "ca")
	nodeDir := filepath.Join(root, "nodes", "a")

	stdout, _, err := run(t, "pki", "init", "--out", caDir)
	if err != nil {
		t.Fatalf("pki init: %v", err)
	}
	if !strings.Contains(stdout, "CA created") {
		t.Fatalf("pki init output = %q", stdout)
	}

	stdout, _, err = run(t, "pki", "issue",
		"--ca", filepath.Join(caDir, "ca.crt"),
		"--ca-key", filepath.Join(caDir, "ca.key"),
		"--name", "a",
		"--days", "7",
		"--dns", "a.example.test",
		"--ip", "192.0.2.7",
		"--out", nodeDir,
	)
	if err != nil {
		t.Fatalf("pki issue: %v", err)
	}
	if !strings.Contains(stdout, "certificate issued") || !strings.Contains(stdout, "a.gogogo.internal") {
		t.Fatalf("pki issue output = %q", stdout)
	}
	if st, err := os.Stat(filepath.Join(nodeDir, "tls.key")); err != nil {
		t.Fatalf("node key: %v", err)
	} else if st.Mode().Perm() != 0o600 {
		t.Fatalf("node key mode = %04o", st.Mode().Perm())
	}

	stdout, _, err = run(t, "pki", "inspect", "--cert", filepath.Join(nodeDir, "tls.crt"))
	if err != nil {
		t.Fatalf("pki inspect: %v", err)
	}
	for _, want := range []string{"subject: a", "is_ca: false", "serverAuth, clientAuth", "a.gogogo.internal"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("pki inspect output missing %q:\n%s", want, stdout)
		}
	}

	for _, name := range []string{"a.gogogo.internal", "a.example.test", "192.0.2.7"} {
		stdout, _, err = run(t, "pki", "verify",
			"--ca", filepath.Join(caDir, "ca.crt"),
			"--cert", filepath.Join(nodeDir, "tls.crt"),
			"--dns", name,
		)
		if err != nil {
			t.Fatalf("pki verify %s: %v", name, err)
		}
		if !strings.Contains(stdout, "OK") {
			t.Fatalf("pki verify output = %q", stdout)
		}
	}
	if _, _, err := run(t, "pki", "verify",
		"--ca", filepath.Join(caDir, "ca.crt"),
		"--cert", filepath.Join(nodeDir, "tls.crt"),
		"--dns", "wrong.example.test",
	); err == nil {
		t.Fatal("pki verify accepted a wrong SAN")
	}
}

func TestPKIRejectsInvalidInput(t *testing.T) {
	root := t.TempDir()
	caDir := filepath.Join(root, "ca")
	if _, _, err := run(t, "pki", "init", "--out", caDir); err != nil {
		t.Fatalf("pki init: %v", err)
	}
	cases := [][]string{
		{"pki", "init", "--out", caDir},
		{"pki", "issue"},
		{"pki", "issue", "--ca", "x", "--ca-key", "y", "--name", "A", "--out", filepath.Join(root, "bad")},
		{"pki", "issue", "--ca", "x", "--ca-key", "y", "--name", "a", "--ip", "nope", "--out", filepath.Join(root, "bad2")},
		{"pki", "inspect"},
		{"pki", "verify", "--ca", "x"},
		{"pki", "bogus"},
	}
	for _, args := range cases {
		if _, _, err := run(t, args...); err == nil {
			t.Fatalf("%v accepted", args)
		}
	}
}

func TestServerFlagsRejected(t *testing.T) {
	_, stderr, err := run(t, "server",
		"--cert", "/tmp/missing.crt",
		"--key", "/tmp/missing.key",
		"--client-ca", "/tmp/missing-ca.crt",
		"--listen", "not-an-address",
	)
	if err == nil {
		t.Fatal("invalid server flags accepted")
	}
	if stderr == "" {
		// flag errors are printed to stderr by the flag package; the config
		// error itself is returned, so empty stderr is fine.
	}
	if _, _, err := run(t, "server", "--help"); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("server --help error = %v", err)
	}
}

func TestClientFlagsRejected(t *testing.T) {
	_, _, err := run(t, "client",
		"--server", "relay:7000",
		"--name", "B",
		"--cert", "/tmp/b.crt",
		"--key", "/tmp/b.key",
		"--ca", "/tmp/ca.crt",
	)
	if err == nil {
		t.Fatal("invalid client name accepted")
	}
	if _, _, err := run(t, "client", "--help"); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("client --help error = %v", err)
	}
}
