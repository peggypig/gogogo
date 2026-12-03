// Package cli wires the gogogo subcommands.
package cli

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"gogogo/internal/client"
	"gogogo/internal/config"
	"gogogo/internal/daemon"
	"gogogo/internal/logging"
	"gogogo/internal/pki"
	"gogogo/internal/server"
)

// Version is the user-visible build version.
var Version = "dev"

// BuildTime is the UTC timestamp injected at link time by the build system.
// It is empty for plain `go build`, in which case version output stays short.
var BuildTime = ""

// Run dispatches a subcommand. flag.ErrHelp is returned when help was printed.
func Run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		usage(stderr)
		return flag.ErrHelp
	}
	switch args[0] {
	case "-h", "--help", "help":
		usage(stdout)
		return nil
	case "version", "--version":
		if BuildTime == "" {
			fmt.Fprintf(stdout, "gogogo %s\n", Version)
		} else {
			fmt.Fprintf(stdout, "gogogo %s (built %s)\n", Version, BuildTime)
		}
		return nil
	case "server":
		return runServer(args[1:], stdout, stderr)
	case "client":
		return runClient(args[1:], stdout, stderr)
	case "pki":
		return runPKI(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		usage(stderr)
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `gogogo - private relay tunnel

Usage:
  gogogo server [flags]
  gogogo client [flags]
  gogogo pki <init|issue|inspect|verify> [flags]
  gogogo version

Run "gogogo <command> -h" for command flags.
`)
}

func runServer(args []string, stdout, stderr io.Writer) error {
	cfg, err := config.ParseServer(args, stderr)
	if err != nil {
		return err
	}
	logger, err := logging.New(cfg.LogLevel, cfg.LogFormat)
	if err != nil {
		return err
	}
	if cfg.Daemon && !daemon.IsChild() {
		// Validate certificates and TLS setup before the parent reports
		// success; the child repeats this during its own startup.
		if _, err := server.New(cfg, logger); err != nil {
			return err
		}
		return daemon.Start(append([]string{"server"}, args...), stdout)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return server.Run(ctx, cfg, logger)
}

func runClient(args []string, stdout, stderr io.Writer) error {
	cfg, err := config.ParseClient(args, stderr)
	if err != nil {
		return err
	}
	logger, err := logging.New(cfg.LogLevel, cfg.LogFormat)
	if err != nil {
		return err
	}
	c, err := client.New(cfg, logger)
	if err != nil {
		return err
	}
	if cfg.Daemon && !daemon.IsChild() {
		return daemon.Start(append([]string{"client"}, args...), stdout)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return c.Run(ctx)
}

func runPKI(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		pkiUsage(stderr)
		return flag.ErrHelp
	}
	switch args[0] {
	case "-h", "--help", "help":
		pkiUsage(stdout)
		return nil
	case "init":
		return runPKIInit(args[1:], stdout, stderr)
	case "issue":
		return runPKIIssue(args[1:], stdout, stderr)
	case "inspect":
		return runPKIInspect(args[1:], stdout, stderr)
	case "verify":
		return runPKIVerify(args[1:], stdout, stderr)
	default:
		pkiUsage(stderr)
		return fmt.Errorf("unknown pki command %q", args[0])
	}
}

func pkiUsage(w io.Writer) {
	fmt.Fprint(w, `gogogo pki - offline certificate management

  gogogo pki init    --out ./pki
  gogogo pki issue   --ca ./pki/ca.crt --ca-key ./pki/ca.key \
                     --name a --days 365 --out ./pki/nodes/a
  gogogo pki inspect --cert ./pki/nodes/a/tls.crt
  gogogo pki verify  --ca ./pki/ca.crt --cert ./pki/nodes/a/tls.crt \
                     --dns a.gogogo.internal
`)
}

func runPKIInit(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("pki init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "pki", "CA output directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("pki init takes no positional arguments")
	}
	cert, err := pki.InitCA(*out)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "CA created\n  cert: %s\n  key:  %s\n  serial: %s\n  sha256: %s\n",
		filepath.Join(*out, pki.CACertFile), filepath.Join(*out, pki.CAKeyFile), cert.SerialNumber, pki.Fingerprint(cert))
	fmt.Fprintln(stdout, "Keep ca.key offline; never copy it to the relay or clients.")
	return nil
}

func runPKIIssue(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("pki issue", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var dnsNames, ipStrings stringList
	ca := fs.String("ca", "", "CA certificate file")
	caKey := fs.String("ca-key", "", "CA private key file")
	name := fs.String("name", "", "certificate CN and client name")
	days := fs.Int("days", 365, "validity in days")
	out := fs.String("out", "", "output directory")
	fs.Var(&dnsNames, "dns", "additional DNS SAN (repeatable)")
	fs.Var(&ipStrings, "ip", "additional IP SAN (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("pki issue takes no positional arguments")
	}
	if *ca == "" || *caKey == "" || *name == "" || *out == "" {
		return errors.New("--ca, --ca-key, --name and --out are required")
	}
	ips := make([]net.IP, 0, len(ipStrings))
	for _, s := range ipStrings {
		ip := net.ParseIP(strings.TrimSpace(s))
		if ip == nil {
			return fmt.Errorf("invalid --ip %q", s)
		}
		ips = append(ips, ip)
	}
	issued, err := pki.Issue(pki.IssueOptions{
		CACertFile: *ca,
		CAKeyFile:  *caKey,
		Name:       *name,
		DNSNames:   dnsNames,
		IPs:        ips,
		Days:       *days,
		OutDir:     *out,
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "certificate issued\n  cert: %s\n  key:  %s\n  CN: %s\n  serial: %s (0x%x)\n  sha256: %s\n  not_after: %s\n",
		issued.CertFile, issued.KeyFile, *name, issued.Serial, issued.Serial, issued.Fingerprint,
		issued.NotAfter.UTC().Format(time.RFC3339))
	fmt.Fprintf(stdout, "  dns: %s\n", strings.Join(issued.DNSNames, ", "))
	if len(issued.IPs) > 0 {
		parts := make([]string, len(issued.IPs))
		for i, ip := range issued.IPs {
			parts[i] = ip.String()
		}
		fmt.Fprintf(stdout, "  ip:  %s\n", strings.Join(parts, ", "))
	}
	return nil
}

func runPKIInspect(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("pki inspect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	certFile := fs.String("cert", "", "certificate file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *certFile == "" {
		return errors.New("--cert is required")
	}
	info, err := pki.Inspect(*certFile)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "subject: %s\nissuer: %s\nserial: %s (0x%x)\nis_ca: %t\nnot_before: %s\nnot_after: %s\nsha256: %s\n",
		info.Subject, info.Issuer, info.Serial, info.Serial, info.IsCA,
		info.NotBefore.UTC().Format(time.RFC3339), info.NotAfter.UTC().Format(time.RFC3339), info.Fingerprint)
	fmt.Fprintf(stdout, "dns: %s\n", strings.Join(info.DNSNames, ", "))
	if len(info.IPs) > 0 {
		parts := make([]string, len(info.IPs))
		for i, ip := range info.IPs {
			parts[i] = ip.String()
		}
		fmt.Fprintf(stdout, "ip: %s\n", strings.Join(parts, ", "))
	}
	fmt.Fprintf(stdout, "extended_key_usage: %s\n", ekuStrings(info.ExtKeyUsage))
	return nil
}

func runPKIVerify(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("pki verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var dnsNames, ipStrings stringList
	ca := fs.String("ca", "", "CA certificate file")
	certFile := fs.String("cert", "", "certificate file")
	fs.Var(&dnsNames, "dns", "DNS name that must be present in the certificate (repeatable)")
	fs.Var(&ipStrings, "ip", "IP address that must be present in the certificate (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *ca == "" || *certFile == "" {
		return errors.New("--ca and --cert are required")
	}
	names := append([]string{}, dnsNames...)
	names = append(names, ipStrings...)
	if len(names) == 0 {
		if err := pki.VerifyChain(*ca, *certFile, ""); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "OK: certificate chains to the CA")
		return nil
	}
	for _, name := range names {
		if err := pki.VerifyChain(*ca, *certFile, name); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	fmt.Fprintf(stdout, "OK: certificate chains to the CA and matches %s\n", strings.Join(names, ", "))
	return nil
}

func ekuStrings(usages []x509.ExtKeyUsage) string {
	parts := make([]string, 0, len(usages))
	for _, u := range usages {
		switch u {
		case x509.ExtKeyUsageAny:
			parts = append(parts, "any")
		case x509.ExtKeyUsageServerAuth:
			parts = append(parts, "serverAuth")
		case x509.ExtKeyUsageClientAuth:
			parts = append(parts, "clientAuth")
		case x509.ExtKeyUsageCodeSigning:
			parts = append(parts, "codeSigning")
		case x509.ExtKeyUsageEmailProtection:
			parts = append(parts, "emailProtection")
		case x509.ExtKeyUsageTimeStamping:
			parts = append(parts, "timeStamping")
		case x509.ExtKeyUsageOCSPSigning:
			parts = append(parts, "ocspSigning")
		default:
			parts = append(parts, fmt.Sprintf("eku(%d)", u))
		}
	}
	return strings.Join(parts, ", ")
}

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}
