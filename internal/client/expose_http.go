package client

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"time"

	"gogogo/internal/config"
)

// httpExpose is the prebuilt reverse proxy for one named exposed service.
// Every forwarded connection for that service reuses it; only the per-connection
// http.Server differs.
type httpExpose struct {
	handler    http.Handler
	scheme     string
	host       string
	hostHeader string
}

// buildHTTPExposes prepares an HTTP reverse proxy for every expose that is not
// explicitly in raw TCP mode. Exposes keep their existing name=host:port syntax:
// a domain host becomes the upstream Host/SNI identity, an IP host keeps the
// client's Host header.
func buildHTTPExposes(cfg *config.ClientConfig, logger *slog.Logger) (map[string]*httpExpose, error) {
	roots, err := loadExposeCAs(cfg.ExposeCAFiles)
	if err != nil {
		return nil, err
	}
	timeout := cfg.ConnectTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	out := make(map[string]*httpExpose, len(cfg.Exposes))
	for name, addr := range cfg.Exposes {
		if cfg.ExposeModes[name] == "tcp" {
			continue
		}
		hx, err := newHTTPExpose(name, addr, cfg.ExposeModes[name], timeout, roots, logger)
		if err != nil {
			return nil, fmt.Errorf("expose %q: %w", name, err)
		}
		out[name] = hx
	}
	return out, nil
}

func newHTTPExpose(name, addr, mode string, timeout time.Duration, roots *x509.CertPool, logger *slog.Logger) (*httpExpose, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return nil, fmt.Errorf("missing host in %q", addr)
	}
	if strings.ContainsAny(host, " \t\r\n/\\") {
		return nil, fmt.Errorf("invalid host %q", host)
	}

	scheme := "http"
	switch mode {
	case "https":
		scheme = "https"
	case "http":
		scheme = "http"
	default:
		if port == "443" || port == "8443" {
			scheme = "https"
		}
	}

	// Only a DNS name carries a virtual-host identity. IP exposes keep whatever
	// Host the caller sent, which keeps --resolve / custom Host workflows useful.
	hostHeader := ""
	if net.ParseIP(host) == nil {
		if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
			hostHeader = host
		} else {
			hostHeader = net.JoinHostPort(host, port)
		}
	}

	targetURL := &url.URL{Scheme: scheme, Host: net.JoinHostPort(host, port)}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   timeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSClientConfig: &tls.Config{
			ServerName: host,
			RootCAs:    roots,
			MinVersion: tls.VersionTLS12,
		},
		ForceAttemptHTTP2:     false,
		DisableCompression:    true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: 0,
	}

	proxy := &httputil.ReverseProxy{
		Transport:     transport,
		FlushInterval: -1, // stream SSE and other incremental responses immediately
		ErrorLog:      log.New(io.Discard, "", 0),
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(targetURL)
			switch {
			case hostHeader != "":
				pr.Out.Host = hostHeader
			case pr.In.Host != "":
				pr.Out.Host = pr.In.Host
			}
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			logger.Warn("http expose upstream failed",
				"service", name, "host", host, "scheme", scheme, "error", err)
			w.WriteHeader(http.StatusBadGateway)
		},
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// CONNECT would turn the exposed listener into a general-purpose proxy.
		if r.Method == http.MethodConnect {
			http.Error(w, "CONNECT is not supported", http.StatusMethodNotAllowed)
			return
		}
		proxy.ServeHTTP(w, r)
	})

	return &httpExpose{
		handler:    handler,
		scheme:     scheme,
		host:       host,
		hostHeader: hostHeader,
	}, nil
}

// loadExposeCAs returns nil (system roots) when no --expose-ca was supplied.
// When files are supplied they augment the system pool rather than replace it.
func loadExposeCAs(files []string) (*x509.CertPool, error) {
	if len(files) == 0 {
		return nil, nil
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	for _, file := range files {
		pem, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("read expose CA %q: %w", file, err)
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("expose CA %q contains no certificates", file)
		}
	}
	return pool, nil
}
