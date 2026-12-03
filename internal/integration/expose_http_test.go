package integration_test

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"gogogo/internal/config"
)

type pairOptions struct {
	direct  bool
	exposes map[string]string
	modes   map[string]string
	caFiles []string
}

// startPair starts a relay, an exposing node A and a forwarding node B. The
// returned address is B's plaintext local listener.
func startPair(t *testing.T, ca certPaths, opts pairOptions) (string, *runningClient, *runningClient) {
	t.Helper()
	serverCert := issueCert(t, ca, "server", "server", []string{"relay.test"}, nil)
	aCert := issueCert(t, ca, "a", "a", nil, nil)
	bCert := issueCert(t, ca, "b", "b", nil, nil)

	serverCfg := &config.ServerConfig{
		CertFile:         serverCert.cert,
		KeyFile:          serverCert.key,
		ClientCAFile:     ca.cert,
		MaxClients:       10,
		MaxStreams:       32,
		HandshakeTimeout: 3 * time.Second,
	}
	if opts.direct {
		serverCfg.Direct = "auto"
	}
	relay := startRelay(t, serverCfg)

	aCfg := &config.ClientConfig{
		Server:         relay.addr,
		Name:           "a",
		CertFile:       aCert.cert,
		KeyFile:        aCert.key,
		CAFile:         ca.cert,
		ServerName:     "relay.test",
		Exposes:        opts.exposes,
		ExposeModes:    opts.modes,
		ExposeCAFiles:  opts.caFiles,
		MaxStreams:     32,
		ConnectTimeout: 3 * time.Second,
	}
	if opts.direct {
		aCfg.Direct = "auto"
		aCfg.DirectListen = directListenAddr(t)
	}
	a := startClient(t, aCfg)
	waitReady(t, a.client)

	listenAddr := freeAddr(t)
	bCfg := &config.ClientConfig{
		Server:         relay.addr,
		Name:           "b",
		CertFile:       bCert.cert,
		KeyFile:        bCert.key,
		CAFile:         ca.cert,
		ServerName:     "relay.test",
		Forwards:       []config.Forward{{Listen: listenAddr, Target: "a", Service: "web"}},
		MaxStreams:     32,
		ConnectTimeout: 3 * time.Second,
	}
	if opts.direct {
		bCfg.Direct = "auto"
		bCfg.DirectListen = directListenAddr(t)
	}
	b := startClient(t, bCfg)
	waitReady(t, b.client)
	if opts.direct {
		waitDirectReady(t, b.client, "a", 20*time.Second)
	}
	return listenAddr, a, b
}

type upstream struct {
	host string // DNS name and port, e.g. localhost:4567
}

func startHTTPUpstream(t *testing.T, handler http.Handler) upstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	srv := &http.Server{Handler: handler}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("upstream address: %v", err)
	}
	return upstream{host: "localhost:" + port}
}

func startTLSUpstream(t *testing.T, cert certPaths, handler http.Handler) upstream {
	t.Helper()
	pair, err := tls.LoadX509KeyPair(cert.cert, cert.key)
	if err != nil {
		t.Fatalf("load upstream certificate: %v", err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{pair},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("listen TLS upstream: %v", err)
	}
	srv := &http.Server{Handler: handler}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("upstream address: %v", err)
	}
	return upstream{host: "localhost:" + port}
}

func caPool(t *testing.T, path string) *x509.CertPool {
	t.Helper()
	pem, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read CA: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		t.Fatalf("CA %s contains no certificates", path)
	}
	return pool
}

func httpGet(t *testing.T, url string) (int, string) {
	t.Helper()
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy:             nil,
			DisableKeepAlives: true,
		},
	}
	resp, err := client.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return resp.StatusCode, string(body)
}

func testHTTPExpose(t *testing.T, mode string) {
	t.Helper()
	ca := initCA(t)
	seenHost := make(chan string, 1)
	up := startHTTPUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case seenHost <- r.Host:
		default:
		}
		w.Header().Set("X-Upstream-Host", r.Host)
		fmt.Fprintf(w, "path=%s", r.URL.Path)
	}))

	modes := map[string]string(nil)
	if mode != "" {
		modes = map[string]string{"web": mode}
	}
	listenAddr, _, _ := startPair(t, ca, pairOptions{
		exposes: map[string]string{"web": up.host},
		modes:   modes,
	})

	status, body := httpGet(t, "http://"+listenAddr+"/v1/chat/completions?stream=false")
	if status != http.StatusOK {
		t.Fatalf("status = %d, body = %q", status, body)
	}
	if body != "path=/v1/chat/completions" {
		t.Fatalf("body = %q", body)
	}
	select {
	case host := <-seenHost:
		if host != up.host {
			t.Fatalf("upstream Host = %q, want %q", host, up.host)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("upstream never saw the request")
	}
}

func TestHTTPExposeRewritesHost(t *testing.T) {
	// Explicit HTTP mode skips sniffing and always uses the reverse proxy.
	testHTTPExpose(t, "http")
}

func TestHTTPExposeAutoSniff(t *testing.T) {
	// Auto mode must recognize an HTTP/1 request line and use the reverse proxy.
	testHTTPExpose(t, "")
}

func TestHTTPSExposeInjectsSNI(t *testing.T) {
	ca := initCA(t)
	upstreamCert := issueCert(t, ca, "upstream", "upstream", []string{"localhost"}, nil)
	type observation struct {
		host string
		sni  string
	}
	seen := make(chan observation, 1)
	up := startTLSUpstream(t, upstreamCert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case seen <- observation{host: r.Host, sni: r.TLS.ServerName}:
		default:
		}
		fmt.Fprint(w, "secure")
	}))

	listenAddr, _, _ := startPair(t, ca, pairOptions{
		exposes: map[string]string{"web": up.host},
		modes:   map[string]string{"web": "https"},
		caFiles: []string{ca.cert},
	})

	status, body := httpGet(t, "http://"+listenAddr+"/secure")
	if status != http.StatusOK || body != "secure" {
		t.Fatalf("status = %d, body = %q", status, body)
	}
	select {
	case got := <-seen:
		if got.host != up.host {
			t.Fatalf("upstream Host = %q, want %q", got.host, up.host)
		}
		if got.sni != "localhost" {
			t.Fatalf("upstream SNI = %q, want localhost", got.sni)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("upstream never saw the request")
	}
}

func TestTLSExposePassthrough(t *testing.T) {
	ca := initCA(t)
	upstreamCert := issueCert(t, ca, "upstream", "upstream", []string{"localhost"}, nil)
	up := startTLSUpstream(t, upstreamCert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "host=%s sni=%s", r.Host, r.TLS.ServerName)
	}))

	// Auto mode must leave a client TLS ClientHello untouched so the client's
	// own SNI and certificate verification still apply end to end.
	listenAddr, _, _ := startPair(t, ca, pairOptions{
		exposes: map[string]string{"web": up.host},
	})

	conn, err := tls.Dial("tcp", listenAddr, &tls.Config{
		ServerName: "localhost",
		RootCAs:    caPool(t, ca.cert),
		MinVersion: tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("TLS dial through tunnel: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := fmt.Fprintf(conn, "GET /passthrough HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatalf("write request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "sni=localhost") {
		t.Fatalf("status = %d, body = %q", resp.StatusCode, body)
	}
}

func TestHTTPExposeStreamsSSE(t *testing.T) {
	ca := initCA(t)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseUpstream := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseUpstream()

	up := startHTTPUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		flusher, _ := w.(http.Flusher)
		fmt.Fprint(w, "data: first\n\n")
		if flusher != nil {
			flusher.Flush()
		}
		<-release
		fmt.Fprint(w, "data: second\n\n")
		if flusher != nil {
			flusher.Flush()
		}
	}))

	listenAddr, _, _ := startPair(t, ca, pairOptions{
		exposes: map[string]string{"web": up.host},
	})

	client := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			Proxy:             nil,
			DisableKeepAlives: true,
		},
	}
	resp, err := client.Get("http://" + listenAddr + "/events")
	if err != nil {
		t.Fatalf("GET events: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}

	br := bufio.NewReader(resp.Body)
	lineCh := make(chan string, 1)
	go func() {
		line, _ := br.ReadString('\n')
		lineCh <- line
	}()
	select {
	case line := <-lineCh:
		if line != "data: first\n" {
			t.Fatalf("first SSE line = %q", line)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first SSE event was not streamed to the client")
	}

	releaseUpstream()
	rest, err := io.ReadAll(br)
	if err != nil {
		t.Fatalf("read remaining stream: %v", err)
	}
	if !strings.Contains(string(rest), "data: second") {
		t.Fatalf("remaining stream = %q", rest)
	}
}

func TestHTTPExposeKeepAlive(t *testing.T) {
	ca := initCA(t)
	up := startHTTPUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))

	listenAddr, _, b := startPair(t, ca, pairOptions{
		exposes: map[string]string{"web": up.host},
		modes:   map[string]string{"web": "http"},
	})

	transport := &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 1}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}

	before := b.client.Stats().RelayForwards
	for i := 0; i < 3; i++ {
		resp, err := client.Get(fmt.Sprintf("http://%s/keep/%d", listenAddr, i))
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || string(body) != "ok" || resp.StatusCode != http.StatusOK {
			t.Fatalf("request %d: status = %d, body = %q, error = %v", i, resp.StatusCode, body, err)
		}
	}
	after := b.client.Stats().RelayForwards
	if after-before != 1 {
		t.Fatalf("3 keep-alive requests opened %d tunnel connections, want 1", after-before)
	}
}

func TestHTTPExposeDirectPath(t *testing.T) {
	ca := initCA(t)
	up := startHTTPUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "direct host=%s", r.Host)
	}))

	listenAddr, _, b := startPair(t, ca, pairOptions{
		direct:  true,
		exposes: map[string]string{"web": up.host},
	})

	status, body := httpGet(t, "http://"+listenAddr+"/direct")
	if status != http.StatusOK {
		t.Fatalf("status = %d, body = %q", status, body)
	}
	if body != "direct host="+up.host {
		t.Fatalf("body = %q, want host %q", body, up.host)
	}
	if stats := b.client.Stats(); stats.DirectForwards == 0 {
		t.Fatalf("HTTP forward did not use the direct path: %+v", stats)
	}
}
