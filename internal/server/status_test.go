package server

import (
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gogogo/internal/config"
)

func testStatusServer(t *testing.T) *Server {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	return &Server{
		cfg: &config.ServerConfig{
			Direct:     "auto",
			StatusFile: filepath.Join(t.TempDir(), "gogogo", "status.json"),
		},
		logger:     logger,
		sessions:   make(map[string]*clientSession),
		startedAt:  time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC),
		listenAddr: ":7000",
	}
}

func TestStatusSnapshot(t *testing.T) {
	s := testStatusServer(t)
	b := &clientSession{
		name:        "b",
		remote:      "198.51.100.20:41000",
		serial:      "2",
		connectedAt: time.Date(2026, 12, 3, 10, 1, 2, 0, time.UTC),
		exposes:     map[string]struct{}{"ssh": {}, "web": {}},
		streams:     make(chan struct{}, 4),
	}
	b.streams <- struct{}{}
	s.sessions["b"] = b
	s.sessions["a"] = &clientSession{
		name:        "a",
		remote:      "198.51.100.10:41000",
		serial:      "1",
		connectedAt: time.Date(2026, 12, 3, 10, 0, 30, 0, time.UTC),
		exposes:     map[string]struct{}{"db": {}},
		streams:     make(chan struct{}, 4),
	}

	doc := s.statusSnapshot()
	if doc.Schema != 1 || doc.Role != "relay" || doc.PID != os.Getpid() {
		t.Fatalf("unexpected document header: %+v", doc)
	}
	if doc.StartedAt != "2026-12-03T10:00:00Z" || doc.Listen != ":7000" || doc.Direct != "auto" {
		t.Fatalf("unexpected document metadata: %+v", doc)
	}
	if len(doc.Clients) != 2 {
		t.Fatalf("clients = %d", len(doc.Clients))
	}
	if doc.Clients[0].Name != "a" || doc.Clients[1].Name != "b" {
		t.Fatalf("clients are not sorted: %+v", doc.Clients)
	}
	if got := doc.Clients[1].Services; len(got) != 2 || got[0] != "ssh" || got[1] != "web" {
		t.Fatalf("services = %v", got)
	}
	if doc.Clients[1].Streams != 1 {
		t.Fatalf("streams = %d", doc.Clients[1].Streams)
	}
	if doc.Clients[1].ConnectedAt != "2026-12-03T10:01:02Z" {
		t.Fatalf("connected_at = %q", doc.Clients[1].ConnectedAt)
	}
}

func TestWriteStatusFile(t *testing.T) {
	s := testStatusServer(t)
	s.sessions["a"] = &clientSession{
		name:        "a",
		remote:      "192.0.2.1:1234",
		serial:      "1",
		connectedAt: time.Date(2026, 12, 3, 10, 0, 30, 0, time.UTC),
		exposes:     map[string]struct{}{"ssh": {}},
		streams:     make(chan struct{}, 1),
	}

	if err := writeStatusFile(s.cfg.StatusFile, s.statusSnapshot()); err != nil {
		t.Fatalf("writeStatusFile: %v", err)
	}

	info, err := os.Stat(s.cfg.StatusFile)
	if err != nil {
		t.Fatalf("stat status file: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("status file mode = %o, want 600", got)
	}
	dirInfo, err := os.Stat(filepath.Dir(s.cfg.StatusFile))
	if err != nil {
		t.Fatalf("stat status dir: %v", err)
	}
	if got := dirInfo.Mode().Perm(); got != 0o700 {
		t.Fatalf("status dir mode = %o, want 700", got)
	}

	data, err := os.ReadFile(s.cfg.StatusFile)
	if err != nil {
		t.Fatalf("read status file: %v", err)
	}
	var doc statusDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("decode status file: %v", err)
	}
	if len(doc.Clients) != 1 || doc.Clients[0].Name != "a" {
		t.Fatalf("decoded document = %+v", doc)
	}

	entries, err := os.ReadDir(filepath.Dir(s.cfg.StatusFile))
	if err != nil {
		t.Fatalf("read status dir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "status.json" {
		t.Fatalf("temporary files left behind: %+v", entries)
	}
}

func TestStatusNotifiesWithoutBlocking(t *testing.T) {
	s := testStatusServer(t)
	s.statusImmediate = make(chan struct{}, 1)
	s.statusStreams = make(chan struct{}, 1)
	for i := 0; i < 10; i++ {
		s.notifyStatus()
		s.notifyStreams()
	}
	if len(s.statusImmediate) != 1 || len(s.statusStreams) != 1 {
		t.Fatalf("notifications were not coalesced: %d/%d", len(s.statusImmediate), len(s.statusStreams))
	}
	if got := s.statusGeneration.Load(); got != 20 {
		t.Fatalf("generation = %d, want 20", got)
	}
}
