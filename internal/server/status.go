package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// statusSchema is bumped when the on-disk status document changes in a way
// that older readers cannot safely interpret.
const statusSchema = 1

// statusDocument is the relay snapshot consumed by the OpenWrt LuCI app. It is
// intentionally small and contains only metadata the relay already knows; it
// never contains payload data or private keys.
type statusDocument struct {
	Schema    int            `json:"schema"`
	Role      string         `json:"role"`
	PID       int            `json:"pid"`
	StartedAt string         `json:"started_at"`
	UpdatedAt string         `json:"updated_at"`
	Listen    string         `json:"listen"`
	Direct    string         `json:"direct,omitempty"`
	Clients   []statusClient `json:"clients"`
}

type statusClient struct {
	Name        string   `json:"name"`
	Remote      string   `json:"remote"`
	Serial      string   `json:"serial"`
	ConnectedAt string   `json:"connected_at"`
	Services    []string `json:"services"`
	Streams     int      `json:"streams"`
}

func (s *Server) startStatus(ctx context.Context) {
	if s.cfg.StatusFile == "" {
		return
	}
	s.statusImmediate = make(chan struct{}, 1)
	s.statusStreams = make(chan struct{}, 1)
	s.statusWG.Add(1)
	go func() {
		defer s.statusWG.Done()
		s.statusLoop(ctx)
	}()
}

func (s *Server) statusLoop(ctx context.Context) {
	var timer *time.Timer
	var timerC <-chan time.Time
	stopTimer := func() {
		if timer == nil {
			return
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer = nil
		timerC = nil
	}
	scheduleTimer := func() {
		if timer != nil {
			return
		}
		timer = time.NewTimer(time.Second)
		timerC = timer.C
	}
	defer stopTimer()

	// Record the generation before each write. If a notification arrives while
	// the snapshot is being written, its signal may be coalesced away by the
	// buffered channel, but the generation check below still schedules a
	// follow-up write so no state change is lost.
	write := func() uint64 {
		gen := s.statusGeneration.Load()
		s.writeStatus()
		return gen
	}

	lastGen := write()
	if s.statusGeneration.Load() != lastGen {
		scheduleTimer()
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-s.statusImmediate:
			stopTimer()
			lastGen = write()
		case <-s.statusStreams:
			scheduleTimer()
			continue
		case <-timerC:
			timer = nil
			timerC = nil
			lastGen = write()
		}

		if s.statusGeneration.Load() != lastGen {
			scheduleTimer()
		}
	}
}

func (s *Server) notifyStatus() {
	if s.statusImmediate == nil {
		return
	}
	s.statusGeneration.Add(1)
	select {
	case s.statusImmediate <- struct{}{}:
	default:
	}
}

func (s *Server) notifyStreams() {
	if s.statusStreams == nil {
		return
	}
	s.statusGeneration.Add(1)
	select {
	case s.statusStreams <- struct{}{}:
	default:
	}
}

func (s *Server) writeStatus() {
	if s.cfg.StatusFile == "" {
		return
	}
	if err := writeStatusFile(s.cfg.StatusFile, s.statusSnapshot()); err != nil {
		s.logger.Warn("write status file failed", "path", s.cfg.StatusFile, "error", err)
	}
}

func (s *Server) statusSnapshot() statusDocument {
	now := time.Now().UTC()
	doc := statusDocument{
		Schema:    statusSchema,
		Role:      "relay",
		PID:       os.Getpid(),
		UpdatedAt: now.Format(time.RFC3339),
		Listen:    s.listenAddr,
		Direct:    s.cfg.Direct,
		Clients:   make([]statusClient, 0),
	}
	if !s.startedAt.IsZero() {
		doc.StartedAt = s.startedAt.UTC().Format(time.RFC3339)
	}

	s.mu.Lock()
	for _, cs := range s.sessions {
		services := make([]string, 0, len(cs.exposes))
		for service := range cs.exposes {
			services = append(services, service)
		}
		sort.Strings(services)
		client := statusClient{
			Name:     cs.name,
			Remote:   cs.remote,
			Serial:   cs.serial,
			Services: services,
			Streams:  len(cs.streams),
		}
		if !cs.connectedAt.IsZero() {
			client.ConnectedAt = cs.connectedAt.UTC().Format(time.RFC3339)
		}
		doc.Clients = append(doc.Clients, client)
	}
	s.mu.Unlock()

	sort.Slice(doc.Clients, func(i, j int) bool {
		return doc.Clients[i].Name < doc.Clients[j].Name
	})
	return doc
}

// writeStatusFile replaces path atomically so readers never observe a partial
// JSON document. The temporary file is created with mode 0600 and the parent
// directory is created with mode 0700 when missing.
func writeStatusFile(path string, doc statusDocument) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}

	tmp, err := os.CreateTemp(dir, ".status-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		if tmpName != "" {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}

	enc := json.NewEncoder(tmp)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	tmpName = ""
	return nil
}
