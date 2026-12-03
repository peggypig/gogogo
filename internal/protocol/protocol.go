// Package protocol defines the control messages exchanged over a yamux
// stream. Data-plane traffic is never framed by this package; it is raw TLS
// records after the relay has been accepted.
package protocol

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"sort"
	"strconv"
)

const (
	// MaxControlFrame bounds a control message. Anything larger is treated as
	// a protocol error rather than being allocated.
	MaxControlFrame = 64 << 10
	// MaxCandidates bounds the number of direct-connect candidates a peer may
	// supply. Keep this small: every candidate causes a UDP probe.
	MaxCandidates = 16
)

const (
	TypeHello    = "hello"
	TypeHelloAck = "hello_ack"
	TypeRelay    = "relay"
	TypeRelayAck = "relay_ack"
	TypeOpen     = "open"

	// Direct-path signaling. It travels over the relay's control session,
	// but the relay only forwards it and never carries direct data.
	TypeDirectRequest  = "direct_request"
	TypeDirectOffer    = "direct_offer"
	TypeDirectAnswer   = "direct_answer"
	TypeDirectHello    = "direct_hello"
	TypeDirectHelloAck = "direct_hello_ack"
	TypeDirectOpen     = "direct_open"
	TypeDirectOpenAck  = "direct_open_ack"
)

var (
	serviceNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	clientNameRE  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	signalIDRE    = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)
)

// Message is the only structure written to a control stream. Fields are
// populated according to Type.
type Message struct {
	Type       string   `json:"type"`
	Name       string   `json:"name,omitempty"`
	Exposes    []string `json:"exposes,omitempty"`
	Target     string   `json:"target,omitempty"`
	Service    string   `json:"service,omitempty"`
	From       string   `json:"from,omitempty"`
	To         string   `json:"to,omitempty"`
	ID         string   `json:"id,omitempty"`
	Candidates []string `json:"candidates,omitempty"`
	UDPPort    string   `json:"udp_port,omitempty"`
	Direct     bool     `json:"direct,omitempty"`
	Serial     string   `json:"serial,omitempty"`
	Accept     bool     `json:"accept,omitempty"`
	Error      string   `json:"error,omitempty"`
}

// ValidServiceName reports whether s is safe to use as a named service.
func ValidServiceName(s string) bool {
	return serviceNameRE.MatchString(s)
}

// ValidClientName reports whether s is safe to use as a client name and as a
// DNS label in <name>.gogogo.internal.
func ValidClientName(s string) bool {
	return clientNameRE.MatchString(s)
}

// ValidSignalID reports whether s is a well-formed opaque signaling ID.
func ValidSignalID(s string) bool {
	return signalIDRE.MatchString(s)
}

// NewSignalID returns a random opaque signaling ID.
func NewSignalID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate signal id: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// ValidCandidate reports whether s is a usable direct-connect candidate.
// Unspecified, loopback, multicast and link-local addresses are rejected: they
// cannot identify a remote peer and would turn signaling into a local network
// probe.
func ValidCandidate(s string) bool {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return false
	}
	if host == "" {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return false
	}
	if ip.Equal(net.IPv4bcast) {
		return false
	}
	n, err := strconv.Atoi(port)
	return err == nil && n > 0 && n <= 65535
}

// NormalizeCandidates validates, deduplicates and sorts candidates. Sorting
// makes signaling deterministic so a repeated request does not cause a new
// probe order.
func NormalizeCandidates(in []string) ([]string, error) {
	if len(in) > MaxCandidates {
		return nil, fmt.Errorf("too many candidates: %d", len(in))
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		if !ValidCandidate(raw) {
			return nil, fmt.Errorf("invalid candidate %q", raw)
		}
		host, port, _ := net.SplitHostPort(raw)
		ip := net.ParseIP(host)
		normalized := net.JoinHostPort(ip.String(), port)
		if _, ok := seen[normalized]; ok {
			continue
		}
		seen[normalized] = struct{}{}
		out = append(out, normalized)
	}
	sort.Strings(out)
	return out, nil
}

// WriteMessage writes a length-prefixed JSON message.
func WriteMessage(w io.Writer, m *Message) error {
	if m == nil {
		return errors.New("nil control message")
	}
	body, err := json.Marshal(m)
	if err != nil {
		return fmt.Errorf("marshal control message: %w", err)
	}
	if len(body) > MaxControlFrame {
		return fmt.Errorf("control message too large: %d bytes", len(body))
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(body)))
	if _, err := w.Write(hdr[:]); err != nil {
		return fmt.Errorf("write control header: %w", err)
	}
	if _, err := w.Write(body); err != nil {
		return fmt.Errorf("write control body: %w", err)
	}
	return nil
}

// ReadMessage reads a length-prefixed JSON message.
func ReadMessage(r io.Reader) (*Message, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, fmt.Errorf("read control header: %w", err)
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 {
		return nil, errors.New("empty control message")
	}
	if n > MaxControlFrame {
		return nil, fmt.Errorf("control message too large: %d bytes", n)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, fmt.Errorf("read control body: %w", err)
	}
	var m Message
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, fmt.Errorf("decode control message: %w", err)
	}
	if m.Type == "" {
		return nil, errors.New("control message has no type")
	}
	return &m, nil
}
