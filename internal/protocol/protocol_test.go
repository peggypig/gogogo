package protocol

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestMessageRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	want := &Message{Type: TypeRelay, Target: "a", Service: "ssh", From: "b", Error: "none"}
	if err := WriteMessage(&buf, want); err != nil {
		t.Fatalf("write: %v", err)
	}
	got, err := ReadMessage(&buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if got.Type != want.Type || got.Target != want.Target || got.Service != want.Service || got.From != want.From || got.Error != want.Error {
		t.Fatalf("round trip = %+v, want %+v", got, want)
	}
	if buf.Len() != 0 {
		t.Fatalf("%d trailing bytes", buf.Len())
	}
}

func TestReadRejectsOversizedFrame(t *testing.T) {
	var buf bytes.Buffer
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], MaxControlFrame+1)
	buf.Write(hdr[:])
	if _, err := ReadMessage(&buf); err == nil {
		t.Fatal("oversized frame accepted")
	}
}

func TestReadRejectsZeroLength(t *testing.T) {
	var buf bytes.Buffer
	buf.Write([]byte{0, 0, 0, 0})
	if _, err := ReadMessage(&buf); err == nil {
		t.Fatal("zero-length frame accepted")
	}
}

func TestReadRejectsBadJSON(t *testing.T) {
	var buf bytes.Buffer
	body := []byte("not json")
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(body)))
	buf.Write(hdr[:])
	buf.Write(body)
	if _, err := ReadMessage(&buf); err == nil {
		t.Fatal("invalid JSON accepted")
	}
}

func TestReadRejectsMissingType(t *testing.T) {
	var buf bytes.Buffer
	body := []byte(`{"name":"a"}`)
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(body)))
	buf.Write(hdr[:])
	buf.Write(body)
	if _, err := ReadMessage(&buf); err == nil {
		t.Fatal("message without type accepted")
	}
}

func TestReadTruncated(t *testing.T) {
	var buf bytes.Buffer
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], 10)
	buf.Write(hdr[:])
	buf.WriteString("short")
	_, err := ReadMessage(&buf)
	if err == nil {
		t.Fatal("truncated frame accepted")
	}
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("error = %v, want unexpected EOF", err)
	}
}

func TestWriteRejectsOversizedMessage(t *testing.T) {
	var buf bytes.Buffer
	err := WriteMessage(&buf, &Message{Type: TypeHello, Error: strings.Repeat("x", MaxControlFrame+1)})
	if err == nil {
		t.Fatal("oversized message written")
	}
}

func TestSignalID(t *testing.T) {
	seen := make(map[string]struct{})
	for i := 0; i < 64; i++ {
		id, err := NewSignalID()
		if err != nil {
			t.Fatalf("NewSignalID: %v", err)
		}
		if !ValidSignalID(id) {
			t.Fatalf("generated signal ID %q is invalid", id)
		}
		if _, ok := seen[id]; ok {
			t.Fatalf("duplicate signal ID %q", id)
		}
		seen[id] = struct{}{}
	}
	for _, id := range []string{"", "short", strings.Repeat("x", 65), "bad/id", "bad id"} {
		if ValidSignalID(id) {
			t.Errorf("ValidSignalID(%q) = true", id)
		}
	}
}

func TestCandidateValidation(t *testing.T) {
	for _, candidate := range []string{
		"192.0.2.10:5000",
		"198.51.100.20:443",
		"[2001:db8::1]:7000",
	} {
		if !ValidCandidate(candidate) {
			t.Errorf("ValidCandidate(%q) = false", candidate)
		}
	}
	for _, candidate := range []string{
		"",
		"example.com:5000",
		"127.0.0.1:5000",
		"127.0.0.2:5000",
		"[::1]:5000",
		"127.0.0.1",
		"127.0.0.1:0",
		"127.0.0.1:65536",
		"0.0.0.0:5000",
		"[::]:5000",
		"224.0.0.1:5000",
		"255.255.255.255:5000",
		"169.254.1.1:5000",
		"[fe80::1]:5000",
	} {
		if ValidCandidate(candidate) {
			t.Errorf("ValidCandidate(%q) = true", candidate)
		}
	}
}

func TestNormalizeCandidates(t *testing.T) {
	got, err := NormalizeCandidates([]string{"192.0.2.10:10", "[2001:db8::1]:20", "192.0.2.10:10"})
	if err != nil {
		t.Fatalf("NormalizeCandidates: %v", err)
	}
	want := []string{"192.0.2.10:10", "[2001:db8::1]:20"}
	if len(got) != len(want) {
		t.Fatalf("candidates = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("candidates = %v, want %v", got, want)
		}
	}
	if _, err := NormalizeCandidates([]string{"127.0.0.1:5000"}); err == nil {
		t.Fatal("loopback candidate accepted")
	}
	if _, err := NormalizeCandidates([]string{"invalid"}); err == nil {
		t.Fatal("invalid candidate accepted")
	}
	tooMany := make([]string, MaxCandidates+1)
	for i := range tooMany {
		tooMany[i] = "192.0.2.1:5000"
	}
	if _, err := NormalizeCandidates(tooMany); err == nil {
		t.Fatal("oversized candidate list accepted")
	}
}

func TestNameValidation(t *testing.T) {
	for _, name := range []string{"a", "node-1", "abc123"} {
		if !ValidClientName(name) {
			t.Errorf("ValidClientName(%q) = false", name)
		}
	}
	for _, name := range []string{"", "A", "../x", "a_b", "a.b", strings.Repeat("a", 64)} {
		if ValidClientName(name) {
			t.Errorf("ValidClientName(%q) = true", name)
		}
	}
	for _, name := range []string{"ssh", "web-1", "db_main", "a.b"} {
		if !ValidServiceName(name) {
			t.Errorf("ValidServiceName(%q) = false", name)
		}
	}
	for _, name := range []string{"", "../x", "-bad", "a b"} {
		if ValidServiceName(name) {
			t.Errorf("ValidServiceName(%q) = true", name)
		}
	}
}
