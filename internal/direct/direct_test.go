package direct

import (
	"net"
	"testing"
)

func TestHostCandidatesSkipLoopback(t *testing.T) {
	loopback, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen loopback UDP: %v", err)
	}
	defer loopback.Close()
	if got := hostCandidates(loopback); len(got) != 0 {
		t.Fatalf("loopback listener advertised candidates: %v", got)
	}

	any, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		t.Fatalf("listen wildcard UDP: %v", err)
	}
	defer any.Close()
	for _, candidate := range hostCandidates(any) {
		host, _, err := net.SplitHostPort(candidate)
		if err != nil {
			t.Fatalf("candidate %q: %v", candidate, err)
		}
		ip := net.ParseIP(host)
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			t.Fatalf("unusable candidate %q", candidate)
		}
	}
}
