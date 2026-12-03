package client

import (
	"bufio"
	"io"
	"net"
	"testing"
	"time"
)

func pipeWithPayload(t *testing.T, payload []byte) (net.Conn, *bufio.Reader) {
	t.Helper()
	local, remote := net.Pipe()
	t.Cleanup(func() {
		_ = local.Close()
		_ = remote.Close()
	})
	go func() {
		_, _ = remote.Write(payload)
		_ = remote.Close()
	}()
	return local, bufio.NewReaderSize(local, sniffBufferSize)
}

func TestSniffProto(t *testing.T) {
	cases := []struct {
		name    string
		payload []byte
		want    exposureProto
	}{
		{
			name:    "http get",
			payload: []byte("GET /v1/chat/completions HTTP/1.1\r\nHost: a.com\r\n\r\n"),
			want:    protoHTTP1,
		},
		{
			name:    "http post",
			payload: []byte("POST /v1/chat HTTP/1.1\r\nContent-Length: 0\r\n\r\n"),
			want:    protoHTTP1,
		},
		{
			name:    "http extension method",
			payload: []byte("PROPFIND /dav HTTP/1.1\r\nHost: a.com\r\n\r\n"),
			want:    protoHTTP1,
		},
		{
			name:    "h2c preface stays raw",
			payload: []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"),
			want:    protoRaw,
		},
		{
			name:    "tls client hello",
			payload: []byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00},
			want:    protoTLS,
		},
		{
			name:    "lowercase raw bytes",
			payload: []byte("hello through the relay"),
			want:    protoRaw,
		},
		{
			name:    "server banner is raw",
			payload: []byte("SSH-2.0-OpenSSH_9.0\r\n"),
			want:    protoRaw,
		},
		{
			name:    "binary is raw",
			payload: []byte{0x00, 0x01, 0x02, 0x03, 0xff},
			want:    protoRaw,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn, br := pipeWithPayload(t, tc.payload)
			if got := sniffProto(br, conn); got != tc.want {
				t.Fatalf("sniffProto = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSniffProtoPreservesBytes(t *testing.T) {
	for _, payload := range [][]byte{
		[]byte("GET /x HTTP/1.1\r\nHost: a.com\r\n\r\nbody-bytes"),
		{0x16, 0x03, 0x01, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef},
		[]byte("opaque payload without any newline"),
	} {
		conn, br := pipeWithPayload(t, payload)
		_ = sniffProto(br, conn)
		bc := &bufferedConn{Conn: conn, prefix: bufferedPrefix(br)}
		got, err := io.ReadAll(bc)
		if err != nil {
			t.Fatalf("read buffered conn: %v", err)
		}
		if string(got) != string(payload) {
			t.Fatalf("preserved bytes = %q, want %q", got, payload)
		}
	}
}

func TestSniffProtoSilentPeerTimesOutToRaw(t *testing.T) {
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	br := bufio.NewReaderSize(local, sniffBufferSize)

	started := time.Now()
	got := sniffProto(br, local)
	if got != protoRaw {
		t.Fatalf("silent peer sniff = %v, want raw", got)
	}
	if elapsed := time.Since(started); elapsed < sniffTimeout/2 {
		t.Fatalf("silent peer returned after %s, expected to wait for the sniff timeout", elapsed)
	}
}
