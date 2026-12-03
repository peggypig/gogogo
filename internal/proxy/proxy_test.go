package proxy

import (
	"io"
	"net"
	"testing"
	"time"
)

func TestRelayPropagatesHalfClose(t *testing.T) {
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("backend listen: %v", err)
	}
	defer backendLn.Close()
	frontLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("front listen: %v", err)
	}
	defer frontLn.Close()

	backendCh := make(chan net.Conn, 1)
	frontCh := make(chan net.Conn, 1)
	go func() {
		c, _ := backendLn.Accept()
		backendCh <- c
	}()
	go func() {
		c, _ := frontLn.Accept()
		frontCh <- c
	}()

	backendApp, err := net.DialTimeout("tcp", backendLn.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial backend: %v", err)
	}
	defer backendApp.Close()
	client, err := net.DialTimeout("tcp", frontLn.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial front: %v", err)
	}
	defer client.Close()
	front := <-frontCh
	backend := <-backendCh
	if front == nil || backend == nil {
		t.Fatal("failed to accept relay endpoints")
	}

	relayDone := make(chan Result, 1)
	go func() { relayDone <- Relay(front, backend) }()

	backendDone := make(chan struct{})
	go func() {
		defer close(backendDone)
		data, err := io.ReadAll(backendApp)
		if err != nil {
			t.Errorf("backend read: %v", err)
			return
		}
		if string(data) != "hello" {
			t.Errorf("backend got %q", data)
		}
		if _, err := backendApp.Write([]byte("reply")); err != nil {
			t.Errorf("backend write: %v", err)
			return
		}
		if tcp, ok := backendApp.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
	}()

	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := client.Write([]byte("hello")); err != nil {
		t.Fatalf("client write: %v", err)
	}
	if tcp, ok := client.(*net.TCPConn); ok {
		if err := tcp.CloseWrite(); err != nil {
			t.Fatalf("client close write: %v", err)
		}
	}
	got, err := io.ReadAll(client)
	if err != nil {
		t.Fatalf("client read: %v", err)
	}
	if string(got) != "reply" {
		t.Fatalf("client got %q, want reply", got)
	}
	<-backendDone
	select {
	case res := <-relayDone:
		if res.Err != nil {
			t.Fatalf("relay error: %v", res.Err)
		}
		if res.FromB != 5 || res.FromA != 5 {
			t.Fatalf("bytes = %+v, want 5/5", res)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("relay did not finish")
	}
}
