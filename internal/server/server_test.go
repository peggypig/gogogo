package server

import (
	"errors"
	"fmt"
	"net"
	"syscall"
	"testing"
)

func TestHandshakeLimiterPerIPAndGlobal(t *testing.T) {
	l := newHandshakeLimiter(2, 1)

	if !l.acquire("a") {
		t.Fatal("first handshake from a was rejected")
	}
	if l.acquire("a") {
		t.Fatal("second concurrent handshake from a was accepted")
	}
	if !l.acquire("b") {
		t.Fatal("first handshake from b was rejected")
	}
	if l.acquire("c") {
		t.Fatal("global handshake limit was not enforced")
	}

	l.release("a")
	if !l.acquire("a") {
		t.Fatal("handshake from a was rejected after release")
	}
	if l.acquire("b") {
		t.Fatal("global limit was not enforced after replacement")
	}
	l.release("a")
	l.release("b")
	if !l.acquire("c") {
		t.Fatal("handshake slots were not released")
	}
	l.release("c")
}

func TestRetryableAcceptError(t *testing.T) {
	for _, err := range []error{
		syscall.EMFILE,
		syscall.ENFILE,
		syscall.ENOBUFS,
		syscall.ENOMEM,
		syscall.ECONNABORTED,
		syscall.ECONNRESET,
		fmt.Errorf("accept: %w", syscall.EMFILE),
		&net.DNSError{Err: "timeout", IsTimeout: true},
	} {
		if !retryableAcceptError(err) {
			t.Errorf("retryableAcceptError(%v) = false", err)
		}
	}
	for _, err := range []error{
		nil,
		errors.New("listener is broken"),
		net.ErrClosed,
		&net.DNSError{Err: "not found"},
	} {
		if retryableAcceptError(err) {
			t.Errorf("retryableAcceptError(%v) = true", err)
		}
	}
}
