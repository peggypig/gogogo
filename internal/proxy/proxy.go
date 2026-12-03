// Package proxy copies bytes in both directions and preserves half-close
// where the underlying connection supports it (notably TLS and TCP).
package proxy

import (
	"errors"
	"io"
	"net"
)

// Result reports the bytes copied in each direction and the first non-benign
// copy error.
type Result struct {
	// FromB is the number of bytes copied from the B-side connection to A.
	FromB int64
	// FromA is the number of bytes copied from A back to B.
	FromA int64
	Err   error
}

type outcome struct {
	dir int // 0: b->a, 1: a->b
	n   int64
	err error
}

type closeWriter interface {
	CloseWrite() error
}

// Relay copies until both directions are finished, then closes both
// connections. A clean EOF is propagated with CloseWrite when available.
func Relay(a, b net.Conn) Result {
	ch := make(chan outcome, 2)
	go pump(a, b, 0, ch)
	go pump(b, a, 1, ch)

	first := <-ch
	second := <-ch
	res := Result{}
	for _, o := range []outcome{first, second} {
		if o.err != nil && res.Err == nil && !isBenign(o.err) {
			res.Err = o.err
		}
		if o.dir == 0 {
			res.FromB = o.n
		} else {
			res.FromA = o.n
		}
	}
	_ = a.Close()
	_ = b.Close()
	return res
}

func pump(dst, src net.Conn, dir int, ch chan<- outcome) {
	n, err := io.Copy(dst, src)
	if err == nil {
		if cw, ok := dst.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
	} else {
		// An error (not EOF) means the other direction may be blocked forever.
		// Unblock it by closing both endpoints.
		_ = dst.Close()
		_ = src.Close()
	}
	ch <- outcome{dir: dir, n: n, err: err}
}

func isBenign(err error) bool {
	return errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF)
}
