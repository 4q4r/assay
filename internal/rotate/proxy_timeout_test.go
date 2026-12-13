package rotate

// The h1 steady loop classifies its own poll deadlines with the production
// isTimeoutError; the h2 test installs no client deadline and never calls it.
// What the h1 loop can detect therefore depends on this predicate: it must
// accept deadline shapes — including one that is not a net.Error — and reject
// close, reset, EOF and protocol shapes. A narrowed predicate is otherwise
// unobservable — with isTimeoutError forced to `return false` the h1 steady test
// stayed green (0.42s), and the stale-cap scenario (30s cap, 600ms stalled
// origin) went green at 0.51s where the shipped predicate fails loudly at
// ~3.04s. The table below is the canary: it pins every accepted shape and every
// rejected one, so dropping the errors.Is branch fails the sentinel-only row and
// dropping the net.Error branch fails the context row.

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

// sentinelOnlyError reports a deadline through Is alone: it is not a net.Error,
// so only the errors.Is branch of isTimeoutError can accept it. Every real
// deadline shape also implements net.Error, so without this type a net.Error-only
// predicate would pass the whole table.
type sentinelOnlyError struct{}

func (sentinelOnlyError) Error() string { return "deadline exceeded through Is only" }

func (sentinelOnlyError) Is(target error) bool { return target == os.ErrDeadlineExceeded }

// TestIsTimeoutError pins the timeout predicate over the shapes the proxy sees.
func TestIsTimeoutError(t *testing.T) {
	tests := []struct {
		name  string
		err   error
		build func(t *testing.T) error
		want  bool
	}{
		{name: "deadline exceeded sentinel", err: os.ErrDeadlineExceeded, want: true},
		{name: "wrapped deadline exceeded", err: fmt.Errorf("read upstream: %w", os.ErrDeadlineExceeded), want: true},
		{name: "context deadline", err: context.DeadlineExceeded, want: true},
		{name: "deadline sentinel without net.Error", err: sentinelOnlyError{}, want: true},
		{name: "socket read timeout", build: socketReadTimeout, want: true},
		{name: "socket write timeout", build: socketWriteTimeout, want: true},
		{name: "nil", err: nil, want: false},
		{name: "io.EOF", err: io.EOF, want: false},
		{name: "io.ErrUnexpectedEOF", err: io.ErrUnexpectedEOF, want: false},
		{name: "net.ErrClosed", err: net.ErrClosed, want: false},
		{name: "connection reset", err: &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}, want: false},
		{name: "tls alert", err: tls.AlertError(40), want: false},
		{name: "http2 connection error", err: http2.ConnectionError(http2.ErrCodeProtocol), want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.err
			if tc.build != nil {
				err = tc.build(t)
			}
			assert.Equal(t, tc.want, isTimeoutError(err),
				"isTimeoutError must classify the %s shape as %t: the h1 steady loop's mutant "+
					"detection depends on this predicate accepting every deadline shape, including "+
					"one that is not a net.Error, and rejecting close, reset, EOF and protocol shapes",
				tc.name, tc.want)
		})
	}
}

// socketReadTimeout returns the error a Read reports after an already-expired
// deadline. The deadline sits in the past, so the runtime poller fails the call
// immediately instead of waiting on a peer that never writes.
func socketReadTimeout(t *testing.T) error {
	t.Helper()
	client := tcpPair(t)
	_ = client.SetReadDeadline(time.Now().Add(-time.Second))
	_, err := client.Read(make([]byte, 8))
	require.Error(t, err, "a read past its deadline must fail")
	return err
}

// socketWriteTimeout returns the error a Write reports after an already-expired
// deadline. A loopback socket buffer would accept this request, so only the
// expired deadline can make the write fail — deterministically, before any byte
// is handed to the kernel.
func socketWriteTimeout(t *testing.T) error {
	t.Helper()
	client := tcpPair(t)
	_ = client.SetWriteDeadline(time.Now().Add(-time.Second))
	_, err := client.Write([]byte("GET /timeout HTTP/1.1\r\nHost: timeout.test\r\n\r\n"))
	require.Error(t, err, "a write past its deadline must fail")
	return err
}

// tcpPair returns the client end of a loopback TCP connection whose peer never
// reads or writes, so a deadline is the only thing that can end an operation.
func tcpPair(t *testing.T) net.Conn {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	type acceptResult struct {
		conn net.Conn
		err  error
	}
	accepted := make(chan acceptResult, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		accepted <- acceptResult{conn: conn, err: acceptErr}
	}()
	client, err := (&net.Dialer{Timeout: 5 * time.Second}).
		DialContext(context.Background(), "tcp", listener.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	result := <-accepted
	require.NoError(t, result.err)
	t.Cleanup(func() { _ = result.conn.Close() })
	return client
}
