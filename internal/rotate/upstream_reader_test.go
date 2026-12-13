package rotate

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// drainUpstreamReaders empties the process-wide upstream reader free list so a
// test can control exactly which reader a tunnel borrows.
func drainUpstreamReaders() []*bufio.Reader {
	var readers []*bufio.Reader
	for {
		select {
		case reader := <-proxyUpstreamReaders:
			readers = append(readers, reader)
		default:
			return readers
		}
	}
}

// restoreUpstreamReaders puts the readers a test drained back on the free list,
// so the pool state does not depend on test order.
func restoreUpstreamReaders(readers []*bufio.Reader) {
	for _, reader := range readers {
		releaseUpstreamReader(reader)
	}
}

// TestUpstreamReaderReuseDropsStaleBytes pins the free list's reset contract: a
// reader parked with bytes still buffered for the tunnel that just ended must
// hand the next tunnel an empty buffer, and must not keep the ended connection
// reachable.
func TestUpstreamReaderReuseDropsStaleBytes(t *testing.T) {
	saved := drainUpstreamReaders()
	t.Cleanup(func() { restoreUpstreamReaders(saved) })

	first, firstPeer := net.Pipe()
	t.Cleanup(func() {
		_ = first.Close()
		_ = firstPeer.Close()
	})
	go func() {
		// The head and the stale bytes leave in one write, so the reader has
		// them buffered together exactly like a real CONNECT answer with bytes
		// past the head.
		_, _ = io.WriteString(firstPeer, "HTTP/1.1 200 Connection established\r\n\r\nSTALE-CANARY")
	}()
	reader := upstreamReader(first)
	_, head, err := readRawHead(reader)
	require.NoError(t, err)
	require.Equal(t, "HTTP/1.1 200 Connection established", head.Line)
	require.Positive(t, reader.Buffered(), "the canary is buffered past the head")

	releaseUpstreamReader(reader)
	_, err = reader.ReadByte()
	require.ErrorIs(t, err, io.EOF,
		"a parked reader answers EOF instead of reading a connection that ended")

	second, secondPeer := net.Pipe()
	t.Cleanup(func() {
		_ = second.Close()
		_ = secondPeer.Close()
	})
	go func() {
		_, _ = io.WriteString(secondPeer, "HTTP/1.1 200 OK\r\n\r\nfresh")
	}()
	reused := upstreamReader(second)
	require.Same(t, reader, reused, "the reader is taken from the free list")

	raw, freshHead, err := readRawHead(reused)
	require.NoError(t, err)
	require.Equal(t, "HTTP/1.1 200 OK", freshHead.Line)
	assert.NotContains(t, string(raw), "STALE-CANARY",
		"bytes buffered for the previous tunnel never reach the next one")
	rest := make([]byte, len("fresh"))
	_, err = io.ReadFull(reused, rest)
	require.NoError(t, err)
	assert.Equal(t, "fresh", string(rest), "the next tunnel reads its own bytes")
}

// scriptedUpstreamDial answers every upstream CONNECT with one scripted reply
// and keeps the tunnel open until the proxy closes it, so the reply is what the
// CONNECT handshake reads.
func scriptedUpstreamDial(reply string) func(context.Context, string, string) (net.Conn, error) {
	return func(context.Context, string, string) (net.Conn, error) {
		proxySide, upstreamSide := net.Pipe()
		go func() {
			defer func() { _ = upstreamSide.Close() }()
			br := bufio.NewReader(upstreamSide)
			if _, _, err := readRawHead(br); err != nil {
				return
			}
			if reply == "" {
				return
			}
			if _, err := io.WriteString(upstreamSide, reply); err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, br)
		}()
		return proxySide, nil
	}
}

// TestUpstreamReaderReturnedOnEveryPath pins that the borrowed reader comes back
// to the free list on every synchronous end of an attempt: the delivered
// response, a failed CONNECT handshake, an upstream that closes before its head,
// a response framing error, and a client that goes away mid-body.
func TestUpstreamReaderReturnedOnEveryPath(t *testing.T) {
	cases := []struct {
		name string
		dial func(context.Context, string, string) (net.Conn, error)
		// abortClient closes the client connection after the response head.
		abortClient bool
	}{
		{
			name: "delivered response",
			dial: (&fakeUpstream{script: func(int, *Head, []byte) fakeReply {
				return fakeReply{status: 200, body: "ok"}
			}}).dial,
		},
		{
			name: "connect answered non-200",
			dial: scriptedUpstreamDial("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"),
		},
		{
			name: "upstream closes before the head",
			dial: scriptedUpstreamDial(""),
		},
		{
			name: "response framing error",
			dial: (&fakeUpstream{script: func(int, *Head, []byte) fakeReply {
				return fakeReply{fields: []HeaderField{{Name: "Content-Length", Value: "zzz"}}}
			}}).dial,
		},
		{
			name: "client aborts mid-body",
			dial: (&fakeUpstream{script: func(int, *Head, []byte) fakeReply {
				return fakeReply{status: 200, body: strings.Repeat("x", 64<<10)}
			}}).dial,
			abortClient: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			saved := drainUpstreamReaders()
			t.Cleanup(func() { restoreUpstreamReaders(saved) })

			harness := newProxyHarness(t, testProxyConfig(), nil, nil, &fakeUpstream{},
				ServerOptions{Dial: tc.dial})
			harness.send(t, "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
			if tc.abortClient {
				_, status := readResponseHeadOnly(t, harness.clientBR)
				require.Equal(t, 200, status)
				require.NoError(t, harness.client.Close())
			} else {
				_, status, _ := readResponse(t, harness.clientBR)
				assert.GreaterOrEqual(t, status, 200)
			}

			require.Eventually(t, func() bool {
				return len(proxyUpstreamReaders) == 1
			}, 2*time.Second, 5*time.Millisecond,
				"exactly one borrowed reader is returned to the free list")
		})
	}
}

// readHeadOnlyErr reads one response head without a testing handle, so it can
// run on a client goroutine.
func readHeadOnlyErr(br *bufio.Reader) (*Head, int, error) {
	_, head, err := readRawHead(br)
	if err != nil {
		return nil, 0, err
	}
	status, err := headStatus(head.Line)
	if err != nil {
		return nil, 0, err
	}
	return head, status, nil
}

// readFullResponse reads one response without a testing handle, so it can run on
// a client goroutine.
func readFullResponse(br *bufio.Reader) (*Head, int, []byte, error) {
	_, head, err := readRawHead(br)
	if err != nil {
		return nil, 0, nil, err
	}
	status, err := headStatus(head.Line)
	if err != nil {
		return nil, 0, nil, err
	}
	framing, err := responseFraming(head, status, "GET")
	if err != nil {
		return nil, 0, nil, err
	}
	if framing.mode != framingContentLength {
		return head, status, nil, fmt.Errorf("want a content-length response, got mode %d", framing.mode)
	}
	body := make([]byte, framing.length)
	if _, err := io.ReadFull(br, body); err != nil {
		return nil, 0, nil, err
	}
	return head, status, body, nil
}

// isolationReply is one client's view of its own tunnel.
type isolationReply struct {
	token string
	body  []byte
	err   error
}

// TestUpstreamReaderConcurrentTunnelsStayIsolated pins that a reader belongs to
// exactly one live tunnel: eight forwarded requests hold their readers while
// their responses are still unread, four opaque CONNECT tunnels borrow, relay
// and finish beside them, and every client sees its own bytes only.
func TestUpstreamReaderConcurrentTunnelsStayIsolated(t *testing.T) {
	const (
		heldTunnels = 8
		opaquePeers = 4
	)
	saved := drainUpstreamReaders()
	t.Cleanup(func() { restoreUpstreamReaders(saved) })

	opened := make(chan struct{}, heldTunnels)
	release := make(chan struct{})
	up := &fakeUpstream{tunnel: func(_ int, conn net.Conn, br *bufio.Reader, target string) {
		if strings.HasPrefix(target, "CONNECT opaque-") {
			_, _ = io.Copy(conn, br)
			return
		}
		_, forwarded, err := readRawHead(br)
		if err != nil {
			return
		}
		token, ok := headFieldValue(forwarded.Fields, "X-Tunnel-Token")
		if !ok {
			return
		}
		select {
		case opened <- struct{}{}:
		default:
		}
		<-release
		body := token + token + token
		if _, err := fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", len(body)); err != nil {
			return
		}
		for range 3 {
			if _, err := io.WriteString(conn, token); err != nil {
				return
			}
		}
	}}

	cfg := testProxyConfig()
	cfg.Slots = heldTunnels + opaquePeers
	cfg.MaxConns = cfg.Slots * 8
	nodes := testNodes(cfg.Slots)
	core := &engineFakeCore{}
	engine := engineNew(t, core, cfg.Slots, time.Second)
	engine.Update(engineSelection(nodes...), nil, nil)
	server := NewServer(engine, cfg, nil, ServerOptions{Dial: up.dial, LogOut: &safeLog{}})

	newSession := func() (net.Conn, *bufio.Reader) {
		serverConn, clientConn := net.Pipe()
		go server.ServeHTTP(context.Background(), serverConn)
		t.Cleanup(func() {
			_ = clientConn.Close()
			_ = serverConn.Close()
		})
		return clientConn, bufio.NewReader(clientConn)
	}

	replies := make(chan isolationReply, heldTunnels)
	var held sync.WaitGroup
	for index := range heldTunnels {
		held.Go(func() {
			client, br := newSession()
			token := fmt.Sprintf("%c%c%c%c", 'a'+index, 'a'+index, 'a'+index, 'a'+index)
			request := fmt.Sprintf("GET http://held-%d.example/ HTTP/1.1\r\nHost: held-%d.example\r\nX-Tunnel-Token: %s\r\n\r\n",
				index, index, token)
			if _, err := io.WriteString(client, request); err != nil {
				replies <- isolationReply{token: token, err: err}
				return
			}
			_, status, body, err := readFullResponse(br)
			if err != nil {
				replies <- isolationReply{token: token, err: err}
				return
			}
			if status != 200 {
				replies <- isolationReply{token: token, err: fmt.Errorf("status %d", status)}
				return
			}
			replies <- isolationReply{token: token, body: body}
		})
	}
	for range heldTunnels {
		<-opened
	}

	opaqueReplies := make(chan isolationReply, opaquePeers)
	var opaque sync.WaitGroup
	for index := range opaquePeers {
		opaque.Go(func() {
			client, br := newSession()
			token := fmt.Sprintf("opaque-%02d", index)
			if _, err := fmt.Fprintf(client,
				"CONNECT opaque-%02d.example:443 HTTP/1.1\r\nHost: opaque-%02d.example:443\r\n\r\n",
				index, index); err != nil {
				opaqueReplies <- isolationReply{token: token, err: err}
				return
			}
			_, status, err := readHeadOnlyErr(br)
			if err != nil {
				opaqueReplies <- isolationReply{token: token, err: err}
				return
			}
			if status != 200 {
				opaqueReplies <- isolationReply{token: token, err: fmt.Errorf("status %d", status)}
				return
			}
			if _, err := io.WriteString(client, token); err != nil {
				opaqueReplies <- isolationReply{token: token, err: err}
				return
			}
			echo := make([]byte, len(token))
			if _, err := io.ReadFull(br, echo); err != nil {
				opaqueReplies <- isolationReply{token: token, err: err}
				return
			}
			opaqueReplies <- isolationReply{token: token, body: echo}
		})
	}

	opaque.Wait()
	close(opaqueReplies)
	for reply := range opaqueReplies {
		require.NoError(t, reply.err, "opaque tunnel %q", reply.token)
		assert.Equal(t, reply.token, string(reply.body),
			"an opaque tunnel echoes only its own bytes while forwarded readers are held")
	}

	close(release)
	held.Wait()
	close(replies)
	seen := make(map[string]bool, heldTunnels)
	for reply := range replies {
		require.NoError(t, reply.err, "forwarded tunnel %q", reply.token)
		seen[reply.token] = true
		assert.Equal(t, reply.token+reply.token+reply.token, string(reply.body),
			"each held tunnel reads its own reader")
	}
	assert.Len(t, seen, heldTunnels, "every held tunnel answered with a distinct token")
}

// TestUpstreamReaderReusedAfterConcurrentTunnels pins the reuse path once the
// concurrent phase has returned readers to the list: a later request must still
// be byte-exact.
func TestUpstreamReaderReusedAfterConcurrentTunnels(t *testing.T) {
	saved := drainUpstreamReaders()
	t.Cleanup(func() { restoreUpstreamReaders(saved) })
	releaseUpstreamReader(bufio.NewReaderSize(parkedReader{}, proxyReadBuffer))

	up := &fakeUpstream{script: func(attempt int, _ *Head, _ []byte) fakeReply {
		return fakeReply{status: 200, body: fmt.Sprintf("body-%d", attempt)}
	}}
	harness := newProxyHarness(t, testProxyConfig(), nil, nil, up, ServerOptions{})
	for index := range 2 {
		harness.send(t, "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
		_, status, body := readResponse(t, harness.clientBR)
		require.Equal(t, 200, status)
		assert.Equal(t, fmt.Sprintf("body-%d", index), string(body),
			"a borrowed reader carries only the current response")
	}
	require.Eventually(t, func() bool {
		return len(proxyUpstreamReaders) == 1
	}, 2*time.Second, 5*time.Millisecond)
}
