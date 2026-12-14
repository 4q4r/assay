package rotate

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"assay/internal/config"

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

// containsReader compares pointers: two parked readers are indistinguishable to
// reflect.DeepEqual, so a value comparison cannot prove which one returned.
func containsReader(readers []*bufio.Reader, want *bufio.Reader) bool {
	return slices.Contains(readers, want)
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
		// request overrides the plain GET the case sends.
		request string
		// afterSend runs once the proxy has read the request.
		afterSend func(t *testing.T, h *proxyHarness)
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
			name:    "client gone before the tunnel reply",
			dial:    scriptedUpstreamDial("HTTP/1.1 200 Connection established\r\n\r\n"),
			request: "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
			afterSend: func(t *testing.T, h *proxyHarness) {
				t.Helper()
				// net.Pipe is unbuffered and nothing reads the client side, so
				// the proxy's own 200 is still pending when the close lands and
				// fails it.
				require.NoError(t, h.client.Close())
			},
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
			request := tc.request
			if request == "" {
				request = "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"
			}
			harness.send(t, request)
			switch {
			case tc.afterSend != nil:
				tc.afterSend(t, harness)
			case tc.abortClient:
				_, status := readResponseHeadOnly(t, harness.clientBR)
				require.Equal(t, 200, status)
				require.NoError(t, harness.client.Close())
			default:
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
		handlerDone := startProxyHandler(server, serverConn)
		t.Cleanup(func() {
			_ = clientConn.Close()
			_ = serverConn.Close()
			joinProxyHandler(t, handlerDone)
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

// TestUpstreamReaderReleaseDoesNotBlockOnFullFreeList pins that a release never
// waits for room: the release runs on the request path, so a blocking send would
// park a request forever once the free list is full — a deadlock, not a dropped
// reader — and the list would stay pinned at capacity. The test fills the list
// past its capacity, requires the overflow release to return while the list is
// still full, then borrows every reader back and releases each one. It ends with
// the list deliberately full, so the cleanup drains the readers this test built
// before restoring the ones it saved: a plain restore against a full list would
// hit the non-blocking send and drop them silently.
func TestUpstreamReaderReleaseDoesNotBlockOnFullFreeList(t *testing.T) {
	saved := drainUpstreamReaders()
	t.Cleanup(func() {
		_ = drainUpstreamReaders()
		restoreUpstreamReaders(saved)
	})

	for range proxyUpstreamReaderCapacity {
		releaseUpstreamReader(bufio.NewReaderSize(parkedReader{}, proxyReadBuffer))
	}
	require.Len(t, proxyUpstreamReaders, proxyUpstreamReaderCapacity)

	released := make(chan struct{})
	go func() {
		releaseUpstreamReader(bufio.NewReaderSize(parkedReader{}, proxyReadBuffer))
		close(released)
	}()
	select {
	case <-released:
	case <-time.After(2 * time.Second):
		t.Fatal("releaseUpstreamReader blocked on a full free list: a request path would deadlock")
	}
	require.Len(t, proxyUpstreamReaders, proxyUpstreamReaderCapacity,
		"a full free list drops the overflow reader instead of waiting")

	borrowConn, borrowPeer := net.Pipe()
	t.Cleanup(func() {
		_ = borrowConn.Close()
		_ = borrowPeer.Close()
	})
	borrowed := make([]*bufio.Reader, 0, proxyUpstreamReaderCapacity)
	for range proxyUpstreamReaderCapacity {
		borrowed = append(borrowed, upstreamReader(borrowConn))
	}
	require.Empty(t, proxyUpstreamReaders, "every queued reader is handed out")
	for _, reader := range borrowed {
		releaseUpstreamReader(reader)
	}
	require.Len(t, proxyUpstreamReaders, proxyUpstreamReaderCapacity,
		"every release returned its reader")
}

// TestUpstreamReaderReturnedWhenTunnelReattachFails pins that a failed reattach
// releases both borrowed readers: the superseded reader, whose upstream pump
// returned before the retry and which the loop's single supersession site
// returns, and the fresh retry reader, which never got a pump of its own. Two
// seeded readers make the accounting observable: the superseded one comes back
// first and stays on the list, the retry tunnel borrows the second seed, and
// that seed returns when the failed reattach closes it, so a request that exits
// with two readers seeded ends with both on the free list. Dropping the
// supersession release leaves only one, because the superseded reader never
// returns. A count-only wait is not enough: the retry's Dial counts the second
// attempt before openTunnel borrows the second seed, so both readers are briefly
// on the list before that borrow and a count-only gate can drain the seed the
// retry is about to take. The wait therefore also requires the retry tunnel to
// have answered, which happens only after the borrow, and then both readers on
// the list.
func TestUpstreamReaderReturnedWhenTunnelReattachFails(t *testing.T) {
	saved := drainUpstreamReaders()
	t.Cleanup(func() {
		_ = drainUpstreamReaders()
		restoreUpstreamReaders(saved)
	})
	superseded := bufio.NewReaderSize(parkedReader{}, proxyReadBuffer)
	releaseUpstreamReader(superseded)
	retry := bufio.NewReaderSize(parkedReader{}, proxyReadBuffer)
	releaseUpstreamReader(retry)

	retryServed := make(chan struct{})
	var retryServedOnce sync.Once
	up := &fakeUpstream{}
	up.tunnel = func(attempt int, _ net.Conn, br *bufio.Reader, _ string) {
		if attempt == 0 {
			// One client chunk is retained, then the tunnel fails before a
			// single server byte.
			buf := make([]byte, len("hello"))
			_, _ = io.ReadFull(br, buf)
			return
		}
		// The retry tunnel has answered the CONNECT by now, so the relay has
		// already borrowed the second seed. It closes without reading, so
		// reattach's replay write fails and the relay never starts a pump on it.
		// sync.Once: a transport that keeps dialing retries can enter this arm
		// more than once (a tcp: true pair outlives the pipe ordering), and the
		// signal only needs the first.
		retryServedOnce.Do(func() { close(retryServed) })
	}
	cfg := testProxyConfig()
	cfg.MaxRetries = 2
	harness := newProxyHarness(t, cfg, nil, nil, up, ServerOptions{})

	harness.send(t, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	_, status := readResponseHeadOnly(t, harness.clientBR)
	require.Equal(t, http.StatusOK, status)
	_, err := io.WriteString(harness.client, "hello")
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		select {
		case <-retryServed:
		default:
			return false
		}
		attempts, _, _ := up.counters()
		return attempts == 2 && len(proxyUpstreamReaders) == 2
	}, 2*time.Second, 5*time.Millisecond,
		"the relay retried, failed to reattach and both borrowed readers returned")
	returned := drainUpstreamReaders()
	require.Len(t, returned, 2)
	assert.True(t, containsReader(returned, superseded),
		"the superseded reader comes back, not only the failed retry tunnel's")
	assert.True(t, containsReader(returned, retry),
		"the retry reader comes back when its reattach fails")
	attempts, _, _ := up.counters()
	require.Equal(t, 2, attempts, "the relay retried and failed to reattach")
}

// deadFirstTunnel scripts the first upstream tunnel to consume the retained
// client chunk and close before a single server byte: the retryable transport
// failure the opaque relay retries.
func deadFirstTunnel() *fakeUpstream {
	up := &fakeUpstream{}
	up.tunnel = func(attempt int, _ net.Conn, br *bufio.Reader, _ string) {
		if attempt != 0 {
			return
		}
		buf := make([]byte, len("hello"))
		_, _ = io.ReadFull(br, buf)
	}
	return up
}

// committedTunnelBytes is the first server chunk that commits the opaque tunnel
// before its upstream pump returns.
const committedTunnelBytes = "server-bytes"

// committedUpstream scripts the first tunnel to send one chunk and close, the
// shortest path to a committed tunnel whose upstream pump has returned.
func committedUpstream() *fakeUpstream {
	up := &fakeUpstream{}
	up.tunnel = func(_ int, conn net.Conn, _ *bufio.Reader, _ string) {
		_, _ = io.WriteString(conn, committedTunnelBytes)
	}
	return up
}

// TestUpstreamReaderReturnedOnEveryRelayExit pins the opaque relay's single
// supersession release for every loop exit that follows the select: the retry
// gate on budget and on deadline, a failed rotation (the `!ok` arm), a failed
// retry dial (the `openErr` arm) and a committed response whose upstream pump
// then returned. Each case seeds the free list with one known reader, so the
// assertion is identity, not just a count: the reader the relay borrowed is the
// one that comes back, while the request is still in flight.
func TestUpstreamReaderReturnedOnEveryRelayExit(t *testing.T) {
	cases := []struct {
		name      string
		configure func(*config.RotateConfig)
		upstream  func() *fakeUpstream
		prepare   func(*proxyHarness)
		committed bool
		// rotationFailed marks the case whose flow reaches the `!ok` arm only
		// after the relay writes the fallback-acquire failure into the tunnel;
		// the case body reads that answer so the handler leaves the arm instead
		// of parking in the write.
		rotationFailed bool
	}{
		{
			name:      "retry budget exhausted",
			configure: func(cfg *config.RotateConfig) { cfg.MaxRetries = 0 },
			upstream:  deadFirstTunnel,
		},
		{
			name: "retry deadline passed",
			configure: func(cfg *config.RotateConfig) {
				cfg.RetryDeadline = config.Duration{}
			},
			upstream: deadFirstTunnel,
		},
		{
			name:     "rotation failed",
			upstream: deadFirstTunnel,
			prepare: func(h *proxyHarness) {
				overrides := 0
				h.core.before = func(context.Context) error {
					overrides++
					if overrides >= 2 {
						return errors.New("injected override failure")
					}
					return nil
				}
			},
			rotationFailed: true,
		},
		{
			name: "retry dial failed",
			upstream: func() *fakeUpstream {
				up := deadFirstTunnel()
				up.dialErr = func(attempt int) error {
					if attempt == 1 {
						return errors.New("injected dial failure")
					}
					return nil
				}
				return up
			},
		},
		{
			name:      "committed response",
			upstream:  committedUpstream,
			committed: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			saved := drainUpstreamReaders()
			t.Cleanup(func() {
				_ = drainUpstreamReaders()
				restoreUpstreamReaders(saved)
			})
			seed := bufio.NewReaderSize(parkedReader{}, proxyReadBuffer)
			releaseUpstreamReader(seed)

			cfg := testProxyConfig()
			if tc.configure != nil {
				tc.configure(&cfg)
			}
			harness := newProxyHarness(t, cfg, nil, nil, tc.upstream(), ServerOptions{})
			if tc.prepare != nil {
				tc.prepare(harness)
			}

			harness.send(t, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
			_, status := readResponseHeadOnly(t, harness.clientBR)
			require.Equal(t, http.StatusOK, status)
			if tc.committed {
				reply := make([]byte, len(committedTunnelBytes))
				_, err := io.ReadFull(harness.clientBR, reply)
				require.NoError(t, err)
				require.Equal(t, committedTunnelBytes, string(reply))
			} else {
				_, err := io.WriteString(harness.client, "hello")
				require.NoError(t, err)
			}

			require.Eventually(t, func() bool {
				return len(proxyUpstreamReaders) == 1
			}, 2*time.Second, 5*time.Millisecond,
				"the dead upstream pump's reader is back on the free list")
			returned := drainUpstreamReaders()
			require.Len(t, returned, 1)
			assert.Same(t, seed, returned[0], "the borrowed reader is the one that returns")

			if tc.rotationFailed {
				// The rotation failure falls back to a fresh acquisition, and the
				// same injected override failure rejects that too, so the relay
				// writes the 503 into the tunnel before it returns through the
				// `!ok` arm. Reading the answer is what lets the handler leave the
				// arm; the closed session is the evidence that it did.
				require.NoError(t, harness.client.SetReadDeadline(time.Now().Add(2*time.Second)))
				_, fallbackStatus := readResponseHeadOnly(t, harness.clientBR)
				assert.Equal(t, http.StatusBadGateway, fallbackStatus)
				body, readErr := io.ReadAll(harness.clientBR)
				require.NoError(t, readErr, "the session ends after the failed fallback acquire")
				assert.Equal(t, "rotation acquire failed\n", string(body))
				assert.Contains(t, harness.logs.String(), "event=rotation_failed reason=rotate")
				require.Eventually(t, func() bool {
					active, _ := harness.server.sessions.Counts()
					return active == 0
				}, 2*time.Second, 5*time.Millisecond, "the session returns through the !ok arm")
			}
		})
	}
}

// TestUpstreamReaderNotReleasedWhenClientPumpWins pins the negative side of the
// guard: when the client pump ends the select, the upstream pump may still be
// reading, so the borrowed reader must stay out of the free list for the rest of
// the relay. Exactly one reader is seeded, so the check is identity, and an
// unconditional release is caught here in a plain build: the reader would be
// back on the free list before the first drain, and the buffered reader would be
// shared with a pump still inside Read.
func TestUpstreamReaderNotReleasedWhenClientPumpWins(t *testing.T) {
	saved := drainUpstreamReaders()
	t.Cleanup(func() {
		_ = drainUpstreamReaders()
		restoreUpstreamReaders(saved)
	})
	seed := bufio.NewReaderSize(parkedReader{}, proxyReadBuffer)
	releaseUpstreamReader(seed)

	tunnelClosed := make(chan struct{})
	up := &fakeUpstream{}
	up.tunnel = func(_ int, _ net.Conn, br *bufio.Reader, _ string) {
		// Park the upstream pump in its first read and report the moment the
		// relay closes the tunnel. That close is what wakes the pump's own
		// Read; after it the pump has nothing left to do but return.
		_, _ = br.Read(make([]byte, 1))
		close(tunnelClosed)
	}
	harness := newProxyHarness(t, testProxyConfig(), nil, nil, up, ServerOptions{})

	harness.send(t, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	_, status := readResponseHeadOnly(t, harness.clientBR)
	require.Equal(t, http.StatusOK, status)

	// Closing the client is the only arm that can return first: the upstream
	// pump is parked in src.Read with no bytes to hand over.
	require.NoError(t, harness.client.Close())
	<-tunnelClosed

	// At the client arm the reader is still owned by the relay, so it must not
	// be on the free list.
	returned := drainUpstreamReaders()
	assert.False(t, slices.Contains(returned, seed),
		"the client arm must not release a reader its upstream pump may still read")
	restoreUpstreamReaders(returned)

	// The session ends only after the relay returns; the reader must still be
	// absent once the handler is gone and the pump's read has been unblocked by
	// the tunnel close above.
	require.Eventually(t, func() bool {
		active, _ := harness.server.sessions.Counts()
		return active == 0
	}, 2*time.Second, 5*time.Millisecond, "the session returns on the client arm")
	returned = drainUpstreamReaders()
	assert.False(t, slices.Contains(returned, seed),
		"the reader stays out of the free list after the relay has returned")
	restoreUpstreamReaders(returned)
}

// TestUpstreamReaderSupersededOnTunnelRetry pins both halves of the retry
// contract: while the retry tunnel is live, the superseded reader — whose
// upstream pump returned before the retry — is on the free list and the retry
// tunnel's own reader is not, and when the session ends that live reader returns
// as well. Two seeded readers carry the identity check: the superseded one is
// borrowed first and stays on the list, the retry tunnel borrows the second, so
// a bare count can never pass for the wrong reader.
func TestUpstreamReaderSupersededOnTunnelRetry(t *testing.T) {
	saved := drainUpstreamReaders()
	t.Cleanup(func() {
		_ = drainUpstreamReaders()
		restoreUpstreamReaders(saved)
	})
	superseded := bufio.NewReaderSize(parkedReader{}, proxyReadBuffer)
	releaseUpstreamReader(superseded)
	retry := bufio.NewReaderSize(parkedReader{}, proxyReadBuffer)
	releaseUpstreamReader(retry)

	hold := make(chan struct{})
	up := &fakeUpstream{}
	up.tunnel = func(attempt int, conn net.Conn, br *bufio.Reader, _ string) {
		buf := make([]byte, len("hello"))
		if _, err := io.ReadFull(br, buf); err != nil {
			return
		}
		if attempt == 0 {
			// Transport failure before a single server byte.
			return
		}
		if _, err := conn.Write([]byte("world")); err != nil {
			return
		}
		<-hold
	}
	cfg := testProxyConfig()
	cfg.MaxRetries = 2
	harness := newProxyHarness(t, cfg, nil, nil, up, ServerOptions{})
	var holdOnce sync.Once
	releaseHold := func() { holdOnce.Do(func() { close(hold) }) }
	t.Cleanup(releaseHold)

	harness.send(t, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	_, status := readResponseHeadOnly(t, harness.clientBR)
	require.Equal(t, http.StatusOK, status)
	_, err := io.WriteString(harness.client, "hello")
	require.NoError(t, err)
	reply := make([]byte, len("world"))
	_, err = io.ReadFull(harness.clientBR, reply)
	require.NoError(t, err)
	assert.Equal(t, "world", string(reply))

	require.Eventually(t, func() bool {
		return len(proxyUpstreamReaders) == 1
	}, 2*time.Second, 5*time.Millisecond,
		"the superseded reader is back; the live retry tunnel still owns its own")
	returned := drainUpstreamReaders()
	require.Len(t, returned, 1)
	assert.Same(t, superseded, returned[0], "the superseded reader is back, not the live one")
	restoreUpstreamReaders(returned)

	releaseHold()
	require.Eventually(t, func() bool {
		return len(proxyUpstreamReaders) == 2
	}, 2*time.Second, 5*time.Millisecond,
		"the live retry tunnel's reader returns when the relay ends")
	ended := drainUpstreamReaders()
	require.Len(t, ended, 2)
	assert.True(t, containsReader(ended, superseded), "the superseded reader is still on the list")
	assert.True(t, containsReader(ended, retry), "the retry reader returns when its tunnel ends")
}

// TestUpstreamReaderReusedAfterConcurrentTunnels pins the reuse path once the
// concurrent phase has returned readers to the list: a later request must still
// be byte-exact.
func TestUpstreamReaderReusedAfterConcurrentTunnels(t *testing.T) {
	saved := drainUpstreamReaders()
	t.Cleanup(func() { restoreUpstreamReaders(saved) })
	seeded := bufio.NewReaderSize(parkedReader{}, proxyReadBuffer)
	releaseUpstreamReader(seeded)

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
	// The seeded reader must come back out of the reuse path itself. Neither
	// half proves that alone: a bare count passes on an untouched seed no
	// request ever borrowed, and so does identity. Together they reject the
	// pool a leaked seed leaves behind — one recycled reader that is not the
	// seeded one. Both requests have answered by now, so no borrow can race
	// the peek; a release landing between the drain and the restore only
	// delays the predicate one tick.
	require.Eventually(t, func() bool {
		queued := drainUpstreamReaders()
		restoreUpstreamReaders(queued)
		return len(queued) == 1 && queued[0] == seeded
	}, 2*time.Second, 5*time.Millisecond,
		"the seeded reader was borrowed by the request and returned to the free list")
}
