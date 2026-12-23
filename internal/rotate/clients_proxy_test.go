package rotate

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The client-mode hit-path tests (plan Task 2): every test drives the real
// mixed listener with per-client source addresses, the per-ip engine of the
// harness, and reads the slot each hit used out of the upstream's recorded
// Proxy-Authorization (rot-<i>).

func TestPerIPStickyAcrossReconnects(t *testing.T) {
	h := newClientHarness(t, ModePerIP, 4, &fakeUpstream{tcp: true})

	conn, br := h.dial(t, 2)
	sendGet(t, conn, "http://sticky.example/", "sticky.example")
	_, status, body := readResponse(t, br)
	require.Equal(t, 200, status)
	assert.Equal(t, "ok", string(body))
	_ = conn.Close()

	// A reconnect from the same address within client_idle keeps the exit.
	conn2, br2 := h.dial(t, 2)
	sendGet(t, conn2, "http://sticky.example/", "sticky.example")
	_, status2, body2 := readResponse(t, br2)
	require.Equal(t, 200, status2)
	assert.Equal(t, "ok", string(body2))

	assert.Equal(t, []string{"rot-0", "rot-0"}, upstreamUsers(t, h.up),
		"both connections of one client use its own exit")
	assert.Equal(t, "127.0.0.2", h.engine.LiveSlots()[0].Owner)
}

func TestPerIPTwoClientsDifferentExitsThroughTheListener(t *testing.T) {
	h := newClientHarness(t, ModePerIP, 4, &fakeUpstream{tcp: true})

	connA, brA := h.dial(t, 2)
	sendGet(t, connA, "http://a.example/", "a.example")
	_, statusA, _ := readResponse(t, brA)
	require.Equal(t, 200, statusA)

	connB, brB := h.dial(t, 3)
	sendGet(t, connB, "http://b.example/", "b.example")
	_, statusB, _ := readResponse(t, brB)
	require.Equal(t, 200, statusB)

	assert.Equal(t, []string{"rot-0", "rot-1"}, upstreamUsers(t, h.up),
		"two client addresses get two different exits while the pool has unused nodes")
	slots := h.engine.LiveSlots()
	assert.Equal(t, "127.0.0.2", slots[0].Owner)
	assert.Equal(t, "127.0.0.3", slots[1].Owner)
}

func TestPerIPConnectAndSOCKS5UseTheClientExit(t *testing.T) {
	// One upstream double serves both shapes: the proxy forwards a plain
	// request through the tunnel as a full HTTP request head (openTunnel
	// precedes it with the CONNECT), while CONNECT and SOCKS5 CONNECT relay
	// raw bytes once the tunnel is open. Peek without consuming: a forwarded
	// GET gets the plain response, anything else is echoed back.
	up := &fakeUpstream{tcp: true, tunnel: func(_ int, conn net.Conn, br *bufio.Reader, _ string) {
		if first, err := br.Peek(1); err == nil && first[0] == 'G' {
			_, _, _ = readRawHead(br)
			_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
			return
		}
		_, _ = io.Copy(conn, br)
	}}
	h := newClientHarness(t, ModePerIP, 4, up)

	// Client 127.0.0.2 takes the first exit (slot 0) before the legs under
	// test run: a fresh per-key cursor also starts at slot 0, so every leg
	// below must come from a client whose exit is NOT slot 0 to tell a
	// client-mode hit from a per-hit cursor hit.
	conn0, br0 := h.dial(t, 2)
	sendGet(t, conn0, "http://pin.example/", "pin.example")
	_, status0, body0 := readResponse(t, br0)
	require.Equal(t, 200, status0)
	assert.Equal(t, "ok", string(body0))
	_ = conn0.Close()

	// Every protocol of client 127.0.0.3 must leave through its own exit:
	// slot 1, user rot-1.
	t.Run("plain request", func(t *testing.T) {
		conn, br := h.dial(t, 3)
		sendGet(t, conn, "http://plain.example/", "plain.example")
		_, status, body := readResponse(t, br)
		require.Equal(t, 200, status)
		assert.Equal(t, "ok", string(body))
		assert.Equal(t, []string{"rot-0", "rot-1"}, upstreamUsers(t, h.up),
			"the plain request of 127.0.0.3 uses its own exit, not slot 0")
	})

	t.Run("http connect", func(t *testing.T) {
		conn, br := h.dial(t, 3)
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_, err := io.WriteString(conn, "CONNECT tunnel.example:443 HTTP/1.1\r\nHost: tunnel.example:443\r\n\r\n")
		require.NoError(t, err)
		_, status := readResponseHeadOnly(t, br)
		require.Equal(t, 200, status)
		_, err = io.WriteString(conn, "ping")
		require.NoError(t, err)
		echo := make([]byte, 4)
		_, err = io.ReadFull(br, echo)
		require.NoError(t, err)
		assert.Equal(t, "ping", string(echo))
		assert.Equal(t, []string{"rot-0", "rot-1", "rot-1"}, upstreamUsers(t, h.up),
			"the CONNECT of 127.0.0.3 uses its own exit, not slot 0")
	})

	t.Run("socks5 connect", func(t *testing.T) {
		sconn, sbr := h.dial(t, 3)
		socksHandshake(t, sconn, sbr)
		_, err := sconn.Write(socksConnectRequest("socks.example", 443))
		require.NoError(t, err)
		reply := make([]byte, 10)
		_, err = io.ReadFull(sbr, reply)
		require.NoError(t, err)
		require.EqualValues(t, socks5ReplyOK, reply[1])
		_, err = sconn.Write([]byte("s5pi"))
		require.NoError(t, err)
		echo := make([]byte, 4)
		_, err = io.ReadFull(sbr, echo)
		require.NoError(t, err)
		assert.Equal(t, "s5pi", string(echo))
		assert.Equal(t, []string{"rot-0", "rot-1", "rot-1", "rot-1"}, upstreamUsers(t, h.up),
			"the SOCKS5 CONNECT of 127.0.0.3 uses its own exit, not slot 0")
	})

	assert.Equal(t, "127.0.0.2", h.engine.LiveSlots()[0].Owner)
	assert.Equal(t, "127.0.0.3", h.engine.LiveSlots()[1].Owner)
}

func TestPerIPDeadExitFailoverRetriesOnTheCandidate(t *testing.T) {
	// Attempt 0 (the client's own exit) closes before the first response
	// byte; attempt 1 (the candidate) answers.
	fu := newFailoverUpstream(map[int]bool{0: true}, nil)
	h := newClientHarnessOn(t, ModePerIP, 4, 4, fu.dial, "127.0.0.1")

	conn, br := h.dial(t, 2)
	sendGet(t, conn, "http://dead.example/", "dead.example")
	_, status, body := readResponse(t, br)
	require.Equal(t, 200, status)
	assert.Equal(t, "ok", string(body))
	_ = conn.Close()

	assert.Equal(t, []string{"rot-0", "rot-1"}, fu.Users(),
		"the zero-byte close retries on the client's candidate")

	// The candidate that delivered became the client's exit: the next
	// request leaves through it without another failover.
	conn2, br2 := h.dial(t, 2)
	sendGet(t, conn2, "http://dead.example/", "dead.example")
	_, status2, _ := readResponse(t, br2)
	require.Equal(t, 200, status2)

	assert.Equal(t, []string{"rot-0", "rot-1", "rot-1"}, fu.Users())
	slots := h.engine.LiveSlots()
	assert.Equal(t, "127.0.0.2", slots[1].Owner, "the promoted candidate is the client's exit")
}

func TestPerIPRotateDuringInFlightTunnel(t *testing.T) {
	up := &fakeUpstream{tcp: true, tunnel: func(_ int, conn net.Conn, br *bufio.Reader, _ string) {
		_, _ = io.Copy(conn, br)
	}}
	h := newClientHarness(t, ModePerIP, 4, up)

	// An open CONNECT tunnel on the client's exit.
	conn, br := h.dial(t, 2)
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := io.WriteString(conn, "CONNECT inflight.example:443 HTTP/1.1\r\nHost: inflight.example:443\r\n\r\n")
	require.NoError(t, err)
	_, status := readResponseHeadOnly(t, br)
	require.Equal(t, 200, status)

	// The client rotates while the tunnel is in flight.
	outcome, err := h.engine.RotateClient(t.Context(), "127.0.0.2", nil)
	require.NoError(t, err)
	assert.Equal(t, "b", outcome.Node)

	// The tunnel keeps its upstream: it still relays bytes on the original
	// exit, and no new upstream dial ran for it.
	_, err = io.WriteString(conn, "ping")
	require.NoError(t, err)
	echo := make([]byte, 4)
	_, err = io.ReadFull(br, echo)
	require.NoError(t, err)
	assert.Equal(t, "ping", string(echo))
	assert.Equal(t, []string{"rot-0"}, upstreamUsers(t, up))

	// The client's record moved to the spare; the vacated slot is free.
	slots := h.engine.LiveSlots()
	assert.Equal(t, "127.0.0.2", slots[1].Owner)
	assert.Empty(t, slots[0].Owner)
	assert.Equal(t, []string{"rot_0->a", "rot_1->b", "rot_2->c", "rot_3->d"}, h.core.Calls(),
		"the rotation pins nothing when a free slot already holds the node")

	_ = conn.Close()

	// The client's next hit leaves through the new exit (a CONNECT: the
	// harness upstream's tunnel double answers tunnels, not plain GETs).
	conn2, br2 := h.dial(t, 2)
	_ = conn2.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err = io.WriteString(conn2, "CONNECT next.example:443 HTTP/1.1\r\nHost: next.example:443\r\n\r\n")
	require.NoError(t, err)
	_, status2 := readResponseHeadOnly(t, br2)
	require.Equal(t, 200, status2)
	_, err = io.WriteString(conn2, "pong")
	require.NoError(t, err)
	echo2 := make([]byte, 4)
	_, err = io.ReadFull(br2, echo2)
	require.NoError(t, err)
	assert.Equal(t, "pong", string(echo2))
	assert.Equal(t, []string{"rot-0", "rot-1"}, upstreamUsers(t, up))
}

func TestPerIPFailoverClientGoneRestoresSpare(t *testing.T) {
	// Engine state as in Task 1's restore test: four slots pinned over six
	// nodes a..f, X owning d on slot 3, Y on slot 1, so the free slots hold
	// only a (0) and c (2). Attempts: the client's exit d dies, the
	// candidate e re-pins slot 0 and dies, the third attempt's dial blocks
	// and the client closes its side.
	fu := newFailoverUpstream(map[int]bool{0: true, 1: true}, map[int]bool{2: true})
	h := newClientHarnessOn(t, ModePerIP, 4, 6, fu.dial, "127.0.0.1")

	_, err := h.engine.RotateClient(t.Context(), "127.0.0.2", nil) // first exit: slot 0 (a)
	require.NoError(t, err)
	_, err = h.engine.RotateClient(t.Context(), "127.0.0.3", nil) // Y: slot 1 (b)
	require.NoError(t, err)
	_, err = h.engine.RotateClient(t.Context(), "127.0.0.2", nil) // X: a -> c (slot 2)
	require.NoError(t, err)
	_, err = h.engine.RotateClient(t.Context(), "127.0.0.2", nil) // X: c -> d (slot 3)
	require.NoError(t, err)
	require.Equal(t, []string{"rot_0->a", "rot_1->b", "rot_2->c", "rot_3->d"}, h.core.Calls())

	conn, _ := h.dial(t, 2)
	sendGet(t, conn, "http://gone.example/", "gone.example")
	fu.waitStarted(t, 3) // the third attempt's dial has begun and blocks
	_ = conn.Close()     // the client goes away mid-failover
	fu.releaseBlocking()

	// Once the handler returns, every borrowed spare is pinned back.
	require.Eventually(t, func() bool { return len(h.core.Calls()) == 8 }, 2*time.Second, 10*time.Millisecond)
	assert.Equal(t, []string{
		"rot_0->a", "rot_1->b", "rot_2->c", "rot_3->d",
		"rot_0->e", "rot_2->f", "rot_0->a", "rot_2->c",
	}, h.core.Calls(),
		"the failover borrows the free slots and the client-gone End restores both")
	assert.Equal(t, []string{"rot-3", "rot-0", "rot-2"}, fu.Users())

	slots := h.engine.LiveSlots()
	assert.True(t, slots[0].Pinned, "the borrowed spare is pinned back")
	assert.Equal(t, "a", slots[0].Tag, "the spare never stays on the failed candidate")
	assert.True(t, slots[2].Pinned)
	assert.Equal(t, "c", slots[2].Tag)
	assert.Equal(t, "127.0.0.3", slots[1].Owner, "the other client is untouched")
	assert.Equal(t, "127.0.0.2", slots[3].Owner, "the client record survives its connection")
}

func TestPerIPSessionWithoutAddressRefused(t *testing.T) {
	h := newClientHarness(t, ModePerIP, 4, &fakeUpstream{tcp: true})

	serverSide, clientSide := net.Pipe()
	done := startProxyHandler(h.server, serverSide)
	t.Cleanup(func() {
		_ = clientSide.Close()
		_ = serverSide.Close()
		joinProxyHandler(t, done)
	})

	// A session whose peer carries no IP cannot be identified as a client:
	// it closes before anything is read, without an answer.
	//
	// The client side is a net.Pipe: a deadline call on it fails with
	// io.ErrClosedPipe once the server closed its end, so the shared
	// readClosedWithNothingWritten helper (written for real sockets) races
	// the immediate refusal close. Read without a deadline instead: a
	// net.Pipe read returns io.EOF once the peer closed, and the bound
	// below turns a server that never closes into a loud failure.
	type pipeRead struct {
		n       int
		readErr error
	}
	readDone := make(chan pipeRead, 1)
	go func() {
		buf := make([]byte, 64)
		n, readErr := clientSide.Read(buf)
		readDone <- pipeRead{n: n, readErr: readErr}
	}()
	select {
	case res := <-readDone:
		assert.Zero(t, res.n, "the connection must close with nothing written")
		require.ErrorIs(t, res.readErr, io.EOF,
			"a net.Pipe read after the peer closed must report io.EOF")
	case <-time.After(2 * time.Second):
		t.Fatalf("the server did not close the connection")
	}

	attempts, _, _ := h.up.counters()
	assert.Zero(t, attempts, "no upstream dial may run for a session without an address")
	assert.Contains(t, h.logs.String(), "rotation_client_unknown",
		"the refused session is logged")
}

func TestCommonSharedExitThroughTheListener(t *testing.T) {
	h := newClientHarness(t, ModeCommon, 4, &fakeUpstream{tcp: true})

	connA, brA := h.dial(t, 2)
	sendGet(t, connA, "http://a.example/", "a.example")
	_, statusA, _ := readResponse(t, brA)
	require.Equal(t, 200, statusA)

	connB, brB := h.dial(t, 3)
	sendGet(t, connB, "http://b.example/", "b.example")
	_, statusB, _ := readResponse(t, brB)
	require.Equal(t, 200, statusB)

	assert.Equal(t, []string{"rot-0", "rot-0"}, upstreamUsers(t, h.up),
		"every client uses the one shared exit in common mode")
	slots := h.engine.LiveSlots()
	assert.Equal(t, "shared", slots[0].Owner)
	assert.Empty(t, slots[1].Owner)
	assert.Empty(t, slots[2].Owner)
	assert.Empty(t, slots[3].Owner)
}

// The hits_failed counter of design §4.7 ("hits failed after retries"): one
// increment per hit that failed after its attempts, whichever path ended it.

// connectForFirstFlight sends one CONNECT through conn, consumes the 200 the
// proxy answers before anything was proven, and writes the retained
// first-flight payload. It returns what the client received through the
// tunnel. The final read error is not asserted: the proxy closes the tunnel
// with nothing delivered, and a loopback peer may see that close as a reset.
func connectForFirstFlight(t *testing.T, conn net.Conn, br *bufio.Reader) []byte {
	t.Helper()
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := io.WriteString(conn, "CONNECT dead.example:443 HTTP/1.1\r\nHost: dead.example:443\r\n\r\n")
	require.NoError(t, err)
	_, status := readResponseHeadOnly(t, br)
	require.Equal(t, 200, status, "the proxy answers 200 before the exit delivered anything")
	_, err = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: dead.example\r\n\r\n")
	require.NoError(t, err)
	payload, _ := io.ReadAll(br)
	return payload
}

// dialFailingOnce wraps dial so that its n-th call (1-based) fails with err:
// the core connect stage of that upstream attempt opens no tunnel.
func dialFailingOnce(dial dialFunc, n int32, err error) dialFunc {
	var dials atomic.Int32
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if dials.Add(1) == n {
			return nil, err
		}
		return dial(ctx, network, address)
	}
}

// TestHitsFailedCountsConnectDeadOnAllAttempts pins the counter for a CONNECT
// whose three attempts all close before the first byte: the client holds a
// tunnel that delivers nothing, and the hit is one failed hit.
func TestHitsFailedCountsConnectDeadOnAllAttempts(t *testing.T) {
	fu := newFailoverUpstream(map[int]bool{0: true, 1: true, 2: true}, nil)
	h := newClientHarnessOn(t, ModePerIP, 4, 4, fu.dial, "127.0.0.1")

	conn, br := h.dial(t, 2)
	payload := connectForFirstFlight(t, conn, br)
	assert.Empty(t, payload, "the tunnel closes with zero bytes")
	assert.Equal(t, []string{"rot-0", "rot-1", "rot-2"}, fu.Users(), "the hit used all three attempts")

	c := h.engine.Counters()
	assert.EqualValues(t, 1, c.Hits, "one hit")
	assert.EqualValues(t, 3, c.Retries, "three dead-exit reports")
	assert.EqualValues(t, 1, c.HitsFailed,
		"a hit that failed on all three attempts is a hit failed after retries")
}

// TestHitsFailedCountsPlainHTTPDeadExitWithoutCandidate pins the counter for
// a plain-HTTP hit whose exit died when no candidate existed: the client
// gets the unchanged 503, and the hit is one failed hit.
func TestHitsFailedCountsPlainHTTPDeadExitWithoutCandidate(t *testing.T) {
	fu := newFailoverUpstream(map[int]bool{0: true}, nil)
	h := newClientHarnessOn(t, ModePerIP, 2, 1, fu.dial, "127.0.0.1") // one node, two slots

	conn, br := h.dial(t, 2)
	sendGet(t, conn, "http://dead.example/", "dead.example")
	head, status, body := readResponse(t, br)
	retryAfter, hasRetryAfter := headFieldValue(head.Fields, "Retry-After")
	assert.Equal(t, 503, status)
	assert.Equal(t, "rotation pool is empty\n", string(body), "the 503 body stays as it is")
	assert.True(t, hasRetryAfter)
	assert.Equal(t, "1", retryAfter, "the 503 keeps its Retry-After")

	c := h.engine.Counters()
	assert.EqualValues(t, 1, c.Hits, "one hit")
	assert.EqualValues(t, 1, c.Retries)
	assert.EqualValues(t, 1, c.HitsFailed, "a hit whose exit died with nothing to fail over to failed")
}

// TestHitsFailedCountsOnceWhenTheLastAttemptFailsToOpen pins against a
// double count: the first two attempts close before the first byte, the third
// fails at the core connect stage. The hit is counted exactly once, not once
// per return point of the attempt loop.
func TestHitsFailedCountsOnceWhenTheLastAttemptFailsToOpen(t *testing.T) {
	fu := newFailoverUpstream(map[int]bool{0: true, 1: true}, nil)
	dial := dialFailingOnce(fu.dial, 3, errors.New("core: connect stage failure"))
	h := newClientHarnessOn(t, ModePerIP, 4, 4, dial, "127.0.0.1")

	conn, br := h.dial(t, 2)
	payload := connectForFirstFlight(t, conn, br)
	assert.Empty(t, payload)
	assert.Equal(t, []string{"rot-0", "rot-1"}, fu.Users(), "the third attempt opened no tunnel")

	c := h.engine.Counters()
	assert.EqualValues(t, 1, c.Hits, "one hit")
	assert.EqualValues(t, 2, c.Retries, "two dead-exit reports; the connect failure is not one")
	assert.EqualValues(t, 1, c.HitsFailed, "exactly one failed hit, not two")
}

// TestHitsFailedStaysZeroForAHitRefusedBeforeAnySlot pins the rule on the
// plain-HTTP path: a request refused before it received a slot is no hit, so
// neither hits nor hits_failed moves, whatever the refusal was.
func TestHitsFailedStaysZeroForAHitRefusedBeforeAnySlot(t *testing.T) {
	t.Run("pool empty", func(t *testing.T) {
		up := &fakeUpstream{tcp: true}
		h := newClientHarnessOn(t, ModePerIP, 2, 0, up.dial, "127.0.0.1") // an empty pool

		conn, br := h.dial(t, 2)
		sendGet(t, conn, "http://empty.example/", "empty.example")
		_, status, body := readResponse(t, br)
		assert.Equal(t, 503, status)
		assert.Equal(t, "rotation pool is empty\n", string(body))
		attempts, _, _ := up.counters()
		assert.Zero(t, attempts, "a hit without a slot dials nothing")

		c := h.engine.Counters()
		assert.Zero(t, c.Hits)
		assert.Zero(t, c.HitsFailed, "a refused hit is not a failed hit")
	})

	t.Run("exit not ready", func(t *testing.T) {
		up := &fakeUpstream{tcp: true}
		h := newClientHarness(t, ModePerIP, 4, up)
		// The client's slot loses its pin (the core refused the call) and no
		// worker runs to re-apply it: the client's next request finds the
		// exit not ready and is refused before any slot is handed out.
		start(t, h.engine, "127.0.0.2")
		h.core.mu.Lock()
		h.core.fail = map[string]error{"rot_0->a": errors.New("core down")}
		h.core.mu.Unlock()
		require.Error(t, h.engine.ReapplyPins(context.Background()))
		require.False(t, h.engine.LiveSlots()[0].Pinned, "the client's slot holds no pin")
		before := h.engine.Counters()

		conn, br := h.dial(t, 2)
		sendGet(t, conn, "http://notready.example/", "notready.example")
		_, status, body := readResponse(t, br)
		assert.Equal(t, 502, status)
		assert.Equal(t, "upstream connection failed\n", string(body))
		attempts, _, _ := up.counters()
		assert.Zero(t, attempts, "a hit without a slot dials nothing")

		after := h.engine.Counters()
		assert.Equal(t, before.Hits, after.Hits, "a refused hit is not a hit")
		assert.Equal(t, before.HitsFailed, after.HitsFailed, "a refused hit is not a failed hit")
	})

	t.Run("client without an address", func(t *testing.T) {
		// The session loop closes such a connection before it reads a
		// request (refusePerIPWithoutIdentity), so the refusal reaches the
		// request path only when the method is called directly.
		up := &fakeUpstream{tcp: true}
		core := &fakeCore{}
		engine := testEngineMode(t, core, 4, ModePerIP, newFakeClock())
		server := NewServer(engine, ServerOptions{LogOut: &safeLog{}, Dial: up.dial})
		serverSide, clientSide := net.Pipe()
		t.Cleanup(func() {
			_ = clientSide.Close()
			_ = serverSide.Close()
		})
		require.NoError(t, serverSide.SetDeadline(time.Now().Add(5*time.Second)))
		require.NoError(t, clientSide.SetDeadline(time.Now().Add(5*time.Second)))
		request := "GET http://noaddress.example/ HTTP/1.1\r\nHost: noaddress.example\r\nConnection: close\r\n\r\n"
		go func() { _, _ = io.WriteString(clientSide, request) }()
		serverBR := bufio.NewReader(serverSide)
		head, err := readHead(serverBR)
		require.NoError(t, err)

		// The 502 is read while the request runs: a pipe write blocks until
		// the other end reads it.
		type outcome struct {
			keepAlive   bool
			readerOwned bool
			err         error
		}
		done := make(chan outcome, 1)
		go func() {
			keepAlive, readerOwned, err := server.handleRequest(context.Background(), serverSide, serverBR, head,
				"GET", "http://noaddress.example/", "HTTP/1.1")
			done <- outcome{keepAlive: keepAlive, readerOwned: readerOwned, err: err}
		}()
		_, status, body := readResponse(t, bufio.NewReader(clientSide))
		assert.Equal(t, 502, status)
		assert.Equal(t, "upstream connection failed\n", string(body))
		select {
		case got := <-done:
			assert.False(t, got.keepAlive)
			assert.False(t, got.readerOwned)
			require.ErrorIs(t, got.err, ErrUnknownClient, "the request was refused for its missing address")
		case <-time.After(5 * time.Second):
			t.Fatal("handleRequest did not return")
		}
		attempts, _, _ := up.counters()
		assert.Zero(t, attempts, "a hit without a slot dials nothing")

		c := engine.Counters()
		assert.Zero(t, c.Hits)
		assert.Zero(t, c.HitsFailed, "a refused hit is not a failed hit")
	})
}

// TestHitsFailedStaysZeroForAConnectRefusedBeforeAnySlot pins the rule on the
// CONNECT path: a CONNECT refused before it received a slot is no hit. The
// client gets the unchanged 503, and no attempt starts.
func TestHitsFailedStaysZeroForAConnectRefusedBeforeAnySlot(t *testing.T) {
	up := &fakeUpstream{tcp: true}
	h := newClientHarnessOn(t, ModePerIP, 2, 0, up.dial, "127.0.0.1") // an empty pool

	conn, br := h.dial(t, 2)
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := io.WriteString(conn, "CONNECT empty.example:443 HTTP/1.1\r\nHost: empty.example:443\r\n\r\n")
	require.NoError(t, err)
	head, status, body := readResponse(t, br)
	retryAfter, hasRetryAfter := headFieldValue(head.Fields, "Retry-After")
	assert.Equal(t, 503, status)
	assert.Equal(t, "rotation pool is empty\n", string(body), "the 503 body stays as it is")
	assert.True(t, hasRetryAfter)
	assert.Equal(t, "1", retryAfter, "the 503 keeps its Retry-After")
	attempts, _, _ := up.counters()
	assert.Zero(t, attempts, "no attempt starts, although three were possible")

	c := h.engine.Counters()
	assert.Zero(t, c.Hits)
	assert.Zero(t, c.HitsFailed, "a refused hit is not a failed hit")
	assert.EqualValues(t, 1, c.PoolEmpty)
	assert.LessOrEqual(t, c.HitsFailed, c.Hits, "hits_failed can never exceed hits")
}

// TestHitsFailedStaysZeroForASOCKS5ConnectRefusedBeforeAnySlot pins the rule
// on the third open loop, a SOCKS5 CONNECT: refused before any slot, it is no
// hit. The client gets the failure reply it always got.
func TestHitsFailedStaysZeroForASOCKS5ConnectRefusedBeforeAnySlot(t *testing.T) {
	up := &fakeUpstream{tcp: true}
	h := newClientHarnessOn(t, ModePerIP, 2, 0, up.dial, "127.0.0.1") // an empty pool

	conn, br := h.dial(t, 2)
	socksHandshake(t, conn, br)
	_, err := conn.Write(socksConnectRequest("empty.example", 443))
	require.NoError(t, err)
	reply := make([]byte, 10)
	_, err = io.ReadFull(br, reply)
	require.NoError(t, err)
	assert.EqualValues(t, socks5ReplyFail, reply[1], "the failure reply stays as it is")
	attempts, _, _ := up.counters()
	assert.Zero(t, attempts, "no attempt starts, although three were possible")

	c := h.engine.Counters()
	assert.Zero(t, c.Hits)
	assert.Zero(t, c.HitsFailed, "a refused hit is not a failed hit")
	assert.EqualValues(t, 1, c.PoolEmpty)
	assert.LessOrEqual(t, c.HitsFailed, c.Hits, "hits_failed can never exceed hits")
}

// TestHitsFailedCountsASOCKS5ConnectWhoseTunnelNeverOpened pins the other
// side of the rule on the SOCKS5 path: a CONNECT that received a slot and
// whose three attempts all failed at the core connect stage is one failed
// hit, counted once.
func TestHitsFailedCountsASOCKS5ConnectWhoseTunnelNeverOpened(t *testing.T) {
	var dials atomic.Int32
	dial := func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("core: connect refused")
	}
	h := newClientHarnessOn(t, ModePerIP, 4, 4, dial, "127.0.0.1")

	conn, br := h.dial(t, 2)
	socksHandshake(t, conn, br)
	_, err := conn.Write(socksConnectRequest("refused.example", 443))
	require.NoError(t, err)
	reply := make([]byte, 10)
	_, err = io.ReadFull(br, reply)
	require.NoError(t, err)
	assert.EqualValues(t, socks5ReplyFail, reply[1])
	assert.EqualValues(t, 3, dials.Load(), "three attempts, each refused at the connect stage")

	c := h.engine.Counters()
	assert.EqualValues(t, 1, c.Hits)
	assert.EqualValues(t, 1, c.HitsFailed, "a hit that received a slot and then failed is one failed hit")
}

// TestHitsFailedCountsAConnectWhoseTunnelNeverOpened pins the other side of
// the same rule: a CONNECT that received a slot and whose three attempts all
// failed at the core connect stage is one failed hit, counted once.
func TestHitsFailedCountsAConnectWhoseTunnelNeverOpened(t *testing.T) {
	var dials atomic.Int32
	dial := func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("core: connect refused")
	}
	h := newClientHarnessOn(t, ModePerIP, 4, 4, dial, "127.0.0.1")

	conn, br := h.dial(t, 2)
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := io.WriteString(conn, "CONNECT refused.example:443 HTTP/1.1\r\nHost: refused.example:443\r\n\r\n")
	require.NoError(t, err)
	head, status, body := readResponse(t, br)
	retryAfter, hasRetryAfter := headFieldValue(head.Fields, "Retry-After")
	assert.Equal(t, 503, status)
	assert.Equal(t, "upstream connection failed\n", string(body))
	assert.True(t, hasRetryAfter)
	assert.Equal(t, "1", retryAfter)
	assert.EqualValues(t, 3, dials.Load(), "three attempts, each refused at the connect stage")

	c := h.engine.Counters()
	assert.EqualValues(t, 1, c.Hits)
	assert.EqualValues(t, 1, c.HitsFailed, "a hit that received a slot and then failed is one failed hit")
}

// TestHitsFailedCountsAConnectWhoseExitDiedBeforeTheClientSentAnything pins
// the tunnel relay's count for a hit the other CONNECT tests cannot produce:
// the exit closes before the client has written anything into the tunnel,
// the client writes afterwards, and no candidate exists. The relay has two
// branches for a dead exit — the client has not written yet, or it has —
// and both owe one failed hit. The exit closes only once the proxy has
// answered the client, and the client writes only once the exit is closed,
// after a short pause, so the first branch is the one the relay reaches in
// practice; but nothing signals that the relay has seen the exit's end, so
// the test asserts what both branches owe.
func TestHitsFailedCountsAConnectWhoseExitDiedBeforeTheClientSentAnything(t *testing.T) {
	closeWriteSide := make(chan struct{})
	writeSideClosed := make(chan struct{})
	closeWrite := sync.OnceFunc(func() { close(closeWriteSide) })
	t.Cleanup(closeWrite) // the exit's goroutine must not outlive a failed test
	up := &fakeUpstream{tcp: true, tunnel: func(_ int, conn net.Conn, br *bufio.Reader, _ string) {
		// The exit answers the CONNECT and stays open until the test lets it
		// close its write side.
		<-closeWriteSide
		if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
			close(writeSideClosed)
			return
		}
		close(writeSideClosed)
		_, _ = io.Copy(io.Discard, br) // until the proxy closes its end
	}}
	h := newClientHarnessOn(t, ModePerIP, 2, 1, up.dial, "127.0.0.1") // one node: no candidate

	conn, br := h.dial(t, 2)
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := io.WriteString(conn, "CONNECT early.example:443 HTTP/1.1\r\nHost: early.example:443\r\n\r\n")
	require.NoError(t, err)
	_, status := readResponseHeadOnly(t, br)
	require.Equal(t, 200, status)
	closeWrite()
	select {
	case <-writeSideClosed:
	case <-time.After(5 * time.Second):
		t.Fatal("the exit never closed its write side")
	}
	// Nothing signals that the relay has seen the exit's end, and a relay
	// that has not seen it yet takes its other branch; a short pause lets
	// it, so the test reaches the first branch in every run.
	time.Sleep(20 * time.Millisecond)
	_, err = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: early.example\r\n\r\n")
	require.NoError(t, err)
	_, _ = io.ReadAll(br)

	c := h.engine.Counters()
	assert.EqualValues(t, 1, c.Hits)
	assert.EqualValues(t, 1, c.Retries, "the exit's death is reported once the client has written")
	assert.EqualValues(t, 1, c.HitsFailed, "one failed hit, counted once")
}

// TestHitsFailedCountsPlainHTTPDeadOnAllAttempts keeps today's value for the
// plain-HTTP counterpart of the CONNECT case: three dead attempts answer 502
// and count one failed hit.
func TestHitsFailedCountsPlainHTTPDeadOnAllAttempts(t *testing.T) {
	fu := newFailoverUpstream(map[int]bool{0: true, 1: true, 2: true}, nil)
	h := newClientHarnessOn(t, ModePerIP, 4, 4, fu.dial, "127.0.0.1")

	conn, br := h.dial(t, 2)
	sendGet(t, conn, "http://dead.example/", "dead.example")
	_, status, _ := readResponse(t, br)
	assert.Equal(t, 502, status)
	assert.Equal(t, []string{"rot-0", "rot-1", "rot-2"}, fu.Users())

	c := h.engine.Counters()
	assert.EqualValues(t, 3, c.Retries)
	assert.EqualValues(t, 1, c.HitsFailed)
}

// TestHitsFailedCountsConnectDeadExitWithoutCandidate keeps today's value for
// a CONNECT whose exit died in a one-node pool: the 200 is followed by a
// closed tunnel and the hit counts one failed hit.
func TestHitsFailedCountsConnectDeadExitWithoutCandidate(t *testing.T) {
	fu := newFailoverUpstream(map[int]bool{0: true}, nil)
	h := newClientHarnessOn(t, ModePerIP, 2, 1, fu.dial, "127.0.0.1") // one node, two slots

	conn, br := h.dial(t, 2)
	payload := connectForFirstFlight(t, conn, br)
	assert.Empty(t, payload)
	assert.Equal(t, []string{"rot-0"}, fu.Users())

	c := h.engine.Counters()
	assert.EqualValues(t, 1, c.Retries)
	assert.EqualValues(t, 1, c.HitsFailed)
}

// TestHitsFailedStaysZeroForARescuedConnect keeps today's value for the hit
// the first-flight retry exists for: the exit dies, the candidate delivers,
// the client sees one success and hits_failed stays at zero.
func TestHitsFailedStaysZeroForARescuedConnect(t *testing.T) {
	fu := newFailoverUpstream(map[int]bool{0: true}, nil)
	h := newClientHarnessOn(t, ModePerIP, 4, 4, fu.dial, "127.0.0.1")

	conn, br := h.dial(t, 2)
	payload := connectForFirstFlight(t, conn, br)
	assert.Contains(t, string(payload), "200 OK", "the candidate delivered through the tunnel")
	assert.Equal(t, []string{"rot-0", "rot-1"}, fu.Users())

	c := h.engine.Counters()
	assert.EqualValues(t, 1, c.Retries)
	assert.EqualValues(t, 0, c.HitsFailed, "a rescued hit is not a failed hit")
}
