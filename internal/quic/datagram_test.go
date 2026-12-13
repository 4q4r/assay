package quic

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	quicgo "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// safeLog is a concurrency-safe log sink for the "no payload in logs" pin.
type safeLog struct {
	mu    sync.Mutex
	value strings.Builder
}

func (l *safeLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.value.Write(p)
}

func (l *safeLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.value.String()
}

// startDatagramServer starts a listener with the fake flow registry and the
// supplied relay dialer. maxPayload is the per-flow UDP cap under test.
func startDatagramServer(t *testing.T, dialer RelayDialer, maxPayload int, logs io.Writer) (*Server, *fakeFlows) {
	t.Helper()
	flows := &fakeFlows{}
	server := startTestServer(t, Options{
		Flows:         flows,
		RelayDialer:   dialer,
		MaxUDPPayload: maxPayload,
		IdleTimeout:   time.Minute,
		LogOut:        logs,
	})
	return server, flows
}

// datagramWire is the RFC 9297 wire payload: the Context ID varint 0 followed
// by exactly one UDP payload.
func datagramWire(payload string) []byte {
	wire := quicvarint.Append(nil, 0)
	return append(wire, payload...)
}

// readCapsuleWithTimeout reads the next datagram capsule (type 0x00) from the
// response body without risking a hung test on a missing write.
func readCapsuleWithTimeout(t *testing.T, parser *http3.CapsuleParser, timeout time.Duration) []byte {
	t.Helper()
	type result struct {
		payload []byte
		err     error
	}
	done := make(chan result, 1)
	go func() {
		for {
			capsuleType, reader, err := parser.Next()
			if err != nil {
				done <- result{err: err}
				return
			}
			if capsuleType != datagramCapsuleType {
				if _, err := io.Copy(io.Discard, reader); err != nil {
					done <- result{err: err}
					return
				}
				continue
			}
			contents, err := io.ReadAll(reader)
			done <- result{payload: contents, err: err}
			return
		}
	}()
	select {
	case got := <-done:
		require.NoError(t, got.err)
		return got.payload
	case <-time.After(timeout):
		t.Fatalf("timed out waiting for a datagram capsule")
		return nil
	}
}

// TestDatagramCapsuleRoundTrip pins §15.8.6: HTTP Datagrams are the primary
// path and the Capsule Protocol DATAGRAM type 0x00 is the fallback for clients
// that do not negotiate datagrams. Both carry exactly one UDP payload per
// unit, prefixed by the zero Context ID.
func TestDatagramCapsuleRoundTrip(t *testing.T) {
	t.Run("http datagrams", func(t *testing.T) {
		relay := newFakeRelay()
		dialer := &fakeDialer{relay: relay}
		server, flows := startDatagramServer(t, dialer, 1200, nil)
		client, response := dialTestStream(t, listenAddr(server), http.MethodConnect, "connect-udp",
			"/udp/echo.test/7000/", nil)
		require.Equal(t, http.StatusOK, response.StatusCode)
		require.Eventually(t, func() bool { return flows.count() == 1 }, time.Second, 10*time.Millisecond)

		require.NoError(t, client.stream.SendDatagram(datagramWire("ping")))
		select {
		case received := <-relay.sent:
			assert.Equal(t, "ping", string(received), "exactly the UDP payload reaches the relay")
		case <-time.After(3 * time.Second):
			t.Fatal("the relay never received the client datagram")
		}

		relay.recv <- []byte("pong")
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		wire, err := client.stream.ReceiveDatagram(ctx)
		require.NoError(t, err)
		contextID, n, err := quicvarint.Parse(wire)
		require.NoError(t, err)
		assert.EqualValues(t, 0, contextID, "one zero Context ID precedes every UDP payload")
		assert.Equal(t, "pong", string(wire[n:]))
		assert.Equal(t, uint64(1), server.Stats().DatagramsIn)
		assert.Equal(t, uint64(1), server.Stats().DatagramsOut)
		require.NoError(t, client.stream.Close())
	})

	t.Run("capsule fallback", func(t *testing.T) {
		relay := newFakeRelay()
		dialer := &fakeDialer{relay: relay}
		server, flows := startDatagramServer(t, dialer, 1200, nil)
		client, response := dialTestStreamWith(t, listenAddr(server), http.MethodConnect, "connect-udp",
			"/udp/echo.test/7000/", nil, false)
		require.Equal(t, http.StatusOK, response.StatusCode)
		assert.Equal(t, "?1", response.Header.Get(http3.CapsuleProtocolHeader))
		require.Eventually(t, func() bool { return flows.count() == 1 }, time.Second, 10*time.Millisecond)

		require.NoError(t, http3.WriteCapsule(capsuleWriter{w: client.stream}, datagramCapsuleType, datagramWire("ping")))
		select {
		case received := <-relay.sent:
			assert.Equal(t, "ping", string(received))
		case <-time.After(3 * time.Second):
			t.Fatal("the relay never received the capsule datagram")
		}

		relay.recv <- []byte("pong")
		contents := readCapsuleWithTimeout(t, http3.NewCapsuleParser(response.Body), 3*time.Second)
		contextID, n, err := quicvarint.Parse(contents)
		require.NoError(t, err)
		assert.EqualValues(t, 0, contextID)
		assert.Equal(t, "pong", string(contents[n:]))
		require.NoError(t, client.stream.Close())
	})
}

// TestOversizeDatagramDroppedAndCounted pins §15.8.6: a datagram larger than
// max_udp_payload is dropped and counted, never truncated or fragmented, and
// the drop event never carries the payload.
func TestOversizeDatagramDroppedAndCounted(t *testing.T) {
	relay := newFakeRelay()
	logs := &safeLog{}
	server, _ := startDatagramServer(t, &fakeDialer{relay: relay}, 32, logs)
	client, response := dialTestStream(t, listenAddr(server), http.MethodConnect, "connect-udp",
		"/udp/echo.test/7000/", nil)
	require.Equal(t, http.StatusOK, response.StatusCode)

	payload := "OVERSIZE-MARKER" + strings.Repeat("x", 64)
	wire := datagramWire(payload)
	require.Eventually(t, func() bool {
		_ = client.stream.SendDatagram(wire)
		return server.Stats().DroppedOversize > 0
	}, 3*time.Second, 20*time.Millisecond, "the oversize datagram must be counted")

	assert.Zero(t, server.Stats().DatagramsIn)
	assert.Never(t, func() bool {
		select {
		case <-relay.sent:
			return true
		default:
			return false
		}
	}, 300*time.Millisecond, 20*time.Millisecond, "an oversize datagram is never relayed")
	assert.NotContains(t, logs.String(), "OVERSIZE-MARKER", "drop logs never carry the payload")
	require.NoError(t, client.stream.Close())
}

// TestMalformedCapsuleClosesFlow pins §15.8.6: a malformed capsule closes the
// flow, it never crashes the listener.
func TestMalformedCapsuleClosesFlow(t *testing.T) {
	relay := newFakeRelay()
	dialer := &fakeDialer{relay: relay}
	server, flows := startDatagramServer(t, dialer, 1200, nil)
	client, response := dialTestStreamWith(t, listenAddr(server), http.MethodConnect, "connect-udp",
		"/udp/echo.test/7000/", nil, false)
	require.Equal(t, http.StatusOK, response.StatusCode)
	require.Eventually(t, func() bool { return flows.count() == 1 }, time.Second, 10*time.Millisecond)
	flow := flows.last()

	// Capsule type 0x00 declares five payload bytes but only one follows; the
	// truncation is detected when the request stream ends mid-capsule.
	_, err := client.stream.Write([]byte{0x00, 0x05, 0x01})
	require.NoError(t, err)
	require.NoError(t, client.stream.Close())

	require.Eventually(t, func() bool {
		select {
		case <-flow.Done():
			return true
		default:
			return false
		}
	}, 3*time.Second, 10*time.Millisecond, "a malformed capsule must close the flow")
	assert.Equal(t, "capsule_malformed", flow.CloseReason())
	require.Eventually(t, func() bool { return relay.isClosed() }, time.Second, 10*time.Millisecond,
		"closing the flow closes the SOCKS association")
}

// capsulePipe is the capsuleStream test seam: a byte reader plus the no-op
// stream controls ReceiveDatagram uses.
type capsulePipe struct{ reader io.Reader }

func (p *capsulePipe) Read(data []byte) (int, error)   { return p.reader.Read(data) }
func (p *capsulePipe) Write(data []byte) (int, error)  { return len(data), nil }
func (p *capsulePipe) SetReadDeadline(time.Time) error { return nil }
func (*capsulePipe) CancelRead(quicgo.StreamErrorCode) {}

// capsuleBytes concatenates DATAGRAM capsules for the in-memory pipe.
func capsuleBytes(t *testing.T, bodies ...[]byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	for _, body := range bodies {
		require.NoError(t, http3.WriteCapsule(capsuleWriter{w: &buffer}, datagramCapsuleType, body))
	}
	return buffer.Bytes()
}

// TestOversizeCapsuleDroppedAndCounted pins §15.8.6 for the capsule fallback:
// a peer-sized capsule body is never buffered past max_udp_payload plus the
// context-id slack, it is drained so the parser can advance, it is counted as
// a drop, and the flow keeps relaying.
func TestOversizeCapsuleDroppedAndCounted(t *testing.T) {
	t.Run("capsule layer drains and reports oversize", func(t *testing.T) {
		oversized := datagramWire(strings.Repeat("x", 1300))
		valid := datagramWire("after")
		stream := &capsulePipe{reader: bytes.NewReader(capsuleBytes(t, oversized, valid))}
		client := &capsuleStreamIO{
			stream:     stream,
			parser:     http3.NewCapsuleParser(stream),
			maxPayload: 1200,
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := client.ReceiveDatagram(ctx)
		require.ErrorIs(t, err, errDatagramOversize,
			"an over-cap capsule body is rejected instead of buffered")
		body, err := client.ReceiveDatagram(ctx)
		require.NoError(t, err, "the drain must leave the parser on the next capsule")
		assert.Equal(t, valid, body)
	})

	t.Run("server counts the drop and keeps the flow", func(t *testing.T) {
		relay := newFakeRelay()
		server, flows := startDatagramServer(t, &fakeDialer{relay: relay}, 1200, nil)
		client, response := dialTestStreamWith(t, listenAddr(server), http.MethodConnect, "connect-udp",
			"/udp/echo.test/7000/", nil, false)
		require.Equal(t, http.StatusOK, response.StatusCode)
		require.Eventually(t, func() bool { return flows.count() == 1 }, time.Second, 10*time.Millisecond)

		require.NoError(t, http3.WriteCapsule(capsuleWriter{w: client.stream}, datagramCapsuleType,
			datagramWire(strings.Repeat("x", 1300))))
		require.Eventually(t, func() bool { return server.Stats().DroppedOversize > 0 },
			3*time.Second, 10*time.Millisecond, "the oversize capsule must be counted")
		assert.Zero(t, server.Stats().DatagramsIn, "an oversize capsule is never relayed")

		require.NoError(t, http3.WriteCapsule(capsuleWriter{w: client.stream}, datagramCapsuleType,
			datagramWire("ping")))
		select {
		case received := <-relay.sent:
			assert.Equal(t, "ping", string(received), "the flow keeps relaying after the drop")
		case <-time.After(3 * time.Second):
			t.Fatal("the flow stopped relaying after an oversize capsule")
		}
		require.NoError(t, client.stream.Close())
	})
}

// TestDatagramIntegrityUnderScratchReuse answers the corruption attack on the
// per-datagram buffers: a burst overwrites the encode scratch while earlier
// frames are still queued, and every delivered datagram must still be
// byte-exact. It pins the ownership contract that makes the scratch safe: the
// media copies the payload before SendDatagram returns, and the queue owns the
// fresh slice ReceiveDatagram hands out. The queue's own bounds are pinned
// deterministically at their seams (TestDatagramQueueByteCeilingRejects and
// TestReadClientQueueOverflowDropsNewest); this test covers media integrity.
func TestDatagramIntegrityUnderScratchReuse(t *testing.T) {
	const maxUDPPayload = 1200
	relay := newFakeRelay()
	server, flows := startDatagramServer(t, &fakeDialer{relay: relay}, maxUDPPayload, nil)
	client, response := dialTestStream(t, listenAddr(server), http.MethodConnect, "connect-udp",
		"/udp/echo.test/7000/", nil)
	require.Equal(t, http.StatusOK, response.StatusCode)
	require.Eventually(t, func() bool { return flows.count() == 1 }, time.Second, 10*time.Millisecond)
	defer func() { _ = client.stream.Close() }()

	// A payload names its own sequence in the first two bytes and fills the
	// rest with a sequence-derived pattern, so corruption is detectable
	// without depending on delivery order.
	seqPayload := func(seq int) []byte {
		payload := make([]byte, maxUDPPayload)
		binary.BigEndian.PutUint16(payload, uint16(seq))
		for i := 2; i < len(payload); i++ {
			payload[i] = byte(seq*31 + i)
		}
		return payload
	}

	// client → relay: a burst no larger than the smallest transport buffer
	// (quic-go's 32-datagram HTTP/3 per-stream queue) must arrive byte-exact
	// and in order, even when the flow reader is scheduled late. Larger bursts
	// lose datagrams silently in that queue — on one machine, 48 delivered 46
	// in four of five runs and 96 delivered 64 to 94 — because that 32-frame
	// queue is the structural bound.
	//
	// This test no longer reaches a queue ceiling, and that is a real loss.
	// At 1200-byte payloads the count ceiling cannot bind first (256 × 1200 =
	// 307 200 B exceeds queueMaxBytes = 262 144 B), so every DroppedQueue
	// increment the old loop could produce was a byte rejection: the assertion
	// removed here was a working end-to-end byte-ceiling test. The review
	// measured it firing in 199 of 200 base runs at -race -cpu=1 on its
	// machine (this machine: 198 of 200; the delta review: 99 of 100), so what
	// was removed is a timing flake failing ~0.5–1% of runs on each machine
	// measured, not an unreachable assertion. Those rates are one-machine
	// measurements and vary by host; the invariant is the race between the
	// client's paced burst and the reader, not the percentage. The consequence
	// is that the end-to-end path through the transport no longer covers the
	// byte ceiling; the byte predicate stays pinned at the reader seam
	// (TestReadClientQueueByteCeilingDrops) and at queue.push
	// (TestDatagramQueueByteCeilingRejects).
	const clientBurst = 32
	for seq := range clientBurst {
		require.NoError(t, client.stream.SendDatagram(encodeDatagramPayload(nil, seqPayload(seq))))
	}
	received := 0
	last := -1
	for range clientBurst {
		select {
		case payload := <-relay.sent:
			require.GreaterOrEqual(t, len(payload), 2)
			seq := int(binary.BigEndian.Uint16(payload))
			require.Equal(t, seqPayload(seq), payload, "datagram %d must arrive byte-exact", seq)
			require.Greater(t, seq, last, "the queue is FIFO across compaction")
			last = seq
			received++
		case <-time.After(3 * time.Second):
			t.Fatalf("only %d of %d burst datagrams reached the relay", received, clientBurst)
		}
	}

	// A datagram sent after the burst must still be relayed intact: the queue
	// accepts again once the association has drained it.
	after := seqPayload(60000)
	require.NoError(t, client.stream.SendDatagram(encodeDatagramPayload(nil, after)))
	select {
	case payload := <-relay.sent:
		assert.Equal(t, after, payload, "the datagram after the burst is byte-exact")
	case <-time.After(3 * time.Second):
		t.Fatal("the flow never delivered the datagram sent after the burst")
	}
	require.Eventually(t, func() bool { return server.Stats().DatagramsIn == uint64(received+1) },
		3*time.Second, 10*time.Millisecond, "every delivered datagram is counted exactly once")

	// relay → client: write the next datagram over the per-flow encode scratch
	// before the client reads any of them, including one at the payload
	// ceiling. A retained scratch would deliver an earlier frame's bytes.
	const burst = 20
	relayPayload := func(index int) []byte {
		size := 8 + (index*97)%(maxUDPPayload-7)
		if index == 1 {
			size = maxUDPPayload
		}
		payload := make([]byte, size)
		binary.BigEndian.PutUint32(payload, uint32(index))
		for i := 4; i < len(payload); i++ {
			payload[i] = byte(index*17 + i)
		}
		return payload
	}
	for index := range burst {
		relay.recv <- relayPayload(index)
	}
	for index := range burst {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		wire, err := client.stream.ReceiveDatagram(ctx)
		cancel()
		require.NoError(t, err)
		payload, err := decodeDatagramPayload(wire, maxUDPPayload)
		require.NoError(t, err)
		assert.Equal(t, relayPayload(index), payload,
			"reusing the encode scratch must not corrupt datagram %d", index)
	}
}

// TestCapsuleFallbackIntegrityUnderBurst pins the capsule half of the §15.8.6
// ownership contract. With HTTP Datagrams not negotiated, newClientIO selects
// capsuleStreamIO: a burst exercises the shared encode scratch on the
// relay→client path and the bounded client→relay queue at the same time, and
// every delivered datagram must stay byte-exact in both directions. It is the
// fallback twin of TestDatagramIntegrityUnderScratchReuse, which covers only
// the HTTP-datagram media.
func TestCapsuleFallbackIntegrityUnderBurst(t *testing.T) {
	const (
		maxUDPPayload = 1200
		// clientBurst outruns the fake relay's 16-datagram buffer, so the
		// excess waits in the bounded queue while sendRelay is blocked.
		clientBurst = 24
		relayBurst  = 20
	)

	relay := newFakeRelay()
	server, flows := startDatagramServer(t, &fakeDialer{relay: relay}, maxUDPPayload, nil)
	client, response := dialTestStreamWith(t, listenAddr(server), http.MethodConnect, "connect-udp",
		"/udp/echo.test/7000/", nil, false)
	require.Equal(t, http.StatusOK, response.StatusCode)
	assert.Equal(t, "?1", response.Header.Get(http3.CapsuleProtocolHeader),
		"the fallback negotiates the Capsule Protocol")
	require.Eventually(t, func() bool { return flows.count() == 1 }, time.Second, 10*time.Millisecond)
	defer func() { _ = client.stream.Close() }()

	// Each payload names its own sequence and is otherwise sequence-derived,
	// so corruption is detectable independently of delivery order.
	seqPayload := func(seq, size int) []byte {
		payload := make([]byte, size)
		binary.BigEndian.PutUint16(payload, uint16(seq))
		for i := 2; i < len(payload); i++ {
			payload[i] = byte(seq*31 + i)
		}
		return payload
	}

	// client → relay: write the whole burst before reading any of it, so the
	// queue holds the frames the blocked relay has not accepted yet.
	for seq := range clientBurst {
		wire := encodeDatagramPayload(nil, seqPayload(seq, 512))
		require.NoError(t, http3.WriteCapsule(capsuleWriter{w: client.stream}, datagramCapsuleType, wire))
	}
	for seq := range clientBurst {
		select {
		case got := <-relay.sent:
			require.Equal(t, seqPayload(seq, 512), got, "capsule datagram %d must arrive byte-exact", seq)
		case <-time.After(3 * time.Second):
			t.Fatalf("capsule datagram %d never reached the relay", seq)
		}
	}
	require.Eventually(t, func() bool { return server.Stats().DatagramsIn == clientBurst },
		3*time.Second, 10*time.Millisecond, "every capsule is relayed exactly once")

	// relay → client: write the burst through the per-flow scratch before the
	// client reads any capsule; a retained scratch would deliver an earlier
	// frame's bytes.
	relayPayload := func(index int) []byte {
		size := 8 + (index*97)%(maxUDPPayload-7)
		if index == 1 {
			size = maxUDPPayload
		}
		payload := make([]byte, size)
		binary.BigEndian.PutUint32(payload, uint32(index))
		for i := 4; i < len(payload); i++ {
			payload[i] = byte(index*17 + i)
		}
		return payload
	}
	for index := range relayBurst {
		relay.recv <- relayPayload(index)
	}
	parser := http3.NewCapsuleParser(response.Body)
	for index := range relayBurst {
		contents := readCapsuleWithTimeout(t, parser, 3*time.Second)
		contextID, n, err := quicvarint.Parse(contents)
		require.NoError(t, err)
		assert.EqualValues(t, 0, contextID)
		assert.Equal(t, relayPayload(index), contents[n:],
			"reusing the capsule scratch must not corrupt datagram %d", index)
	}
	require.Eventually(t, func() bool { return server.Stats().DatagramsOut == relayBurst },
		3*time.Second, 10*time.Millisecond, "every capsule reaches the client exactly once")
}

// FuzzDatagramBounds pins the codec contract: arbitrary bytes never panic, a
// decoded payload is always bounded by the configured cap, and a malformed
// Context ID is rejected instead of guessed.
func FuzzDatagramBounds(f *testing.F) {
	f.Add([]byte{}, 0)
	f.Add([]byte{0x00}, 0)
	f.Add([]byte{0x00, 'h', 'i'}, 2)
	f.Add([]byte{0x40, 0x00, 'h', 'i'}, 1)
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01}, 16)
	f.Fuzz(func(t *testing.T, data []byte, maxPayload int) {
		if maxPayload < 0 {
			maxPayload = -maxPayload
		}
		if maxPayload > 65535 {
			maxPayload = 65535
		}
		payload, err := decodeDatagramPayload(data, maxPayload)
		if err != nil {
			assert.Nil(t, payload)
			return
		}
		assert.LessOrEqual(t, len(payload), maxPayload)
	})
}
