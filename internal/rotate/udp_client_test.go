package rotate

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"assay/internal/pool"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The client-facing UDP tests (plan Task 2): an association uses the exit of
// its control connection's client, binds the address the client reached the
// proxy on, accepts datagrams only from that client's peer IP, and every
// relayed datagram keeps the client's record active.

func TestPerIPUDPUsesClientExit(t *testing.T) {
	h := newClientHarness(t, ModePerIP, 4, &fakeUpstream{tcp: true})

	conn, br := h.dial(t, 2)
	relayAddr := socksAssociate(t, conn, br)

	// The relay binds the address the client reached the proxy on.
	assert.Equal(t, "127.0.0.1", relayAddr.IP.String())
	assert.NotZero(t, relayAddr.Port)

	// The upstream associate dial is lazy (per destination): one datagram
	// through the association triggers it, carrying the client's slot user.
	udp, err := net.DialUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)}, relayAddr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = udp.Close() })
	frame := encodeSOCKS5UDPDatagram(&net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53}, []byte("q"))
	_, err = udp.Write(frame)
	require.NoError(t, err)

	// The upstream ASSOCIATE dial carries the client's slot user.
	require.Eventually(t, func() bool {
		username, _, _, _, authOK := h.udpExit.Snapshot()
		return username == "rot-0" && authOK
	}, 2*time.Second, 10*time.Millisecond)
}

func TestUDPRelayBindsTheClientFacingAddress(t *testing.T) {
	h := newClientHarnessOn(t, ModePerIP, 4, 4, (&fakeUpstream{tcp: true}).dial, "127.0.0.2")

	conn, br := h.dial(t, 2)
	relayAddr := socksAssociate(t, conn, br)

	// The ASSOCIATE reply carries the address actually bound: the IP the
	// client reached the proxy on, with the relay's OS-chosen port.
	assert.Equal(t, "127.0.0.2", relayAddr.IP.String(), "the relay binds the client-facing address")
	assert.NotZero(t, relayAddr.Port)

	// The association works from the client's address: a datagram is
	// relayed upstream and its echo comes back through the bound relay.
	udp, err := net.DialUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)}, relayAddr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = udp.Close() })
	frame := encodeSOCKS5UDPDatagram(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353}, []byte("ping"))
	_, err = udp.Write(frame)
	require.NoError(t, err)
	require.NoError(t, udp.SetReadDeadline(time.Now().Add(2*time.Second)))
	buf := make([]byte, 4096)
	n, _, err := udp.ReadFromUDP(buf)
	require.NoError(t, err)
	payload, _, frag, ok := decodeSOCKS5UDPDatagram(context.Background(), buf[:n])
	require.True(t, ok)
	assert.Zero(t, frag)
	assert.Equal(t, "ping", string(payload))
}

func TestUDPRelayDropsForeignSource(t *testing.T) {
	h := newClientHarness(t, ModePerIP, 4, &fakeUpstream{tcp: true})

	conn, br := h.dial(t, 2) // the control peer is 127.0.0.2
	relayAddr := socksAssociate(t, conn, br)

	peer, err := net.DialUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)}, relayAddr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = peer.Close() })
	frame := encodeSOCKS5UDPDatagram(&net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53}, []byte("mine"))
	_, err = peer.Write(frame)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		return h.udpFrames() == 1
	}, 2*time.Second, 10*time.Millisecond)

	// A datagram from another loopback address is not the client: dropped
	// and counted, nothing relayed.
	foreign, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 3), Port: 0})
	require.NoError(t, err)
	t.Cleanup(func() { _ = foreign.Close() })
	_, err = foreign.WriteToUDP(frame, relayAddr)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		return h.engine.counters.UDPDrops.Load() == 1
	}, 2*time.Second, 10*time.Millisecond)
	assert.Equal(t, 1, h.udpFrames(), "the foreign datagram is not relayed")

	// The association survived the drop: the peer still relays.
	_, err = peer.Write(frame)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		return h.udpFrames() == 2
	}, 2*time.Second, 10*time.Millisecond)
	assert.EqualValues(t, 1, h.engine.counters.UDPDrops.Load())
}

// udpIdleFixture is the dedicated engine of the UDP activity tests: per-ip
// with a fake clock and client_idle of one minute, while the server keeps
// the real clock for the association's own idle meter. A nil udpExit selects
// the harness default (authenticated, echoing).
type udpIdleFixture struct {
	engine *Engine
	clock  *fakeClock
	h      *clientHarness
}

func newUDPIdleFixture(t *testing.T, udpExit *socksExit) *udpIdleFixture {
	t.Helper()
	core := &fakeCore{}
	clock := newFakeClock()
	engine, err := New(EngineConfig{
		Slots:            4,
		Mode:             ModePerIP,
		ClientIdle:       time.Minute,
		BalancerPrefix:   "rot_",
		Selector:         pool.Selector{Service: pool.ServiceAll},
		SecretFile:       t.TempDir() + "/slot-secret",
		FirstByteTimeout: 5 * time.Second,
		RepinInterval:    10 * time.Second,
	}, EngineDeps{Core: core, Clock: clock, LogOut: io.Discard})
	require.NoError(t, err)
	// Publish the pool: Update alone pins the slots (modeSetup convention).
	engine.Update(sel("a", "b", "c", "d"), nil, live("a", "b", "c", "d"))
	engineCtx, cancelEngine := context.WithCancel(t.Context())
	t.Cleanup(cancelEngine)
	go func() { engine.Run(engineCtx) }()

	h := newClientHarnessEngine(t, engine, core, (&fakeUpstream{tcp: true}).dial, "127.0.0.1", udpExit)
	return &udpIdleFixture{engine: engine, clock: clock, h: h}
}

// pushUDPReplies writes one SOCKS-UDP frame from the exit's upstream socket
// to the association's relay source every 50 ms of real time until stop
// closes: the shape of an upstream that keeps replying without new client
// datagrams. The relay source is learned from the client's datagrams (the
// exit records the latest one under its mutex), so nothing is sent before
// the first one arrives.
func pushUDPReplies(exit *socksExit, target *net.UDPAddr, stop <-chan struct{}, pushed *atomic.Int64) {
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	payload := encapsulateSOCKSUDPDatagram(target, []byte("push"))
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			exit.mu.Lock()
			src := exit.lastSrc
			exit.mu.Unlock()
			if src == nil {
				continue
			}
			if _, err := exit.udp.WriteToUDP(payload, src); err == nil {
				pushed.Add(1)
			}
		}
	}
}

func TestUDPActivityKeepsTheClient(t *testing.T) {
	t.Run("replies keep the client active", func(t *testing.T) {
		// A silent-exit association: the client sends exactly one datagram,
		// then the upstream keeps replying on its own across client_idle.
		// Every reply the client receives proves the relay's reply pump ran
		// (the pump touches the client before writing the frame), so the
		// record must survive on reply traffic alone.
		f := newUDPIdleFixture(t, newSOCKSExit(t, socksExitOptions{requireAuth: true}))

		conn, br := f.h.dial(t, 1)
		relayAddr := socksAssociate(t, conn, br)

		udp, err := net.DialUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, relayAddr)
		require.NoError(t, err)
		t.Cleanup(func() { _ = udp.Close() })

		target := &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53}
		frame := encodeSOCKS5UDPDatagram(target, []byte("once"))
		_, err = udp.Write(frame)
		require.NoError(t, err)
		// The one client datagram must have reached the exit before the
		// proactive replies start: the relay's upstream source is known to
		// the exit only then.
		require.Eventually(t, func() bool { return f.h.udpFrames() == 1 },
			2*time.Second, 10*time.Millisecond)

		stopPush := make(chan struct{})
		t.Cleanup(func() { close(stopPush) })
		var pushed atomic.Int64
		go pushUDPReplies(f.h.udpExit, target, stopPush, &pushed)

		// client_idle crosses in six sweeps of twenty seconds; every step
		// delivers at least one upstream reply through the association while
		// the client itself stays silent.
		buf := make([]byte, 4096)
		for range 6 {
			f.clock.Advance(20 * time.Second)
			f.clock.Tick()
			require.NoError(t, udp.SetReadDeadline(time.Now().Add(2*time.Second)))
			n, _, err := udp.ReadFromUDP(buf)
			require.NoError(t, err, "an upstream reply must arrive without a new client datagram")
			payload, _, _, ok := decodeSOCKS5UDPDatagram(t.Context(), buf[:n])
			require.True(t, ok)
			assert.Equal(t, "push", string(payload))
		}

		// Two minutes of reply-only traffic: the client was never idle for
		// client_idle, so its record and its exit are still theirs.
		require.Len(t, f.engine.LiveClients(), 1,
			"reply-only traffic must keep the client record alive")
		assert.Equal(t, "127.0.0.1", f.engine.LiveClients()[0].Client)
		assert.Equal(t, "a", f.engine.LiveClients()[0].Node)
		assert.Equal(t, "127.0.0.1", f.engine.LiveSlots()[0].Owner)
	})

	t.Run("client datagrams keep the client active", func(t *testing.T) {
		// The upstream never replies (the fixture's exit does not echo), yet
		// the client's own datagrams relayed across client_idle keep its
		// record alive.
		f := newUDPIdleFixture(t, newSOCKSExit(t, socksExitOptions{requireAuth: true}))

		conn, br := f.h.dial(t, 1)
		relayAddr := socksAssociate(t, conn, br)

		udp, err := net.DialUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, relayAddr)
		require.NoError(t, err)
		t.Cleanup(func() { _ = udp.Close() })
		frame := encodeSOCKS5UDPDatagram(&net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53}, []byte("keep"))

		sent := 0
		for range 6 {
			f.clock.Advance(20 * time.Second)
			f.clock.Tick()
			_, err := udp.Write(frame)
			require.NoError(t, err)
			sent++
			require.Eventually(t, func() bool {
				return f.h.udpFrames() == sent
			}, 2*time.Second, 10*time.Millisecond)
		}

		require.Len(t, f.engine.LiveClients(), 1,
			"client-only traffic must keep the client record alive")
		assert.Equal(t, "127.0.0.1", f.engine.LiveClients()[0].Client)
		assert.Equal(t, "a", f.engine.LiveClients()[0].Node)
		assert.Equal(t, "127.0.0.1", f.engine.LiveSlots()[0].Owner)
	})

	t.Run("silence releases the client", func(t *testing.T) {
		// The control: no datagram in either direction for client_idle; the
		// sweep releases the client and frees the slot.
		f := newUDPIdleFixture(t, nil)

		conn, br := f.h.dial(t, 1)
		relayAddr := socksAssociate(t, conn, br)
		assert.NotZero(t, relayAddr.Port)

		f.clock.Advance(70 * time.Second)
		f.clock.Tick()
		require.Eventually(t, func() bool {
			return len(f.engine.LiveClients()) == 0
		}, 2*time.Second, 10*time.Millisecond,
			"a silent association must release its client")
		assert.Empty(t, f.engine.LiveSlots()[0].Owner)
	})
}
