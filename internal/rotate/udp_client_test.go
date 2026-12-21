package rotate

import (
	"context"
	"io"
	"net"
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

func TestUDPActivityKeepsTheClient(t *testing.T) {
	// A dedicated engine: fake clock, client_idle one minute, per-ip. The
	// server keeps the real clock, so the association's own idle meter runs
	// on wall time while the engine's sweep and every client touch run on
	// the fake clock.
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

	h := newClientHarnessEngine(t, engine, core, (&fakeUpstream{tcp: true}).dial, "127.0.0.1")

	conn, br := h.dial(t, 1)
	relayAddr := socksAssociate(t, conn, br)

	udp, err := net.DialUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, relayAddr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = udp.Close() })
	frame := encodeSOCKS5UDPDatagram(&net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53}, []byte("keep"))

	// Datagrams relayed across two minutes of fake time, each one refreshing
	// the client's activity before the sweep runs again.
	sent := 0
	for range 6 {
		clock.Advance(20 * time.Second)
		clock.Tick()
		_, err := udp.Write(frame)
		require.NoError(t, err)
		sent++
		require.Eventually(t, func() bool {
			return h.udpFrames() == sent
		}, 2*time.Second, 10*time.Millisecond)
	}

	// Two minutes of relayed datagrams: the client was never idle for
	// client_idle, so its record and its exit are still theirs.
	clients := engine.LiveClients()
	require.Len(t, clients, 1, "the UDP-only client must not be released as idle")
	assert.Equal(t, "127.0.0.1", clients[0].Client)
	assert.Equal(t, "a", clients[0].Node)
	assert.Equal(t, "127.0.0.1", engine.LiveSlots()[0].Owner)
}
