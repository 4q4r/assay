//go:build e2e

package rotate

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"assay/internal/config"
	"assay/internal/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestExactTargetingE2E proves the §5.2 mapping against the pinned core:
// session -> slot -> inbound user -> rule -> balancer -> override -> node tag.
// A request through each slot's derived credentials must land on that slot's
// pinned exit; a missing target must fail closed with no shared fallback.
func TestExactTargetingE2E(t *testing.T) {
	fixture := e2eNewFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	core := HotapplyCore{Client: fixture.client}
	liveTags, err := core.ListOutbounds(ctx)
	require.NoErrorf(t, err, "list outbounds failed; core log:\n%s", fixture.stderr.tail())
	require.Subset(t, liveTags, []string{"pool-test-01", "pool-test-02"})

	engine, err := New(EngineConfig{
		Slots:          2,
		AcquireTimeout: 300 * time.Millisecond,
		BalancerPrefix: "rot_",
		SecretFile:     fixture.secretPath,
	}, EngineDeps{Core: core})
	require.NoError(t, err)

	selection := &model.Selection{Nodes: []model.SelectedNode{
		{Tag: "pool-test-01", Key: "engine-e2e-key-01", RTTMs: 10},
		{Tag: "pool-test-02", Key: "engine-e2e-key-02", RTTMs: 20},
	}}
	engine.Update(selection, nil, liveTags)

	slot0 := e2eAcquire(t, fixture, ctx, engine, "engine-e2e-session-0")
	require.Equal(t, 0, slot0.Index)
	require.Equal(t, "rot-0", slot0.User)
	require.Equal(t, "pool-test-01", slot0.OutboundTag)
	e2eAssertExit(t, fixture, slot0, "exit-01", "pool-test-01")

	slot1 := e2eAcquire(t, fixture, ctx, engine, "engine-e2e-session-1")
	require.Equal(t, 1, slot1.Index)
	require.Equal(t, "rot-1", slot1.User)
	require.Equal(t, "pool-test-02", slot1.OutboundTag)
	e2eAssertExit(t, fixture, slot1, "exit-02", "pool-test-02")

	// Both slots and both nodes are held: capacity is exhausted and the error
	// is typed, never a fallback.
	_, err = engine.Acquire(ctx, "engine-e2e-session-2")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrExhausted)

	// Release and re-acquire: the lap wraps, the slot is re-pointed, and the
	// override is re-applied (the balancer fallback is block — a missing
	// override would fail this request).
	engine.Release(slot0)
	reacquired := e2eAcquire(t, fixture, ctx, engine, "engine-e2e-session-3")
	require.Equal(t, 0, reacquired.Index)
	e2eAssertExit(t, fixture, reacquired, "exit-01", "pool-test-01")
	engine.Release(reacquired)
	engine.Release(slot1)

	// Removed outbound: the override RPC accepts any tag (no membership
	// check), but the connection must fail closed, never serve exit-01/02.
	require.NoErrorf(t, fixture.client.RemoveOutbounds(ctx, []string{"pool-test-02"}),
		"remove outbound failed; core log:\n%s", fixture.stderr.tail())
	liveTags, err = core.ListOutbounds(ctx)
	require.NoError(t, err)
	assert.NotContains(t, liveTags, "pool-test-02")

	// A stale snapshot still lists the removed tag; without reconciliation the
	// pick targets it and the core has no handler for it.
	engine.Update(&model.Selection{Nodes: []model.SelectedNode{
		{Tag: "pool-test-02", Key: "engine-e2e-key-02", RTTMs: 20},
	}}, nil, nil)
	removed := e2eAcquire(t, fixture, ctx, engine, "engine-e2e-session-4")
	require.Equal(t, "pool-test-02", removed.OutboundTag,
		"the core accepts an override to a missing outbound")

	status, header, body, requestErr := fixture.e2eRequest(removed)
	if requestErr == nil {
		assert.NotEqual(t, http.StatusOK, status,
			"a missing target must not produce a success (body %q)", body)
	}
	assert.NotContains(t, header, "exit-01")
	assert.NotContains(t, header, "exit-02")
	assert.NotContains(t, body, "exit-01")
	assert.NotContains(t, body, "exit-02")

	// Reconciliation drops the missing tag; with the slot released the ring is
	// empty, so the next pick is the typed empty-pool state — never a shared
	// fallback.
	engine.Release(removed)
	engine.Reconcile(liveTags)
	assert.Empty(t, engine.snapshot.Load().Candidates,
		"reconcile dropped the outbound the core no longer lists")
	_, err = engine.Acquire(ctx, "engine-e2e-session-5")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrPoolEmpty, "unexpected error: %v", err)
}

func e2eAcquire(t *testing.T, fixture *e2eFixture, ctx context.Context, engine *Engine, sessionID string) *Slot {
	t.Helper()
	slot, err := engine.Acquire(ctx, sessionID)
	require.NoErrorf(t, err, "acquire %s failed; core log:\n%s", sessionID, fixture.stderr.tail())
	require.NotNil(t, slot)
	return slot
}

func e2eAssertExit(t *testing.T, fixture *e2eFixture, slot *Slot, wantExit, wantTag string) {
	t.Helper()
	status, header, body, err := fixture.e2eRequest(slot)
	require.NoErrorf(t, err, "request via slot %d (%s) failed; core log:\n%s",
		slot.Index, wantTag, fixture.stderr.tail())
	require.Equal(t, http.StatusOK, status, "body: %q; core log:\n%s", body, fixture.stderr.tail())
	assert.Equal(t, wantExit, header, "the exit header identifies the pinned target %s", wantTag)
	assert.Equal(t, wantExit, body)
}

// TestSocks5AssociateE2E proves the mixed listener carries SOCKS5 UDP
// ASSOCIATE traffic through the rotation engine and the pinned core's UDP
// inbound to the selected exit.
func TestSocks5AssociateE2E(t *testing.T) {
	fixture := e2eNewFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	core := HotapplyCore{Client: fixture.client}
	liveTags, err := core.ListOutbounds(ctx)
	require.NoErrorf(t, err, "list outbounds failed; core log:\n%s", fixture.stderr.tail())
	require.Subset(t, liveTags, []string{"pool-udp-01", "pool-udp-02"})

	engine, err := New(EngineConfig{
		Slots:          2,
		AcquireTimeout: 300 * time.Millisecond,
		BalancerPrefix: "rot_",
		SecretFile:     fixture.secretPath,
	}, EngineDeps{Core: core})
	require.NoError(t, err)
	engine.Update(&model.Selection{Nodes: []model.SelectedNode{
		{Tag: "pool-udp-01", Key: "socks5-udp-e2e-key-01", RTTMs: 10},
		{Tag: "pool-udp-02", Key: "socks5-udp-e2e-key-02", RTTMs: 20},
	}}, nil, liveTags)

	srv := NewServer(engine, config.RotateConfig{IdleTimeout: config.Duration{Duration: 30 * time.Second}}, nil, ServerOptions{})
	srv.internalUDPPort = fixture.udpPort
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	serveDone := make(chan error, 1)
	go func() { serveDone <- srv.Serve(ctx, ctx, listener) }()

	control, relayAddr := e2eSocks5Associate(t, ctx, listener.Addr().String())
	defer control.Close()

	reply := e2eSocks5UDPExchange(t, relayAddr, fixture.echoAddr, []byte("ping-one"))
	assert.Contains(t, reply, "exit=127.0.0.2", "the datagram must leave through the pinned exit")
	require.Len(t, engine.LiveSlots(), 1)
	assert.Equal(t, "pool-udp-01", engine.LiveSlots()[0].Tag)

	_ = control.Close()
	require.Eventually(t, func() bool { return len(engine.LiveSlots()) == 0 }, 5*time.Second, 20*time.Millisecond)

	control2, relayAddr2 := e2eSocks5Associate(t, ctx, listener.Addr().String())
	defer control2.Close()
	reply2 := e2eSocks5UDPExchange(t, relayAddr2, fixture.echoAddr, []byte("ping-two"))
	assert.Contains(t, reply2, "exit=127.0.0.3", "the next association must use the other exit")
	require.Len(t, engine.LiveSlots(), 1)
	assert.Equal(t, "pool-udp-02", engine.LiveSlots()[0].Tag)
	_ = control2.Close()
	_ = listener.Close()
}

func e2eSocks5Associate(t *testing.T, ctx context.Context, addr string) (net.Conn, *net.UDPAddr) {
	t.Helper()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	require.NoError(t, err)
	_, err = conn.Write([]byte{0x05, 0x01, 0x00})
	require.NoError(t, err)
	method := make([]byte, 2)
	_, err = io.ReadFull(conn, method)
	require.NoError(t, err)
	require.Equal(t, []byte{0x05, 0x00}, method)
	_, err = conn.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	require.NoError(t, err)
	reply := make([]byte, 4)
	_, err = io.ReadFull(conn, reply)
	require.NoError(t, err)
	require.Equal(t, byte(0x05), reply[0])
	require.Equal(t, byte(0x00), reply[1], "associate reply code")
	require.Equal(t, byte(0x01), reply[3])
	addrBuf := make([]byte, 4+2)
	_, err = io.ReadFull(conn, addrBuf)
	require.NoError(t, err)
	port := int(binary.BigEndian.Uint16(addrBuf[4:6]))
	return conn, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
}

func e2eSocks5UDPExchange(t *testing.T, relay, target *net.UDPAddr, payload []byte) string {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	defer conn.Close()
	packet := make([]byte, 0, 6+4+len(payload))
	packet = append(packet, 0x00, 0x00, 0x00, 0x01)
	packet = append(packet, target.IP.To4()...)
	packet = append(packet, byte(target.Port>>8), byte(target.Port))
	packet = append(packet, payload...)
	_, err = conn.WriteToUDP(packet, relay)
	require.NoError(t, err)
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(10*time.Second)))
	buf := make([]byte, 4096)
	n, _, err := conn.ReadFromUDP(buf)
	require.NoError(t, err)
	// strip SOCKS5 UDP header (IPv4)
	if n < 10 {
		return string(buf[:n])
	}
	return string(buf[10:n])
}
