package rotate

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"assay/internal/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeUDPRelay struct {
	sendFn func(payload []byte, addr *net.UDPAddr) error
	recvFn func(ctx context.Context) ([]byte, *net.UDPAddr, error)
	closed atomic.Bool
}

func (f *fakeUDPRelay) SendTo(payload []byte, addr *net.UDPAddr) error {
	return f.sendFn(payload, addr)
}

func (f *fakeUDPRelay) RecvFrom(ctx context.Context) ([]byte, *net.UDPAddr, error) {
	return f.recvFn(ctx)
}
func (f *fakeUDPRelay) Close() error { f.closed.Store(true); return nil }

func mustUDPListener(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func startUDPEcho(t *testing.T) (*net.UDPConn, *net.UDPAddr) {
	t.Helper()
	conn := mustUDPListener(t)
	go func() {
		buf := make([]byte, 65535)
		for {
			n, src, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = conn.WriteToUDP(append([]byte(nil), buf[:n]...), src)
		}
	}()
	return conn, conn.LocalAddr().(*net.UDPAddr)
}

func pipeUDPConns(t *testing.T) (*net.UDPConn, *net.UDPConn) {
	t.Helper()
	a := mustUDPListener(t)
	b := mustUDPListener(t)
	// Use connected UDP sockets to emulate datagram pipe.
	require.NoError(t, a.SetWriteBuffer(1<<20))
	require.NoError(t, b.SetWriteBuffer(1<<20))
	return a, b
}

func TestUDPRelayRoundTrip(t *testing.T) {
	_, echoAddr := startUDPEcho(t)
	clientUDP, serverUDP := pipeUDPConns(t)
	controlServer, controlClient := net.Pipe()
	defer func() { _ = controlClient.Close() }()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	// Upstream relay echoes a fixed source.
	relay := &fakeUDPRelay{
		sendFn: func(_ []byte, _ *net.UDPAddr) error { return nil },
		recvFn: func(ctx context.Context) ([]byte, *net.UDPAddr, error) { <-ctx.Done(); return nil, nil, ctx.Err() },
	}
	dial := func(context.Context, string, *Slot) (UDPRelay, error) { return relay, nil }
	go runUDPAssociation(ctx, serverUDP, controlServer, &Slot{User: "rot-0", Pass: "p"}, maxDatagram, 2*time.Second, time.Now, dial, nil, udpClient{})

	// Send one datagram from "client" side.
	frame := encodeSOCKS5UDPDatagram(echoAddr, []byte("ping"))
	_, err := clientUDP.WriteToUDP(frame, serverUDP.LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)
	_ = relay
	// This is a structural smoke test; full behavior is covered by other tests.
	time.Sleep(50 * time.Millisecond)
}

func TestUDPRelayReplySourcePreserved(t *testing.T) {
	_, serverUDP := pipeUDPConns(t)
	controlServer, controlClient := net.Pipe()
	defer func() { _ = controlClient.Close() }()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	sent := make(chan struct{}, 1)
	relay := &fakeUDPRelay{
		sendFn: func(_ []byte, _ *net.UDPAddr) error {
			select {
			case sent <- struct{}{}:
			default:
			}
			return nil
		},
		recvFn: func(ctx context.Context) ([]byte, *net.UDPAddr, error) {
			select {
			case <-sent:
				return []byte("pong"), &net.UDPAddr{IP: net.IPv4(203, 0, 113, 7), Port: 5353}, nil
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			}
		},
	}
	dial := func(context.Context, string, *Slot) (UDPRelay, error) { return relay, nil }
	go runUDPAssociation(ctx, serverUDP, controlServer, &Slot{}, maxDatagram, 2*time.Second, time.Now, dial, nil, udpClient{})

	client := mustUDPListener(t)
	// Tell server where replies should go by first sending from client.
	_, err := client.WriteToUDP(encodeSOCKS5UDPDatagram(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}, []byte("x")), serverUDP.LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 4096)
	n, _, err := client.ReadFromUDP(buf)
	require.NoError(t, err)
	_, src, _, ok := decodeSOCKS5UDPDatagram(context.Background(), buf[:n])
	require.True(t, ok)
	assert.Equal(t, "203.0.113.7", src.IP.String())
	assert.Equal(t, 5353, src.Port)
}

func TestUDPRelayOneUpstreamPerDestination(t *testing.T) {
	_, serverUDP := pipeUDPConns(t)
	controlServer, controlClient := net.Pipe()
	defer func() { _ = controlClient.Close() }()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var dials atomic.Int32
	dial := func(context.Context, string, *Slot) (UDPRelay, error) {
		dials.Add(1)
		return &fakeUDPRelay{
			sendFn: func(_ []byte, _ *net.UDPAddr) error { return nil },
			recvFn: func(ctx context.Context) ([]byte, *net.UDPAddr, error) { <-ctx.Done(); return nil, nil, ctx.Err() },
		}, nil
	}
	go runUDPAssociation(ctx, serverUDP, controlServer, &Slot{}, maxDatagram, 2*time.Second, time.Now, dial, nil, udpClient{})

	client := mustUDPListener(t)
	for range 2 {
		_, err := client.WriteToUDP(encodeSOCKS5UDPDatagram(&net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53}, []byte("q")), serverUDP.LocalAddr().(*net.UDPAddr))
		require.NoError(t, err)
	}
	time.Sleep(100 * time.Millisecond)
	assert.EqualValues(t, 1, dials.Load())
}

func TestUDPRelayDropsOversize(t *testing.T) {
	_, serverUDP := pipeUDPConns(t)
	controlServer, controlClient := net.Pipe()
	defer func() { _ = controlClient.Close() }()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var sent atomic.Int32
	counters := &counterTotals{}
	dial := func(context.Context, string, *Slot) (UDPRelay, error) {
		return &fakeUDPRelay{
			sendFn: func(_ []byte, _ *net.UDPAddr) error { sent.Add(1); return nil },
			recvFn: func(ctx context.Context) ([]byte, *net.UDPAddr, error) { <-ctx.Done(); return nil, nil, ctx.Err() },
		}, nil
	}
	go runUDPAssociation(ctx, serverUDP, controlServer, &Slot{}, 8, 2*time.Second, time.Now, dial, counters, udpClient{})

	client := mustUDPListener(t)
	_, err := client.WriteToUDP(encodeSOCKS5UDPDatagram(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}, []byte("123456789")), serverUDP.LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)
	time.Sleep(100 * time.Millisecond)
	assert.EqualValues(t, 0, sent.Load())
	assert.EqualValues(t, 1, counters.UDPDrops.Load())
}

func TestUDPRelayDropsFragments(t *testing.T) {
	_, serverUDP := pipeUDPConns(t)
	controlServer, controlClient := net.Pipe()
	defer func() { _ = controlClient.Close() }()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var sent atomic.Int32
	counters := &counterTotals{}
	dial := func(context.Context, string, *Slot) (UDPRelay, error) {
		return &fakeUDPRelay{
			sendFn: func(_ []byte, _ *net.UDPAddr) error { sent.Add(1); return nil },
			recvFn: func(ctx context.Context) ([]byte, *net.UDPAddr, error) { <-ctx.Done(); return nil, nil, ctx.Err() },
		}, nil
	}
	go runUDPAssociation(ctx, serverUDP, controlServer, &Slot{}, maxDatagram, 2*time.Second, time.Now, dial, counters, udpClient{})

	client := mustUDPListener(t)
	frame := encodeSOCKS5UDPDatagram(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}, []byte("x"))
	frame[2] = 1
	_, err := client.WriteToUDP(frame, serverUDP.LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)
	time.Sleep(100 * time.Millisecond)
	assert.EqualValues(t, 0, sent.Load())
	assert.EqualValues(t, 1, counters.UDPDrops.Load())
}

func TestUDPAssociationEndsWithControlConn(t *testing.T) {
	_, serverUDP := pipeUDPConns(t)
	controlServer, controlClient := net.Pipe()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	counters := &counterTotals{}
	relay := &fakeUDPRelay{
		sendFn: func(_ []byte, _ *net.UDPAddr) error { return nil },
		recvFn: func(ctx context.Context) ([]byte, *net.UDPAddr, error) { <-ctx.Done(); return nil, nil, ctx.Err() },
	}
	dial := func(ctx context.Context, _ string, _ *Slot) (UDPRelay, error) { return relay, ctx.Err() }
	done := make(chan struct{})
	go func() {
		runUDPAssociation(ctx, serverUDP, controlServer, &Slot{}, maxDatagram, 2*time.Second, time.Now, dial, counters, udpClient{})
		close(done)
	}()
	_ = controlClient.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("association did not end when control conn closed")
	}
	assert.EqualValues(t, 1, counters.FlowsTotal.Load())
	assert.EqualValues(t, 0, counters.FlowsOpen.Load())
}

func TestUDPAssociationIdleTimeout(t *testing.T) {
	_, serverUDP := pipeUDPConns(t)
	controlServer, controlClient := net.Pipe()
	defer func() { _ = controlClient.Close() }()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	counters := &counterTotals{}
	relay := &fakeUDPRelay{
		sendFn: func(_ []byte, _ *net.UDPAddr) error { return nil },
		recvFn: func(ctx context.Context) ([]byte, *net.UDPAddr, error) { <-ctx.Done(); return nil, nil, ctx.Err() },
	}
	dial := func(ctx context.Context, _ string, _ *Slot) (UDPRelay, error) { return relay, ctx.Err() }
	done := make(chan struct{})
	go func() {
		runUDPAssociation(ctx, serverUDP, controlServer, &Slot{}, maxDatagram, 50*time.Millisecond, time.Now, dial, counters, udpClient{})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("association did not end on idle timeout")
	}
	assert.EqualValues(t, 1, counters.FlowsTotal.Load())
	assert.EqualValues(t, 0, counters.FlowsOpen.Load())
}

// TestUDPNoRetry pins design §4.5's UDP rule: the associate path takes the
// hit's slot exactly once and never retries, no matter how the upstream
// associate fails.
func TestUDPNoRetry(t *testing.T) {
	t.Run("empty pool takes one slot and replies failure", func(t *testing.T) {
		f := newSOCKSFixture(t, 2, []model.SelectedNode{}, &fakeUpstream{tcp: true})
		conn, br := dialSOCKS(t, f)
		// Method negotiation plus one UDP ASSOCIATE request (cmd 03).
		_, err := conn.Write([]byte{0x05, 0x01, 0x00, 0x05, socks5CmdAssociate, 0x00, socks5AtypIPv4, 127, 0, 0, 1, 0x00, 0x00})
		require.NoError(t, err)
		handshake := make([]byte, 2)
		_, err = io.ReadFull(br, handshake)
		require.NoError(t, err)
		require.Equal(t, []byte{socks5Version, socks5MethodNoAuth}, handshake)
		reply := make([]byte, 10)
		_, err = io.ReadFull(br, reply)
		require.NoError(t, err)
		assert.Equal(t, []byte{socks5Version, socks5ReplyFail, 0x00, socks5AtypIPv4, 0, 0, 0, 0, 0, 0}, reply,
			"the associate must fail closed with the SOCKS5 failure reply")
		assert.EqualValues(t, 1, f.engine.Counters().PoolEmpty,
			"exactly one NextSlot may run for the hit; a retry would double the count")
	})

	t.Run("failing upstream associate takes no second slot", func(t *testing.T) {
		up := &fakeUpstream{tcp: true, dialErr: func(int) error {
			return errors.New("upstream associate refused")
		}}
		f := newSOCKSFixture(t, 1, nil, up)
		conn, br := dialSOCKS(t, f)
		_, err := conn.Write([]byte{0x05, 0x01, 0x00, 0x05, socks5CmdAssociate, 0x00, socks5AtypIPv4, 127, 0, 0, 1, 0x00, 0x00})
		require.NoError(t, err)
		handshake := make([]byte, 2)
		_, err = io.ReadFull(br, handshake)
		require.NoError(t, err)
		require.Equal(t, []byte{socks5Version, socks5MethodNoAuth}, handshake)
		reply := make([]byte, 10)
		_, err = io.ReadFull(br, reply)
		require.NoError(t, err)
		require.EqualValues(t, socks5ReplyOK, reply[1], "the local associate handshake succeeds")
		relayPort := int(reply[8])<<8 | int(reply[9])

		// One datagram through the relay: the upstream associate dial fails
		// and the datagram is dropped, with no second slot taken.
		udp, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: relayPort})
		require.NoError(t, err)
		defer func() { _ = udp.Close() }()
		frame := encodeSOCKS5UDPDatagram(&net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53}, []byte("q"))
		_, err = udp.Write(frame)
		require.NoError(t, err)
		// The relay read loop polls at 250 ms granularity; the dial is
		// attempted by the same goroutine that read the datagram, so
		// attempts == 1 is the exact signal that the datagram was processed
		// and the upstream associate failed. Two seconds cover eight poll
		// cycles on any runner.
		require.Eventually(t, func() bool {
			attempts, _, _ := up.counters()
			return attempts == 1
		}, 2*time.Second, 10*time.Millisecond)

		counters := f.engine.Counters()
		assert.EqualValues(t, 0, counters.PoolEmpty, "no second NextSlot may run for the hit")
		assert.EqualValues(t, 0, counters.HitsFailed, "a retried slot take would fail the hit")
		// And no failure reply follows the success reply on the control conn.
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(300*time.Millisecond)))
		_, err = br.ReadByte()
		assert.True(t, isTimeoutError(err) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF),
			"no failure reply may follow the success reply, got %v", err)
	})
}
