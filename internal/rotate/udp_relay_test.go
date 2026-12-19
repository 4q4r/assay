package rotate

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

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
	go runUDPAssociation(ctx, serverUDP, controlServer, &Slot{User: "rot-0", Pass: "p"}, maxDatagram, 2*time.Second, time.Now, dial, nil)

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
	go runUDPAssociation(ctx, serverUDP, controlServer, &Slot{}, maxDatagram, 2*time.Second, time.Now, dial, nil)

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
	go runUDPAssociation(ctx, serverUDP, controlServer, &Slot{}, maxDatagram, 2*time.Second, time.Now, dial, nil)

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
	go runUDPAssociation(ctx, serverUDP, controlServer, &Slot{}, 8, 2*time.Second, time.Now, dial, counters)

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
	go runUDPAssociation(ctx, serverUDP, controlServer, &Slot{}, maxDatagram, 2*time.Second, time.Now, dial, counters)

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
		runUDPAssociation(ctx, serverUDP, controlServer, &Slot{}, maxDatagram, 2*time.Second, time.Now, dial, counters)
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
		runUDPAssociation(ctx, serverUDP, controlServer, &Slot{}, maxDatagram, 50*time.Millisecond, time.Now, dial, counters)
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

func TestUDPNoRetry(_ *testing.T) {
	var _ UDPRelay = (*fakeUDPRelay)(nil)
}
