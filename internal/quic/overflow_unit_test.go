package quic

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// scriptedDatagramIO replays a fixed list of wire datagrams to readClient and
// then holds the read open until the context ends, like an idle client.
type scriptedDatagramIO struct {
	frames [][]byte
	next   int
}

func (s *scriptedDatagramIO) SendDatagram([]byte) error { return nil }

func (s *scriptedDatagramIO) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	if s.next < len(s.frames) {
		frame := s.frames[s.next]
		s.next++
		return frame, nil
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

func (s *scriptedDatagramIO) Close() error { return nil }

// TestReadClientQueueOverflowDropsNewest pins the count-driven half of
// §15.8.6 at the reader seam, with no transport and no consumer: readClient
// itself fills the queue, so the overflow is deterministic on every
// GOMAXPROCS and the drop is decided by the count alone. The queue is never
// popped, exactly like a flow whose association is blocked.
func TestReadClientQueueOverflowDropsNewest(t *testing.T) {
	const (
		// 1000 B per datagram: the 257th push would hold 257 000 B, which
		// leaves 5 144 B of headroom under queueMaxBytes (262 144 B), so the
		// byte ceiling cannot bind and the count ceiling is what this test
		// measures. At 1024 B the 257th push would reach 263 168 B, i.e. the
		// byte ceiling would reject on the same push the count ceiling does
		// and the case would no longer isolate the count predicate.
		payloadLen = 1000
		frames     = queueMaxDatagrams + 2
	)

	media := &scriptedDatagramIO{frames: make([][]byte, 0, frames)}
	for i := range frames {
		media.frames = append(media.frames,
			encodeDatagramPayload(nil, bytes.Repeat([]byte{byte(i)}, payloadLen)))
	}
	stats := &serverCounters{}
	runner := newFlowRunner(flowRunnerConfig{
		Client:     media,
		MaxPayload: payloadLen,
		Stats:      stats,
	})
	queue := newDatagramQueue()
	reasons := make(chan string, 1)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		runner.readClient(ctx, queue, reasons)
	}()

	require.Eventually(t, func() bool { return stats.droppedQueue.Load() == 2 },
		time.Second, time.Millisecond,
		"the two datagrams past the count ceiling must be dropped and counted")

	// The reader must still be waiting on the client, not blocked in push.
	select {
	case <-done:
		t.Fatal("readClient returned while its context was live")
	case <-time.After(50 * time.Millisecond):
	}

	assert.Zero(t, stats.datagramsIn.Load(), "a dropped datagram is never counted as relayed")
	queue.mu.Lock()
	live, held := len(queue.items)-queue.head, queue.bytes
	queue.mu.Unlock()
	assert.Equal(t, queueMaxDatagrams, live, "the queue holds exactly the count ceiling")
	assert.Equal(t, queueMaxDatagrams*payloadLen, held,
		"the byte accounting misses only the dropped units")

	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("readClient must return once its context is cancelled")
	}
}

// TestReadClientQueueByteCeilingDrops pins the byte half of §15.8.6 at the
// reader seam, with no transport and no consumer: 1200-byte payloads reach
// readClient through the scripted media, so the byte ceiling binds before the
// count ceiling — 218 datagrams hold 261 600 B and the 219th would reach
// 262 800 B, above the 262 144 B ceiling. The rejection is therefore a byte
// verdict taken through the real readClient and its real accounting, which is
// the coverage a native-datagram burst can no longer guarantee.
func TestReadClientQueueByteCeilingDrops(t *testing.T) {
	const (
		payloadLen = 1200
		frames     = queueMaxBytes/payloadLen + 1 // 218 fit; the 219th crosses the ceiling
	)

	media := &scriptedDatagramIO{frames: make([][]byte, 0, frames)}
	for i := range frames {
		media.frames = append(media.frames,
			encodeDatagramPayload(nil, bytes.Repeat([]byte{byte(i)}, payloadLen)))
	}
	stats := &serverCounters{}
	runner := newFlowRunner(flowRunnerConfig{
		Client:     media,
		MaxPayload: payloadLen,
		Stats:      stats,
	})
	queue := newDatagramQueue()
	reasons := make(chan string, 1)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		runner.readClient(ctx, queue, reasons)
	}()

	require.Eventually(t, func() bool { return stats.droppedQueue.Load() == 1 },
		time.Second, time.Millisecond,
		"the datagram past the byte ceiling must be dropped and counted")

	// The reader must still be waiting on the client, not blocked in push.
	select {
	case <-done:
		t.Fatal("readClient returned while its context was live")
	case <-time.After(50 * time.Millisecond):
	}

	assert.Zero(t, stats.datagramsIn.Load(), "a dropped datagram is never counted as relayed")
	queue.mu.Lock()
	live, held := len(queue.items)-queue.head, queue.bytes
	queue.mu.Unlock()
	assert.Equal(t, queueMaxBytes/payloadLen, live, "the byte ceiling holds exactly 218 datagrams")
	assert.Equal(t, (queueMaxBytes/payloadLen)*payloadLen, held,
		"the byte accounting matches the 218 held datagrams")

	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("readClient must return once its context is cancelled")
	}
}

// TestDatagramQueueByteCeilingRejects pins the byte half of §15.8.6 at its
// exact border: the queue holds all 256 KiB in 219 datagrams — below the 256
// count ceiling — and a datagram that would push the total one byte past the
// byte ceiling is rejected, so the count ceiling cannot be the explanation.
// The exact fit is accepted and one pop reopens exactly the freed room, so an
// off-by-one in either direction dies here too.
func TestDatagramQueueByteCeilingRejects(t *testing.T) {
	queue := newDatagramQueue()
	full := bytes.Repeat([]byte{0x01}, 1200)

	// 218 × 1200 B = 261 600 B; one 544 B datagram reaches 262 144 B exactly.
	for range queueMaxBytes / 1200 {
		require.True(t, queue.push(full), "the fill stays under the byte ceiling")
	}
	exact := queueMaxBytes - queue.bytes
	require.Positive(t, exact)
	require.True(t, queue.push(bytes.Repeat([]byte{0x02}, exact)),
		"a datagram that fits exactly is accepted")
	require.Equal(t, queueMaxBytes, queue.bytes, "the queue is exactly at the byte ceiling")

	live := len(queue.items) - queue.head
	require.Less(t, live, queueMaxDatagrams, "the count ceiling is not the bind here")
	require.False(t, queue.push([]byte{0x03}),
		"one byte past the byte ceiling must be rejected")
	assert.Equal(t, queueMaxBytes, queue.bytes, "a rejected push never charges the accounting")

	payload, ok := queue.pop(context.Background())
	require.True(t, ok)
	require.Len(t, payload, 1200)
	require.True(t, queue.push([]byte{0x04}), "one pop reopens room for the next datagram")
	assert.Equal(t, queueMaxBytes-1200+1, queue.bytes, "the accounting follows the pop and push")
}
