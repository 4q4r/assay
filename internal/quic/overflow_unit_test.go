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
		// 256 KiB / 256 = 1024 B per datagram is the largest payload that
		// keeps the byte ceiling from binding first, so this case isolates
		// the count ceiling.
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
