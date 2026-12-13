package quic

import (
	"bytes"
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDatagramQueueBurstThenSteady pins the queue mechanics behind §15.8.6:
// both ceilings stay exact through a full burst, a consumed prefix is compacted
// without losing FIFO order, and the backing array does not grow once the
// queue is drained and reused one datagram at a time.
func TestDatagramQueueBurstThenSteady(t *testing.T) {
	ctx := context.Background()

	t.Run("byte ceiling", func(t *testing.T) {
		queue := newDatagramQueue()
		accepted := 0
		for i := range 4 * queueMaxDatagrams {
			if queue.push(bytes.Repeat([]byte{byte(i)}, 1200)) {
				accepted++
			}
		}
		assert.Equal(t, queueMaxBytes/1200, accepted, "the byte ceiling is exact")
		assert.Equal(t, accepted*1200, queue.bytes, "byte accounting matches every accepted datagram")

		for i := range accepted {
			payload, ok := queue.pop(ctx)
			require.True(t, ok)
			assert.Equal(t, bytes.Repeat([]byte{byte(i)}, 1200), payload, "FIFO order survives compaction")
		}
		assert.Zero(t, queue.bytes, "draining returns the accounting to zero")

		canceled, cancel := context.WithCancel(ctx)
		cancel()
		_, ok := queue.pop(canceled)
		assert.False(t, ok, "an empty queue reports the canceled context")
	})

	t.Run("count ceiling", func(t *testing.T) {
		queue := newDatagramQueue()
		accepted := 0
		for i := range 4 * queueMaxDatagrams {
			if queue.push([]byte{byte(i)}) {
				accepted++
			}
		}
		assert.Equal(t, queueMaxDatagrams, accepted, "the count ceiling is exact")
		assert.Equal(t, queueMaxDatagrams, queue.bytes, "byte accounting matches the accepted datagrams")
	})

	t.Run("steady state keeps capacity", func(t *testing.T) {
		queue := newDatagramQueue()
		payload := make([]byte, 1200)
		for range 4 * queueMaxDatagrams {
			require.True(t, queue.push(payload))
			_, ok := queue.pop(ctx)
			require.True(t, ok)
		}
		assert.LessOrEqual(t, cap(queue.items), 2*queueMaxDatagrams,
			"a one-datagram steady state must not grow the backing array")
		assert.Zero(t, queue.head, "a drained queue always resets to the front")
	})
}
