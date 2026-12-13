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
// without losing FIFO order, the drained backing array is retained, and the
// steady push/pop cycle allocates nothing.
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

	t.Run("steady state is allocation-free", func(t *testing.T) {
		queue := newDatagramQueue()
		// 256 × 512 B stays under the 256 KiB byte ceiling, so the burst
		// reaches the count ceiling and sizes the slot array to its maximum.
		payload := make([]byte, 512)
		// Reach the steady state by learning the peak size once: a full burst
		// sizes the backing array, and the drain resets the head without
		// releasing the array.
		for range queueMaxDatagrams {
			require.True(t, queue.push(payload))
		}
		for range queueMaxDatagrams {
			_, ok := queue.pop(ctx)
			require.True(t, ok)
		}
		require.Zero(t, queue.head, "a drained queue always resets to the front")
		require.Zero(t, queue.bytes)

		// Pin the defect this change fixes: the pre-PR pop resliced items[1:],
		// so every drained burst left the queue with zero spare capacity and
		// the next push reallocated (24 B and one allocation per datagram).
		// The previous capacity bound (cap <= 2*queueMaxDatagrams) could not
		// catch that: a one-element queue resliced to capacity zero and
		// re-appended one element, which satisfies the bound on every
		// iteration while allocating on every push. Allocations over a steady
		// push/pop cycle are the invariant that actually separates the two
		// implementations. Eight pairs per measured run keep the average well
		// clear of AllocsPerRun's integer truncation and of the runtime's
		// batched allocation statistics, so a real allocation can never be
		// rounded down to the zero verdict this assertion exists to produce.
		allocs := testing.AllocsPerRun(1000, func() {
			for range 8 {
				if !queue.push(payload) {
					t.Fatalf("push rejected a drained queue: live=%d", len(queue.items)-queue.head)
				}
				if _, ok := queue.pop(ctx); !ok {
					t.Fatal("pop returned no datagram")
				}
			}
		})
		assert.Zero(t, allocs, "a steady push/pop cycle must not allocate")
		assert.GreaterOrEqual(t, cap(queue.items), queueMaxDatagrams,
			"a drained burst must retain its backing array, not release it slot by slot")
	})

	t.Run("count ceiling counts live entries", func(t *testing.T) {
		queue := newDatagramQueue()
		payload := []byte{0x01}
		for range queueMaxDatagrams {
			require.True(t, queue.push(payload), "the initial fill must reach the ceiling")
		}

		// Consume half: the head reaches len(items)/2, so the queue compacts
		// the consumed prefix away instead of leaving it behind.
		for range queueMaxDatagrams / 2 {
			_, ok := queue.pop(ctx)
			require.True(t, ok)
		}
		require.Equal(t, queueMaxDatagrams/2, len(queue.items)-queue.head,
			"half the ceiling must remain live")

		// Refill to the ceiling: every push must be accepted, because the
		// live count is below the ceiling even though the array was consumed.
		for i := range queueMaxDatagrams / 2 {
			require.Truef(t, queue.push(payload), "refill push %d of %d was rejected",
				i+1, queueMaxDatagrams/2)
		}
		require.Equal(t, queueMaxDatagrams, len(queue.items)-queue.head,
			"the live count returns to exactly the ceiling")
		require.Equal(t, queueMaxDatagrams, queue.bytes, "byte accounting stays exact")

		// Rotate one datagram with a non-zero head. The array then has the
		// ceiling's length but one dead slot, so a check against len(items)
		// would reject a push the live count still allows. The half-point
		// compaction above resets the head before the refill, which is why a
		// refill alone cannot tell array length from live entries.
		_, ok := queue.pop(ctx)
		require.True(t, ok)
		require.Positive(t, queue.head, "the head must sit past a dead slot")
		require.GreaterOrEqual(t, len(queue.items), queueMaxDatagrams,
			"the array must still be at the ceiling's length")
		require.True(t, queue.push(payload),
			"the ceiling must count live entries, not the array length")
		assert.Equal(t, queueMaxDatagrams, len(queue.items)-queue.head,
			"the live count is exactly the ceiling after the rotation")
		assert.Equal(t, queueMaxDatagrams, queue.bytes, "byte accounting stays exact")
	})
}
