package probe

// Port-aware batch formation (owner ruling 2026-11-30, item 3: ports are
// allocated for the real batch size, designed for throughput).
//
// Pinned here:
//   - effectiveBatchSize splits the configured band evenly across the
//     concurrent workers so no single chunk monopolises the band, rounding
//     down to whole probe rounds (BatchConcurrency) so ports are not held
//     idle waiting for a partial final round.
//   - When the configured batch_size already fits inside each worker's share,
//     it is untouched.
//   - When threads exceed the band, chunks drop to 1 node and share the band
//     through the ledger's wait queue instead of failing.
//   - One bounded formation line is emitted per wave; port waits emit one
//     bounded summary line only when at least one batch actually waited.

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"assay/internal/checker"
	"assay/internal/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEffectiveBatchSize(t *testing.T) {
	tests := []struct {
		name      string
		band      int
		threads   int
		batchConc int
		config    int
		wantEff   int
		wantClamp bool
	}{
		{
			name:      "production defaults: 500 ports / 20 threads / width 10 → 20 per chunk (2 full rounds)",
			band:      500,
			threads:   20,
			batchConc: 10,
			config:    1000,
			wantEff:   20,
			wantClamp: true,
		},
		{
			name:      "production band with batch_concurrency 5 → 25 per chunk (5 full rounds)",
			band:      500,
			threads:   20,
			batchConc: 5,
			config:    1000,
			wantEff:   25,
			wantClamp: true,
		},
		{
			name:      "production band with batch_concurrency 2 → 24 per chunk (12 full rounds)",
			band:      500,
			threads:   20,
			batchConc: 2,
			config:    1000,
			wantEff:   24,
			wantClamp: true,
		},
		{
			name:      "widened 1000-port band / 20 threads / width 10 → 50 per chunk",
			band:      1000,
			threads:   20,
			batchConc: 10,
			config:    1000,
			wantEff:   50,
			wantClamp: true,
		},
		{
			name:      "single worker takes the whole band (never larger than band)",
			band:      500,
			threads:   1,
			batchConc: 10,
			config:    1000,
			wantEff:   500,
			wantClamp: true,
		},
		{
			name:      "configured batch_size already fits each worker's share → untouched",
			band:      500,
			threads:   20,
			batchConc: 10,
			config:    15,
			wantEff:   15,
			wantClamp: false,
		},
		{
			name:      "share smaller than batch_concurrency → uses exact share (no zero round-down)",
			band:      100,
			threads:   20,
			batchConc: 10,
			config:    1000,
			wantEff:   5,
			wantClamp: true,
		},
		{
			name:      "threads exceed band → floor at 1 node per chunk (workers share via ledger wait)",
			band:      5,
			threads:   20,
			batchConc: 10,
			config:    1000,
			wantEff:   1,
			wantClamp: true,
		},
		{
			name:      "zero threads and zero batch_concurrency fall back to defaults (12 and 10)",
			band:      500,
			threads:   0,
			batchConc: 0,
			config:    1000,
			wantEff:   40, // 500 / 12 = 41 → rounded down to multiple of 10 = 40
			wantClamp: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := Options{
				Threads:          tt.threads,
				BatchConcurrency: tt.batchConc,
				portBandSize:     func() int { return tt.band },
			}
			eff, band, _, clamped := effectiveBatchSize(opts, tt.config)
			assert.Equal(t, tt.band, band)
			assert.Equal(t, tt.wantEff, eff)
			assert.Equal(t, tt.wantClamp, clamped)
			assert.LessOrEqual(t, eff, tt.band, "a chunk is never larger than the band")
			assert.GreaterOrEqual(t, eff, 1, "a chunk always holds at least one node")
		})
	}
}

func TestPortWaitLineOmitsZeroWaitsAndFormatsDelta(t *testing.T) {
	before := checker.PortWaitStats{Waits: 3, Waited: 2 * time.Second, Longest: 900 * time.Millisecond}
	assert.Empty(t, portWaitLine(before, before), "no wait in this wave → no noisy line")

	after := checker.PortWaitStats{Waits: 5, Waited: 2350 * time.Millisecond, Longest: 900 * time.Millisecond}
	line := portWaitLine(before, after)
	assert.Equal(t, "probe port waits: 2 batches waited for instance ports (total 350ms, longest 350ms)", line,
		"longest is bounded by this wave's wait, never polluted by a larger earlier wave")

	afterLonger := checker.PortWaitStats{Waits: 4, Waited: 4 * time.Second, Longest: 1500 * time.Millisecond}
	assert.Equal(t, "probe port waits: 1 batches waited for instance ports (total 2s, longest 1.5s)",
		portWaitLine(before, afterLonger))
}

// TestPortAwareFormationSplitsAndLogsOneLine drives RunWithBatchFactory with a
// configured batch_size (1000) larger than the band (100 ports across 4
// workers → share 25 → 20 per chunk at width 10): every batch stays at or
// below 20, concurrent live chunks never exceed the band, zero halving lines,
// and every node is really probed.
func TestPortAwareFormationSplitsAndLogsOneLine(t *testing.T) {
	site := healthySite(t)
	socks := newSocksServer(t, site.Listener.Addr().String())

	var (
		mu        sync.Mutex
		bootSizes []int
		livePorts atomic.Int64
		peakPorts atomic.Int64
	)
	bf := func(_ context.Context, batch []*model.Node) (BatchSocksInstance, error) {
		mu.Lock()
		bootSizes = append(bootSizes, len(batch))
		mu.Unlock()
		cur := livePorts.Add(int64(len(batch)))
		for {
			prev := peakPorts.Load()
			if cur <= prev || peakPorts.CompareAndSwap(prev, cur) {
				break
			}
		}
		addrs := make([]string, len(batch))
		for i := range addrs {
			addrs[i] = socks.Addr()
		}
		return &countingBatchInstance{addrs: addrs, onClose: func() { livePorts.Add(-int64(len(batch))) }}, nil
	}

	nodes := halvingNodes(t, "form", 95)
	opts := baseOpts(site.URL, exitIPEcho(t, "9.9.9.9"))
	opts.Threads = 4
	opts.BatchSize = 1000
	opts.BatchConcurrency = 10
	opts.ExitProbe = falsePtr()
	opts.Attempts = 1
	opts.portBandSize = func() int { return 100 }
	var log syncBuffer
	opts.Progress = &log

	results, err := RunWithBatchFactory(context.Background(), nodes, nil, bf, opts, "")
	require.NoError(t, err)
	require.Len(t, results, 95)
	for _, r := range results {
		assert.True(t, r.Alive)
	}
	assert.ElementsMatch(t, []int{20, 20, 20, 20, 15}, bootSizes,
		"100 ports / 4 workers = 25 → rounded to width 10 = 20 per chunk (4×20 + 15)")
	assert.LessOrEqual(t, peakPorts.Load(), int64(100), "concurrent chunks never exceed the band")
	assert.Zero(t, livePorts.Load(), "every batch closed cleanly")
	assert.Contains(t, log.String(),
		"probe batch formation: 5 batches of up to 20 nodes (configured batch_size 1000 clamped to 100-port band across 4 workers)")
	assert.NotContains(t, log.String(), "adaptive halving")
	assert.NotContains(t, log.String(), "halving floor")
}

// TestPortAwareFormationThreadsExceedBandFloorsAtOne: when threads exceed the
// band size (6 workers, 3-port band), formation drops to 1 node per chunk so
// workers share the band cleanly instead of requesting impossible chunks.
func TestPortAwareFormationThreadsExceedBandFloorsAtOne(t *testing.T) {
	site := healthySite(t)
	socks := newSocksServer(t, site.Listener.Addr().String())
	portSem := make(chan struct{}, 3) // simulates a 3-port ledger with wait
	var peak atomic.Int64
	var live atomic.Int64
	var sizesMu sync.Mutex
	var sizes []int
	bf := func(ctx context.Context, batch []*model.Node) (BatchSocksInstance, error) {
		sizesMu.Lock()
		sizes = append(sizes, len(batch))
		sizesMu.Unlock()
		if len(batch) != 1 {
			return nil, fmt.Errorf("when threads > band, expected one node per chunk, got %d", len(batch))
		}
		select {
		case portSem <- struct{}{}:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		cur := live.Add(1)
		for {
			prev := peak.Load()
			if cur <= prev || peak.CompareAndSwap(prev, cur) {
				break
			}
		}
		return &countingBatchInstance{
			addrs: []string{socks.Addr()},
			onClose: func() {
				live.Add(-1)
				<-portSem
			},
		}, nil
	}

	nodes := halvingNodes(t, "tiny", 12)
	opts := baseOpts(site.URL, exitIPEcho(t, "9.9.9.9"))
	opts.Threads = 6
	opts.BatchSize = 1000
	opts.BatchConcurrency = 10
	opts.ExitProbe = falsePtr()
	opts.Attempts = 1
	opts.portBandSize = func() int { return 3 }
	var log syncBuffer
	opts.Progress = &log

	results, err := RunWithBatchFactory(context.Background(), nodes, nil, bf, opts, "")
	require.NoError(t, err)
	assert.Equal(t, []int{1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1}, sizes)
	require.Len(t, results, 12)
	for _, r := range results {
		assert.True(t, r.Alive)
	}
	assert.LessOrEqual(t, peak.Load(), int64(3))
	assert.Zero(t, live.Load())
	assert.Contains(t, log.String(),
		"probe batch formation: 12 batches of up to 1 nodes (configured batch_size 1000 clamped to 3-port band across 6 workers)")
}

type syncBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type countingBatchInstance struct {
	addrs   []string
	onClose func()
}

func (c *countingBatchInstance) Addr() string {
	if len(c.addrs) == 0 {
		return ""
	}
	return c.addrs[0]
}
func (c *countingBatchInstance) Addrs() []string { return c.addrs }
func (c *countingBatchInstance) Close() error {
	if c.onClose != nil {
		c.onClose()
	}
	return nil
}
