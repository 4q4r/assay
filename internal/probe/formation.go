package probe

// Port-aware batch formation (owner ruling 2026-11-30, item 3: ports are
// allocated for the real batch size, designed for throughput).
//
// Each batch instance opens ONE loopback SOCKS5 inbound port per node in the
// batch from the process's instance port band ([probe].instance_port_band,
// default 500 ports). Forming batches larger than band/threads causes either:
//   - a structural impossibility (a 1000-node batch can never boot inside a
//     500-port band), or
//   - band monopolisation (one chunk holds the whole band while every other
//     worker waits or cascades down the halving ladder).
//
// effectiveBatchSize therefore treats [probe].batch_size as an UPPER BOUND:
// each worker gets an equal share band/threads (floored at 1 when threads
// exceed the band, so workers share the band through the ledger's wait queue),
// rounded down to whole probe rounds (BatchConcurrency) so ports are not held
// idle waiting on a partial trailing round.

import (
	"fmt"
	"time"

	"assay/internal/checker"
)

const (
	// defaultBatchSize is the fallback upper bound when Options.BatchSize <= 0
	// (mirrors config.DefaultProbeBatchSize).
	defaultBatchSize = 1000
	// defaultBatchConcurrency is the fallback concurrent probe width inside
	// one batch instance when Options.BatchConcurrency <= 0.
	defaultBatchConcurrency = 10
)

func (o Options) bandSize() int {
	if o.portBandSize != nil {
		return o.portBandSize()
	}
	return checker.PortBandSize()
}

// effectiveBatchSize derives the real chunk size from the configured upper
// bound, worker count, per-batch probe width, and instance port band.
func effectiveBatchSize(opts Options, configured int) (int, int, int, bool) {
	if configured <= 0 {
		configured = defaultBatchSize
	}
	threads := opts.Threads
	if threads <= 0 {
		threads = DefaultConcurrency
	}
	band := opts.bandSize()
	if band <= 0 {
		return configured, band, threads, false
	}
	share := max(1, band/threads)
	if configured <= share {
		return configured, band, threads, false
	}
	width := opts.BatchConcurrency
	if width <= 0 {
		width = defaultBatchConcurrency
	}
	effective := share
	if share >= width {
		effective = width * (share / width)
	}
	return effective, band, threads, true
}

// formationLine is the single per-wave summary line describing the formed
// batches and whether the port band clamped the configured batch_size.
func formationLine(configured, effective, band, threads, batches int, clamped bool) string {
	if clamped {
		return fmt.Sprintf(
			"probe batch formation: %d batches of up to %d nodes "+
				"(configured batch_size %d clamped to %d-port band across %d workers)",
			batches, effective, configured, band, threads)
	}
	return fmt.Sprintf(
		"probe batch formation: %d batches of up to %d nodes "+
			"(configured batch_size %d fits %d-port band across %d workers)",
		batches, effective, configured, band, threads)
}

// portWaitLine formats the wave's port-wait delta between two allocator
// snapshots. It returns "" when no batch waited in this wave (no log noise).
func portWaitLine(before, after checker.PortWaitStats) string {
	waits := after.Waits - before.Waits
	if waits <= 0 {
		return ""
	}
	waited := max(after.Waited-before.Waited, 0)
	// Longest is cumulative across the process; clamp by this wave's total
	// waited duration so an earlier wave's longer wait never mislabels this one.
	longest := min(after.Longest, waited)
	return fmt.Sprintf(
		"probe port waits: %d batches waited for instance ports (total %s, longest %s)",
		waits, waited.Round(time.Millisecond), longest.Round(time.Millisecond))
}
