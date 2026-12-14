package probe

// Adaptive batch halving (v2rayN pattern, big-batch wave): when a batch
// FAILS AS A BATCH (instance boot failure, address-count mismatch, whole-
// batch context death — never per-node handshake failures, which are normal
// outcomes), the UNPROBED nodes of that batch are retried at half the batch
// size, recursively, down to the halving floor of 20 (the pre-big-batch
// default); at the floor the unprobed nodes are CARRIED OVER without a
// verdict (owner ruling 2026-11-30: unprobed is not failed — see
// carryover.go). Per-node verdict logic is untouched — halving is a
// process-model recovery, not a verdict change. Every test here drives the production RunWithBatchFactory
// seam with fixture batch factories, exactly like the pre-filter tests.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"assay/internal/checker"
	"assay/internal/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// batchBootRecorder is the halving fixture BatchFactory: it records every
// boot's batch size and every node that reached the factory, fails the first
// failFirst boots (all boots when alwaysFail), and otherwise hands every
// batch node the loopback socks address (same fakeBatchInstance contract the
// pre-filter fixtures use — one address per batch node).
type batchBootRecorder struct {
	mu         sync.Mutex
	boots      []int
	arrivals   []string
	failFirst  int
	alwaysFail bool
	bootErr    error
	socksAddr  string
}

func (r *batchBootRecorder) factory() BatchFactory {
	return func(_ context.Context, batch []*model.Node) (BatchSocksInstance, error) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.boots = append(r.boots, len(batch))
		for _, n := range batch {
			r.arrivals = append(r.arrivals, n.Key)
		}
		if r.alwaysFail || len(r.boots) <= r.failFirst {
			return nil, r.bootErr
		}
		addrs := make([]string, len(batch))
		for i := range addrs {
			addrs[i] = r.socksAddr
		}
		return &fakeBatchInstance{addrs: addrs}, nil
	}
}

func (r *batchBootRecorder) bootSizes() []int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]int(nil), r.boots...)
}

func (r *batchBootRecorder) arrivalKeys() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.arrivals...)
}

// falsePtr is the explicit-off tri-state pointer (exit-IP echo off in the
// halving fixtures — the tests pin batch mechanics, not the D8 anchor).
func falsePtr() *bool {
	v := false
	return &v
}

// halvingNodes builds n unique-link nodes (unique uuid + host per name), so
// the wave dedup keeps every node as its own probe job.
func halvingNodes(t *testing.T, prefix string, n int) []*model.Node {
	t.Helper()
	nodes := make([]*model.Node, n)
	for i := range nodes {
		nodes[i] = node(t, fmt.Sprintf("%s-%d", prefix, i))
	}
	return nodes
}

// powerOfTwoLadder is the expected always-fail boot ladder for a wave of
// 1024 nodes at batch size 1024: 1024, then 512×2, 256×4, 128×8, 64×16,
// 32×32 — and stop (32/2 = 16 would cross the floor of 20).
func powerOfTwoLadder() []int {
	ladder := []int{1024}
	for size := 512; size >= 32; size /= 2 {
		for range 1024 / size {
			ladder = append(ladder, size)
		}
	}
	return ladder
}

// TestAdaptiveBatchHalvingRecoversBootFailure: the FIRST instance boot fails
// at batch size S → the unprobed nodes retry at S/2 and succeed → every node
// gets an alive outcome exactly once (no duplicates, no losses) and the boot
// ladder is exactly [S, S/2, S/2].
func TestAdaptiveBatchHalvingRecoversBootFailure(t *testing.T) {
	tests := []struct {
		name  string
		wave  int // node count (== batch size: one full batch)
		batch int
		want  []int // expected boot-size ladder
	}{
		{"floor-adjacent batch halves to 20 and recovers", 40, 40, []int{40, 20, 20}},
		{"brief example: 1000-node batch halves once and recovers", 1000, 1000, []int{1000, 500, 500}},
		{"power-of-two batch halves cleanly", 1024, 1024, []int{1024, 512, 512}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			site := healthySite(t)
			socks := newSocksServer(t, site.Listener.Addr().String())
			rec := &batchBootRecorder{
				failFirst: 1,
				bootErr:   errors.New("boom: temp xray instance failed to start"),
				socksAddr: socks.Addr(),
			}
			nodes := halvingNodes(t, "halve", tt.wave)

			opts := baseOpts(site.URL, exitIPEcho(t, "9.9.9.9"))
			opts.Threads = 1
			opts.BatchSize = tt.batch
			opts.BatchConcurrency = 50
			opts.ExitProbe = falsePtr()
			opts.Attempts = 1
			opts.portBandSize = func() int { return 2048 } // band large enough for the 1000/1024-node halving fixtures
			var log strings.Builder
			opts.Progress = &log

			results, err := RunWithBatchFactory(context.Background(), nodes, nil, rec.factory(), opts, "")
			require.NoError(t, err)

			assert.Equal(t, tt.want, rec.bootSizes(), "boot ladder: failed boot at S, retries at S/2")
			require.Len(t, results, tt.wave, "one outcome per node — no losses")
			counts := map[string]int{}
			for _, r := range results {
				counts[r.Key]++
				assert.True(t, r.Alive, "node %s re-probed successfully after the halving retry", r.Key)
				assert.NotEqual(t, "instance-boot", r.FailureKind,
					"the boot failure must not leak into per-node verdicts after recovery")
			}
			for _, n := range nodes {
				assert.Equal(t, 1, counts[n.Key], "node %s probed exactly once (no duplicates)", n.Key)
			}
			assert.Contains(t, log.String(), "adaptive halving", "the halving decision is loud in the wave log")
		})
	}
}

// TestAdaptiveBatchHalvingFloorCarriesOverWithoutVerdict: a factory that
// ALWAYS fails boots drives the recursion to the floor of 20; below it there
// is no retry — the batch's nodes are carried over WITHOUT a verdict (class
// instance-boot), the floor is still reported loudly, and the boot ladder
// itself is unchanged.
func TestAdaptiveBatchHalvingFloorCarriesOverWithoutVerdict(t *testing.T) {
	tests := []struct {
		name      string
		wave      int
		batch     int
		want      []int // expected boot-size ladder until the floor
		wantBoots int
	}{
		{"batch at floor size 20 fails without retrying below the floor", 20, 20, []int{20}, 1},
		{"40-node batch descends to exactly 20", 40, 40, []int{40, 20, 20}, 3},
		{"1024-node ladder bottoms out at 32 (16 would cross the floor)", 1024, 1024, powerOfTwoLadder(), 63},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			site := healthySite(t)
			socks := newSocksServer(t, site.Listener.Addr().String()) // never reached
			rec := &batchBootRecorder{
				alwaysFail: true,
				bootErr:    errors.New("boom: temp xray instance failed to start"),
				socksAddr:  socks.Addr(),
			}
			nodes := halvingNodes(t, "floor", tt.wave)

			opts := baseOpts(site.URL, exitIPEcho(t, "9.9.9.9"))
			opts.Threads = 1
			opts.BatchSize = tt.batch
			opts.ExitProbe = falsePtr()
			opts.Attempts = 1
			opts.portBandSize = func() int { return 2048 } // band large enough for the 1024-node floor ladder
			var log strings.Builder
			opts.Progress = &log

			results, err := RunWithBatchFactory(context.Background(), nodes, nil, rec.factory(), opts, "")
			require.NoError(t, err, "batch boot failure is a loud per-node outcome, never a wave error")

			boots := rec.bootSizes()
			assert.Len(t, boots, tt.wantBoots, "total boot attempts follow the halving ladder")
			assert.ElementsMatch(t, tt.want, boots, "boot sizes follow the halving ladder down to the floor")
			for _, size := range boots {
				assert.GreaterOrEqual(t, size, 20, "no boot ever goes below the halving floor of 20")
			}
			assert.Empty(t, results, "a node that was never probed gets no verdict")
			requireCarry(t, log.String(), map[string]int{carryInstanceBoot: tt.wave})
			assert.Contains(t, log.String(), "halving floor 20 reached",
				"the floor is reported loudly in the wave log")
			assert.Contains(t, log.String(), "carried over without a verdict")
			// The batch-level cause stays loud — once per failed boot
			// (tt.wantBoots), never once per node (journal-flood discipline).
			assert.Equal(t, tt.wantBoots, strings.Count(log.String(), "boom"),
				"the boot error is named once per failed boot, not per node")
		})
	}
}

// TestAdaptiveBatchHandshakeFailuresDoNotHalve: the batch instance boots and
// probes fine, but every per-node attempt fails (dead upstream behind the
// socks relay) — per-node handshake failures are NORMAL outcomes and must
// NEVER trigger halving: exactly one boot, no halving lines, outcomes carry
// their real failure class (not instance-boot).
func TestAdaptiveBatchHandshakeFailuresDoNotHalve(t *testing.T) {
	site := healthySite(t) // unused as upstream — the relay points at a refused port
	// Port 1 (tcpmux) carries no listener in any test environment and sits
	// below the kernel ephemeral range, so nothing re-binds it: a guaranteed
	// refused upstream without the mint-a-port churn (a minted refused
	// endpoint followed by the socks :0 bind used to let the kernel hand the
	// socks listener the just-freed dead port, flipping the fixture's own
	// upstream alive). If anything EVER listens there, the Alive assertions
	// below fail loud — the fixture verifies itself.
	socks := newSocksServer(t, "127.0.0.1:1")
	rec := &batchBootRecorder{socksAddr: socks.Addr()}
	nodes := halvingNodes(t, "handshake", 40)

	opts := Options{
		Timeout:          2 * time.Second,
		Attempts:         1,
		URL:              site.URL,
		Threads:          1,
		BatchSize:        40,
		BatchConcurrency: 40,
		ExitProbe:        falsePtr(),
		TCPPrefilter:     prefilterOff(),
	}
	var log strings.Builder
	opts.Progress = &log

	results, err := RunWithBatchFactory(context.Background(), nodes, nil, rec.factory(), opts, "")
	require.NoError(t, err)

	assert.Equal(t, []int{40}, rec.bootSizes(), "one boot — handshake failures never halve the batch")
	require.Len(t, results, 40)
	for _, r := range results {
		assert.False(t, r.Alive, "the upstream is dead — the node is honestly failed")
		assert.NotEqual(t, "instance-boot", r.FailureKind,
			"a per-node handshake failure keeps its own failure class")
	}
	assert.NotContains(t, log.String(), "adaptive halving", "no halving on per-node failures")
	assert.NotContains(t, log.String(), "halving floor", "no floor report on per-node failures")
}

// TestAdaptiveBatchHalvingSkipsPrefilteredNodes: the wave-1 TCP pre-filter
// runs BEFORE batching, so a TCP-dead endpoint never enters a batch and can
// never enter a halving retry — the fixture factory must never see its key;
// it ends the wave with the pre-filter failed verdict (owner ruling «А»).
func TestAdaptiveBatchHalvingSkipsPrefilteredNodes(t *testing.T) {
	site := healthySite(t)
	aliveHost, alivePortStr, err := net.SplitHostPort(site.Listener.Addr().String())
	require.NoError(t, err)
	alivePort, err := strconv.Atoi(alivePortStr)
	require.NoError(t, err)
	// The socks listener is created BEFORE the refused endpoint for
	// historical reasons only. When refusedEndpoint returned a freed
	// ephemeral port (the fixture behind the PR #101 flake), a later :0 bind
	// could come up ON the dead port and answer the pre-filter's dial
	// honestly — this ordering dodged that. The fixture now hands out a port
	// no :0 bind can take (a held bind on linux/windows; a closed port in a
	// documented band below every platform's ephemeral range elsewhere), so
	// the ordering is no longer load-bearing. It is kept because it is
	// harmless, and the failure it documents stays a useful record.
	socks := newSocksServer(t, site.Listener.Addr().String())
	deadHost, deadPort := refusedEndpoint(t)
	rec := &batchBootRecorder{
		failFirst: 1,
		bootErr:   errors.New("boom: temp xray instance failed to start"),
		socksAddr: socks.Addr(),
	}

	nodes := make([]*model.Node, 0, 41)
	for i := range 40 {
		nodes = append(nodes, tcpNode(fmt.Sprintf("pf-halve-%d", i), aliveHost, alivePort))
	}
	dead := tcpNode("pf-halve-dead", deadHost, deadPort)
	nodes = append(nodes, dead) // dead last: exclusion is by verdict, not order

	opts := Options{
		Timeout:      5 * time.Second,
		Attempts:     1,
		URL:          site.URL,
		Threads:      1,
		BatchSize:    40,
		ExitProbe:    falsePtr(),
		TCPPrefilter: nil, // default ON — the stage drops the dead endpoint before batching
	}
	var log strings.Builder
	opts.Progress = &log

	results, err := RunWithBatchFactory(context.Background(), nodes, nil, rec.factory(), opts, "")
	require.NoError(t, err)

	for _, key := range rec.arrivalKeys() {
		assert.NotEqual(t, dead.Key, key, "the pre-filtered node never enters a batch — nor a halving retry")
	}
	assert.Equal(t, []int{40, 20, 20}, rec.bootSizes(),
		"only the 40 pre-filter-surviving nodes batch (and halve on the boot failure)")
	require.Len(t, results, 41, "the pre-filtered node carries the pre-filter verdict")
	for _, r := range results {
		if r.Key == dead.Key {
			assert.Equal(t, FailureKindPrefilter, r.FailureKind, "verdict, not a probe")
			assert.False(t, r.Alive)
			continue
		}
		assert.True(t, r.Alive, "surviving nodes recovered through the halving retry")
	}
	assert.Contains(t, log.String(), "adaptive halving")
}

// TestBigBatchRunsAsSingleBatch (load shape): a 1000-node wave runs as ONE
// batch — exactly one factory invocation, exactly one "probing batch" line —
// both for an explicit batch_size 1000 and for an UNSET batch_size (the new
// config default of 1000; the old default of 20 would have produced 50
// batches).
func TestBigBatchRunsAsSingleBatch(t *testing.T) {
	tests := []struct {
		name      string
		batchSize int // 0 = unset → the config default
	}{
		{"explicit batch_size 1000", 1000},
		{"unset batch_size rides the new 1000 default", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			site := healthySite(t)
			socks := newSocksServer(t, site.Listener.Addr().String())
			rec := &batchBootRecorder{socksAddr: socks.Addr()}
			nodes := halvingNodes(t, "big", 1000)

			opts := baseOpts(site.URL, exitIPEcho(t, "9.9.9.9"))
			opts.Threads = 1
			opts.BatchSize = tt.batchSize
			opts.BatchConcurrency = 50
			opts.ExitProbe = falsePtr()
			opts.Attempts = 1
			opts.portBandSize = func() int { return 2048 } // band holds 1000 ports: single-batch upper bound is exercised
			var log strings.Builder
			opts.Progress = &log

			results, err := RunWithBatchFactory(context.Background(), nodes, nil, rec.factory(), opts, "")
			require.NoError(t, err)

			assert.Equal(t, []int{1000}, rec.bootSizes(), "one boot for the whole 1000-node wave")
			batchLines := strings.Count(log.String(), "probing batch of 1000 nodes")
			assert.Equal(t, 1, batchLines, "exactly one batch line for the wave")
			require.Len(t, results, 1000)
			counts := map[string]int{}
			for _, r := range results {
				counts[r.Key]++
				assert.True(t, r.Alive)
			}
			for _, n := range nodes {
				assert.Equal(t, 1, counts[n.Key], "node %s probed exactly once", n.Key)
			}
		})
	}
}

// TestAdaptiveHalvingNamesPortBandExhaustion: a batch factory failing with
// checker.ErrPortBandExhausted gets a DEDICATED loud progress line naming
// the band and the [probe].instance_port_band remedy BEFORE the halving
// ladder spins (the live failure mode printed bare "no free port" lines
// with no diagnosis and no remedy), and the ladder STILL retries — the seam
// is the fix, not a new silent failure (a smaller batch needs fewer ports,
// which is how the 1000-vs-band-capacity structural class recovers). A port
// shortage never produces a verdict: the nodes are carried over as no-port.
func TestAdaptiveHalvingNamesPortBandExhaustion(t *testing.T) {
	site := healthySite(t)
	socks := newSocksServer(t, site.Listener.Addr().String())
	rec := &batchBootRecorder{
		alwaysFail: true,
		bootErr:    fmt.Errorf("checker: %w", checker.ErrPortBandExhausted),
		socksAddr:  socks.Addr(),
	}
	nodes := halvingNodes(t, "band", 40)

	opts := baseOpts(site.URL, exitIPEcho(t, "9.9.9.9"))
	opts.Threads = 1
	opts.BatchSize = 40
	opts.ExitProbe = falsePtr()
	opts.Attempts = 1
	var log strings.Builder
	opts.Progress = &log

	results, err := RunWithBatchFactory(context.Background(), nodes, nil, rec.factory(), opts, "")
	require.NoError(t, err, "band exhaustion is a loud carry-over, never a wave error")

	assert.Greater(t, len(rec.bootSizes()), 1,
		"halving still retries on band exhaustion — smaller batches need fewer ports")
	assert.Contains(t, log.String(), "instance port band exhausted",
		"the exhaustion cause is named loudly in the wave log")
	assert.Contains(t, log.String(), "[probe].instance_port_band",
		"the remedy (the config seam) is named in the same loud line")
	assert.Empty(t, results, "a port shortage never produces a verdict")
	requireCarry(t, log.String(), map[string]int{carryNoPort: 40})
}

// TestGenericBatchFailureDoesNotNameBandExhaustion: a plain boot failure
// keeps the generic halving line — the band-exhaustion diagnosis must not
// fire on failures it cannot explain (false loudness dilutes the real one).
func TestGenericBatchFailureDoesNotNameBandExhaustion(t *testing.T) {
	site := healthySite(t)
	socks := newSocksServer(t, site.Listener.Addr().String())
	rec := &batchBootRecorder{
		alwaysFail: true,
		bootErr:    errors.New("boom: temp xray instance failed to start"),
		socksAddr:  socks.Addr(),
	}
	nodes := halvingNodes(t, "generic", 40)

	opts := baseOpts(site.URL, exitIPEcho(t, "9.9.9.9"))
	opts.Threads = 1
	opts.BatchSize = 40
	opts.ExitProbe = falsePtr()
	opts.Attempts = 1
	var log strings.Builder
	opts.Progress = &log

	_, err := RunWithBatchFactory(context.Background(), nodes, nil, rec.factory(), opts, "")
	require.NoError(t, err)

	assert.Contains(t, log.String(), "adaptive halving")
	assert.NotContains(t, log.String(), "instance_port_band",
		"a generic boot failure must not carry the band-exhaustion diagnosis")
}
