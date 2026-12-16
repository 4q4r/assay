// Package probe implements the out-of-band liveness wave (W2, W14 engine):
// every probed node gets a temporary single-node xray instance — the SAME
// infrastructure the check stage uses (one factory, no drift) — so
// real-tunnel HTTP probes deliver latency, the tunnel EXIT IP (D8 — never
// the advertised host) and an optional through-tunnel speedtest uniformly
// across EVERY rendered protocol, hysteria2 included. The live client is
// never involved.
package probe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"

	"assay/internal/checker"
	"assay/internal/model"
	"assay/internal/store"
)

// DefaultConcurrency bounds how many temp instances exist at once (each is
// a full xray process). W19: 32 — enough workers to saturate the factory's
// boot-serialization ceiling (~10 boots/sec; the HTTP phase is parallel), so
// wave wall time stays bounded-minutes per 1000 nodes while the semaphore
// still bounds instantaneous load. The engine boots REAL cores: the boot
// mutex remains the true bottleneck, and 32 workers keep every core busy
// behind it. An explicit [probe].threads (the owner's live 20) is
// untouched by this default.
const DefaultConcurrency = 12

// exitIPURL is the through-tunnel endpoint the engine reads the D8 exit IP
// from (the SAME ip-api self-report the classification pass makes — one mental
// model, one rate-limit surface; the free tier's budget is per requesting
// IP, and our requests originate from thousands of distinct exits). Test
// seam: ExitIPURL (zero in production).
const exitIPURL = "http://ip-api.com/json/"

// Options configures one probe wave.
type Options struct {
	Timeout          time.Duration                     // per-attempt HTTP timeout
	Threads          int                               // parallel temp-instance workers (0 = default 32)
	BatchSize        int                               // nodes per xray process (0 = unset → 1000)
	BatchConcurrency int                               // nodes probed concurrently inside one batch (0 = default 10)
	URL              string                            // probe target URL
	Attempts         int                               // HTTP GET attempts per node (>= 1)
	Speedtest        bool                              // measure download speed through the node's instance
	SpeedtestURL     string                            // the sample the speedtest downloads
	SpeedtestTimeout time.Duration                     // download sample window
	SkipFreshWithin  time.Duration                     // skip fresh passed nodes within this window (0 = probe all)
	Latest           map[string]store.ProbeResult      // latest outcome per node key
	KnownAlive       map[string]store.KnownAliveRecord // known-alive set (skip within TTL)
	KnownAliveTTL    time.Duration                     // TTL for known-alive entries (0 = disabled)
	KnownAliveMu     *sync.RWMutex                     // optional guard for KnownAlive (nil = unlocked)
	Now              func() time.Time                  // clock seam (nil = time.Now().UTC())
	Progress         io.Writer                         // progress output (nil = discard)
	// DebugProgress is the per-node skip-detail sink (allocation audit
	// M4/F7, the S7 journal-flood lesson): per-class skip decisions print
	// ONE summary line with counts to Progress, and each per-node line goes
	// HERE instead — nil (the production wiring) discards them, so the
	// daemon journal stays bounded at any node count while tests and manual
	// debugging can still see the full skip list.
	DebugProgress io.Writer        // per-node skip detail (nil = discard)
	ExitProbe     *bool            // D8 exit-IP echo (nil = ON)
	ExitIPURL     string           // exit-IP echo endpoint override
	Limiter       *AdaptiveLimiter // optional dynamic concurrency limiter
	// TCPPrefilter gates the wave-1 TCP pre-filter stage (prefilter.go):
	// plain TCP-dial each unique endpoint before batching; closed endpoints
	// never reach an xray boot. Tri-state like ExitProbe: nil (absent) = ON
	// (the owner default — the stage ships on); an explicit false disables
	// the stage with zero dials.
	TCPPrefilter *bool
	// TCPPrefilterWorkers bounds concurrent pre-filter dials (0 = default
	// 256, capped at the unique endpoint count).
	TCPPrefilterWorkers int
	// TCPPrefilterTimeout bounds ONE TCP dial, DNS resolution included
	// (0 = default 1s).
	TCPPrefilterTimeout time.Duration
	// ControlGuard, when non-nil, is the daemon's wave-independent control
	// dial sampler (or a test fake): a REFUSED pre-filter dial inside a
	// LAN-band control-refusal window is environment-degraded — it is
	// carried over without a verdict (never written as a node failure,
	// never counted as refusal-for-eviction). Nil (one-shot CLI, guard
	// disabled, or tests) keeps plain ruling «А» behavior byte-identical.
	ControlGuard ControlDialGuard
	// dialer is the test seam for the pre-filter's TCP dials (nil =
	// net.Dialer; production leaves it nil).
	dialer dialFunc
	// portBandSize is the test seam for port-aware batch formation (nil =
	// checker.PortBandSize(); production leaves it nil).
	portBandSize func() int

	// Heartbeat is the per-item progress hook the daemon's self-watchdog
	// feeds (ADDENDUM §1): invoked once per completed probe batch and per
	// completed single-node job, so the widest legitimate beat gap inside
	// the probe stage stays at batch granularity. May be called from
	// concurrent goroutines; nil = no heartbeat feed (one-shot CLI runs).
	Heartbeat func()

	// Classifier runs the FULL classification battery (ip-api self-report +
	// unlock battery v2) for ONE alive node THROUGH the SAME hot instance
	// address the node's probe just passed (addr) — the tunnel is proven
	// working RIGHT NOW, so the verdicts describe a verified-hot tunnel
	// instead of a stale cross-wave respawn (owner order 2026-11-07:
	// «сразу на чеке чекать медиа, блоки, страны»). The hook runs BEFORE the
	// batch instance is torn down; a nil Classifier = probe-only wave (the
	// [geo].unlock_probes explicit-off escape hatch). The hook owns its
	// honesty: it never fails the probe, and a battery that dies mid-flight
	// records honest unknowns for this wave (the next wave re-classifies).
	Classifier ClassifyFunc

	// Report, when non-nil, receives the wave's node accounting
	// (WaveReport): how many candidates were really probed, dropped by the
	// pre-filter dial, carried over without a verdict, or skipped. Nil (the
	// test default) means no report.
	Report *WaveReport

	// Settle, when non-nil, receives one REAL per-node verdict at the moment
	// it is final (the streaming-activation seam, design §1). It is called
	// from probe worker goroutines and MUST be concurrency-safe and
	// non-blocking for long periods. It is never called for skips (fresh /
	// known-alive), carry-overs, canceled or unprobed slots. Nil (the
	// production default until the coordinator is wired) keeps the engine
	// byte-identical.
	Settle SettleFunc

	// waveNow is the wave's single clock stamp, set once by
	// RunWithBatchFactory before any worker starts, so settle hook records
	// and settleWave records carry the same CheckedAt.
	waveNow time.Time
}

// SettleFunc receives one real per-node verdict at the moment it is final.
// The result is the exact record settleWave will persist for that key
// (outcomeFor / prefilterVerdict). Called from probe worker goroutines.
type SettleFunc func(node *model.Node, result store.ProbeResult)

// ClassifyFunc is the classification hook the probe engine invokes per alive
// node while the batch instance is still open. exitIP carries the probe
// wave's observed D8 anchor (may be empty when the echo failed — the battery
// does not need it; the ladder's churn check degrades gracefully). rttMs
// carries the node's own measured probe RTT (median TTFB in ms; the input
// the RTT-adaptive per-request timeout derives from).
type ClassifyFunc func(ctx context.Context, node *model.Node, addr string, exitIP string, rttMs float64)

// SocksInstance is one live temp SOCKS5 endpoint (production: a temp xray;
// tests: an in-process server). Structural twin of the checker/geo seams —
// the CLI adapter hands a checker.NewXrayFactory product over 1:1.
type SocksInstance = checker.SocksInstance

// BatchSocksInstance extends SocksInstance for multi-node batches.
// A batch instance exposes multiple addresses (one per node in the batch).
type BatchSocksInstance = checker.BatchSocksInstance

// Factory spawns one instance per node (production: checker.NewXrayFactory
// — one temp single-node xray per probed node, the SAME render.BuildOutbound
// product the live renderer uses, hardening knobs included).
type Factory = checker.InstanceFactory

// BatchFactory spawns ONE instance for a batch of nodes (production:
// checker.NewXrayBatchFactory — one temp xray with N outbounds for N nodes).
// Returns a BatchSocksInstance with N addresses matching the input node order.
type BatchFactory = checker.BatchInstanceFactory

// probeJob is one unique-identity unit of work: every node carrying the
// identity key takes the outcome.
type probeJob struct {
	keys  []string
	host  string
	node  *model.Node
	order int
	// excluded marks a job the TCP pre-filter removed from the wave: it
	// never reaches batching and ends the wave with the pre-filter verdict,
	// carrying the dial class that dropped it.
	excluded   bool
	dropReason string
	// degraded marks a REFUSED pre-filter dial that fell inside a
	// LAN-band control-refusal window: it never reaches batching and gets
	// NO verdict (carried over without a verdict — environment-degraded).
	// controlRef is the matched control sample's endpoint+timestamp
	// identity (the summary's M dedup key).
	degraded   bool
	controlRef string
}

// batchJob is a group of probeJobs processed by one batch instance.
type batchJob struct {
	jobs  []*probeJob
	order int
}

// Run probes every node and appends outcomes to the probe log. A node that
// ends the wave without a REAL probe outcome for an infrastructure reason
// (its instance never booted, the wave context ended first) gets NO record:
// unprobed is not failed (owner ruling 2026-11-30, carryover.go). A node
// whose endpoint fails the cheap TCP pre-filter dial gets a real failed
// verdict (owner ruling «А»). Nodes skipped by [probe].skip_fresh_within
// (latest result exactly `passed`, newer than the window) produce no
// record — their probe history is preserved untouched. Input node order is
// preserved in the output.
func Run(
	ctx context.Context, nodes []*model.Node, f Factory, opts Options, resultsPath string,
) ([]store.ProbeResult, error) {
	return RunWithBatchFactory(ctx, nodes, f, nil, opts, resultsPath)
}

// RunWithBatchFactory is like Run but accepts an optional BatchFactory for
// multi-node batching. When batchFactory is non-nil, nodes are grouped into
// batches of size opts.BatchSize (0 = unset → the big-batch default 1000,
// config.DefaultProbeBatchSize) and processed with fewer xray process
// spawns. A batch that fails AS A BATCH (instance boot failure, address
// mismatch, whole-batch context death — never per-node handshake failures)
// retries its unprobed nodes at half the batch size, recursively, down to
// the halvingFloorBatchSize floor of 20 (adaptive halving). At the floor —
// or when the wave context ended — the remaining nodes are CARRIED OVER:
// no verdict is written for them and the wave's one carry-over summary
// line counts them by cause (carryover.go). The single-node factory `f` is
// used as a fallback for any nodes not handled by the batch factory.
// Before any batching, the wave-1 TCP pre-filter (prefilter.go) dials every
// unique endpoint when enabled (default ON): a dead endpoint ends the wave
// with the pre-filter failed verdict and never reaches a batch (owner
// ruling «А»).
func RunWithBatchFactory(
	ctx context.Context, nodes []*model.Node, f Factory, batchFactory BatchFactory, opts Options, resultsPath string,
) ([]store.ProbeResult, error) {
	now := time.Now().UTC()
	if opts.Now != nil {
		now = opts.Now().UTC()
	}
	// One stamp for the whole wave: settle hook records and settleWave
	// records must agree on CheckedAt (design §1.4).
	opts.waveNow = now
	// The skip sets are resolved BEFORE the pre-filter and stay as they
	// are: a skipped node is not dialed and gets no record (owner ruling
	// «А» (c)).
	fresh := freshSkipSet(nodes, opts, now)
	knownAlive := knownAliveSkipSet(nodes, opts, now)
	// Dedup on the STORED identity key (allocation audit M5/F8): the key
	// hashes scheme|host|port|credential|params, so equal keys are equal
	// wire semantics; equal links always imply equal keys (pinned by
	// TestLinkImpliesIdentityKey). The old path rebuilt each node's full
	// share-link URL per wave ONLY to key this map — dropped. Same-key
	// twins that differ only in the remark fragment (fragment never
	// reaches the wire config — pinned by TestFragmentNeverReachesTheWire-
	// Config) now merge into one job; both keys still take the outcome.
	byKey := make(map[string]*probeJob, len(nodes))
	ordered := make([]*probeJob, 0, len(nodes))
	for _, n := range nodes {
		if fresh[n.Key] || knownAlive[n.Key] {
			continue
		}
		job, dup := byKey[n.Key]
		if dup {
			job.keys = append(job.keys, n.Key) // identical identities probe once; both nodes take the outcome
			continue
		}
		job = &probeJob{keys: []string{n.Key}, host: n.Host, node: n, order: len(ordered)}
		byKey[n.Key] = job
		ordered = append(ordered, job)
	}

	// Wave-1 TCP pre-filter: decide WHO reaches batching before any temp
	// xray boot. A closed endpoint ends the wave with the pre-filter failed
	// verdict (owner ruling «А»: the cheap dial is a check); UDP transports
	// bypass; the stage reports one summary line with the drop-reason
	// breakdown. An explicit [probe].tcp_prefilter=false skips
	// the stage (byte-identical to the pre-wave-1 behavior).
	beforePrefilter := ordered
	ordered = prefilterOrdered(ctx, ordered, opts)
	// Owner ruling «А»: an excluded node's cheap dial IS a real failed
	// verdict. Announce it now, in input order, before batching starts.
	emitPrefilterSettles(opts, beforePrefilter)

	var outcomes []*outcome
	if batchFactory != nil && len(ordered) > 0 {
		configured := opts.BatchSize
		if configured <= 0 {
			configured = defaultBatchSize
		}
		batchSize, band, threads, clamped := effectiveBatchSize(opts, configured)
		batches := (len(ordered) + batchSize - 1) / batchSize
		progressf(opts.Progress, "%s", formationLine(configured, batchSize, band, threads, batches, clamped))
		waitBefore := checker.PortWaitSnapshot()
		outcomes = runBatchJobs(ctx, batchFactory, ordered, opts, batchSize)
		if line := portWaitLine(waitBefore, checker.PortWaitSnapshot()); line != "" {
			progressf(opts.Progress, "%s", line)
		}
	} else {
		outcomes = runJobs(ctx, f, ordered, opts)
	}

	out, report := settleWave(nodes, fresh, knownAlive, byKey, outcomes, opts, now)
	progressf(opts.Progress, "%s", report.carryLine())
	// Nothing to append, nothing to rewrite: a wave that produced no
	// verdict leaves the journal byte-identical.
	if resultsPath != "" && len(out) > 0 {
		if err := store.AppendProbeResults(resultsPath, out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// outcomeFor translates one link outcome into the per-node store record
// (schema unchanged — select/geo-base consumers keep reading the same
// fields). The caller routes carry-over sentinels and empty slots away
// before this runs: it never sees one.
func outcomeFor(key string, o *outcome, now time.Time) store.ProbeResult {
	return store.ProbeResult{
		Key:         key,
		Host:        o.host,
		Alive:       o.alive,
		Status:      o.status,
		Reason:      o.reason,
		ExitIP:      o.exitIP,
		RTTMs:       o.rttMS,
		SpeedBPS:    o.speedBPS,
		Checks:      o.checks,
		TotalChecks: o.total,
		FailureKind: o.failureKind,
		CheckedAt:   now,
	}
}

// emitSettled announces one job's final verdict to the streaming seam. It
// mirrors the engine's own finality rule (unprobedIdxs): a slot the adaptive
// layer will retry (!completed && !alive) and a carry-over sentinel are not
// verdicts and emit nothing. One event per job key, exactly as settleWave
// writes one record per key.
func emitSettled(opts Options, job *probeJob, o *outcome) {
	if opts.Settle == nil || o == nil || o.carried() || (!o.completed && !o.alive) {
		return
	}
	for _, key := range job.keys {
		opts.Settle(job.node, outcomeFor(key, o, opts.waveNow))
	}
}

// emitPrefilterSettles announces every pre-filter exclusion as the real
// failed verdict it is (owner ruling «А»), in input order, immediately after
// the pre-filter completes. These jobs never reach a batch, so this is
// their only settle point.
func emitPrefilterSettles(opts Options, jobs []*probeJob) {
	if opts.Settle == nil {
		return
	}
	for _, job := range jobs {
		if !job.excluded {
			continue
		}
		for _, key := range job.keys {
			opts.Settle(job.node, prefilterVerdict(key, job.host, job.dropReason, opts.waveNow))
		}
	}
}

// outcome is one link's aggregated probe result.
type outcome struct {
	host        string
	alive       bool
	status      string // passed | semi-passed | failed
	reason      string
	carryClass  string // non-empty = carry-over sentinel: no real outcome, no verdict (carryover.go)
	exitIP      string
	rttMS       float64
	speedBPS    int64
	checks      int
	total       int
	failureKind string
	completed   bool // the attempt sequence finished without parent cancellation
}

// runJobs executes every job under the concurrency throttle, preserving the
// input order in the returned slice.
func runJobs(ctx context.Context, f Factory, jobs []*probeJob, opts Options) []*outcome {
	concurrency := opts.Threads
	if concurrency <= 0 {
		concurrency = DefaultConcurrency
	}
	out := make([]*outcome, len(jobs))
	if len(jobs) == 0 {
		return out
	}
	limiter := opts.Limiter
	sem := make(chan struct{}, concurrency)
	done := make([]chan struct{}, len(jobs))
	for i := range done {
		done[i] = make(chan struct{})
	}
	for i := range jobs {
		go func(i int) {
			if limiter != nil {
				if err := limiter.Acquire(ctx); err != nil {
					// Never started: a carry-over, never a verdict.
					out[i] = &outcome{host: jobs[i].host, carryClass: carryClass(ctx, err), reason: oneLine(err.Error())}
					close(done[i])
					return
				}
				defer limiter.Release()
			} else {
				sem <- struct{}{}
				defer func() { <-sem }()
			}
			res := runJob(ctx, f, jobs[i], opts)
			out[i] = res
			if limiter != nil && res != nil && !res.carried() {
				rtt := time.Duration(res.rttMS * float64(time.Millisecond))
				limiter.RecordOutcome(rtt, !res.alive)
			}
			if opts.Heartbeat != nil {
				opts.Heartbeat() // one single-node job completed — daemon heartbeat progress
			}
			close(done[i])
		}(i)
	}
	for i := range done {
		<-done[i]
	}
	return out
}

// halvingFloorBatchSize is the adaptive batch-halving floor (the
// pre-big-batch default): a batch that failed AS A BATCH retries its
// unprobed nodes at half the batch size only while the retry size stays at
// or above this floor; below it the batch is reported failed loudly. The
// floor is deliberately a code-level constant, not a knob (owner-approved
// big-batch wave design — halving is automatic, no new config surface).
const halvingFloorBatchSize = 20

// runBatchJobs executes jobs in batches using a BatchFactory. Each batch
// shares one xray process. The concurrency limit applies to BATCHES, not
// individual nodes.
func runBatchJobs(ctx context.Context, bf BatchFactory, jobs []*probeJob, opts Options, batchSize int) []*outcome {
	concurrency := opts.Threads
	if concurrency <= 0 {
		concurrency = DefaultConcurrency
	}

	// Group jobs into batches
	batches := make([]*batchJob, 0, (len(jobs)+batchSize-1)/batchSize)
	for i := 0; i < len(jobs); i += batchSize {
		end := min(i+batchSize, len(jobs))
		batches = append(batches, &batchJob{jobs: jobs[i:end], order: i})
	}

	out := make([]*outcome, len(jobs))
	if len(batches) == 0 {
		return out
	}

	limiter := opts.Limiter
	sem := make(chan struct{}, concurrency)
	done := make([]chan struct{}, len(batches))
	for i := range done {
		done[i] = make(chan struct{})
	}

	for i := range batches {
		go func(i int) {
			if limiter != nil {
				if err := limiter.Acquire(ctx); err != nil {
					// Never started: a carry-over, never a verdict.
					for j, job := range batches[i].jobs {
						out[batches[i].order+j] = &outcome{
							host: job.host, carryClass: carryClass(ctx, err), reason: oneLine(err.Error()),
						}
					}
					close(done[i])
					return
				}
				defer limiter.Release()
			} else {
				sem <- struct{}{}
				defer func() { <-sem }()
			}
			batchOutcomes := runBatchJobAdaptive(ctx, bf, batches[i].jobs, opts, batchSize)
			// Write outcomes back to the correct positions
			for j, o := range batchOutcomes {
				out[batches[i].order+j] = o
				if limiter != nil && o != nil && !o.carried() {
					rtt := time.Duration(o.rttMS * float64(time.Millisecond))
					limiter.RecordOutcome(rtt, !o.alive)
				}
			}
			if opts.Heartbeat != nil {
				opts.Heartbeat() // one batch completed — daemon heartbeat progress
			}
			close(done[i])
		}(i)
	}

	for i := range done {
		<-done[i]
	}
	return out
}

// runBatchJobAdaptive drives one batch with adaptive halving (the v2rayN
// pattern): a batch that fails AS A BATCH — instance boot failure, address
// mismatch, whole-batch context death, but NEVER per-node handshake
// failures, which are normal outcomes — retries its UNPROBED nodes at half
// the batch size, recursively, down to the halvingFloorBatchSize floor of
// 20; at the floor the remaining nodes are carried over WITHOUT a verdict
// (carry-over sentinels naming the cause — owner ruling 2026-11-30: unprobed
// is not failed). A successful batch never halves anything, and per-node
// verdict logic is untouched: halving is a process-model recovery, not a
// verdict change. The returned slice stays aligned 1:1 with jobs.
func runBatchJobAdaptive(
	ctx context.Context, bf BatchFactory, jobs []*probeJob, opts Options, batchSize int,
) []*outcome {
	outcomes, failure := runBatchJobOnce(ctx, bf, jobs, opts)
	if failure == nil {
		return outcomes
	}
	out := make([]*outcome, len(jobs))
	copy(out, outcomes) // outcomes is nil after a boot failure — out stays all-unprobed
	unprobed := unprobedIdxs(out)
	if len(unprobed) == 0 {
		return out // every node holds a standing outcome despite the batch-level event
	}
	class := carryClass(ctx, failure)
	if ctx.Err() != nil {
		// The whole-batch context ended: retries would boot-fail against the
		// same dead context. Report loudly instead of spinning the ladder.
		progressf(opts.Progress,
			"probing batch of %d nodes failed as a batch (%v) — wave context ended; "+
				"carrying over %d unprobed nodes without a verdict",
			batchSize, failure, len(unprobed))
		carryOver(out, unprobed, jobs, class, failure)
		return out
	}
	half := batchSize / 2
	if half < halvingFloorBatchSize {
		progressf(opts.Progress,
			"probing batch halving floor %d reached — carrying over %d unprobed nodes without a verdict (%s: %v)%s",
			halvingFloorBatchSize, len(unprobed), class, failure, carryRemedy(class))
		carryOver(out, unprobed, jobs, class, failure)
		return out
	}
	if class == carryNoPort {
		// Band exhaustion gets its DEDICATED loud line BEFORE the ladder
		// spins (the live failure mode printed 704 bare "no free port"
		// lines in one window — cause unnamed, remedy unmentioned). The
		// halving retries remain the recovery — a smaller batch needs
		// fewer ports, which is how the 1000-node batch vs band-capacity
		// structural class recovers — the seam is the durable fix.
		progressf(opts.Progress,
			"probing batch of %d nodes failed: %v — halving still retries (smaller "+
				"batches need fewer ports); to stop the contention for good, widen or "+
				"repoint [probe].instance_port_band",
			batchSize, failure)
	} else {
		progressf(opts.Progress,
			"probing batch of %d nodes failed as a batch (%v) — adaptive halving: %d unprobed nodes retry at batch size %d",
			batchSize, failure, len(unprobed), half)
	}
	for start := 0; start < len(unprobed); start += half {
		end := min(start+half, len(unprobed))
		chunk := unprobed[start:end]
		chunkJobs := make([]*probeJob, len(chunk))
		for i, idx := range chunk {
			chunkJobs[i] = jobs[idx]
		}
		chunkOut := runBatchJobAdaptive(ctx, bf, chunkJobs, opts, half)
		for i, idx := range chunk {
			out[idx] = chunkOut[i]
		}
	}
	return out
}

// runBatchJobOnce makes ONE batch attempt: single temp instance → per-node
// attempts → exit IP → speedtest → aggregation. It returns the per-node
// outcomes aligned with jobs (nil for never-probed nodes) plus the batch-
// level failure, if any: a boot error, an address-count mismatch, or the
// whole-batch context dying mid-probe (failed outcomes from a dead context
// are artifacts, and the adaptive layer re-decides their fate). Per-node
// handshake failures are normal outcomes and never set the batch failure.
func runBatchJobOnce(ctx context.Context, bf BatchFactory, jobs []*probeJob, opts Options) ([]*outcome, error) {
	// Collect nodes for the batch factory
	nodes := make([]*model.Node, len(jobs))
	for i, job := range jobs {
		nodes[i] = job.node
	}

	progressf(opts.Progress, "probing batch of %d nodes (%s)…", len(nodes), jobs[0].host)

	inst, err := bf(ctx, nodes)
	if err != nil {
		return nil, err
	}
	defer func() { _ = inst.Close() }()

	addrs := inst.Addrs()
	if len(addrs) != len(jobs) {
		return nil, errors.New("batch instance address count mismatch")
	}

	// Probe nodes within the batch CONCURRENTLY.
	// BatchConcurrency limits simultaneous probes per batch (0 = no limit, probe all at once).
	// This avoids the sequential bottleneck: batchSize=10 * 3 attempts * 10s = 300s serial.
	batchConcurrency := opts.BatchConcurrency
	if batchConcurrency <= 0 {
		batchConcurrency = defaultBatchConcurrency
	}
	if batchConcurrency > len(jobs) {
		batchConcurrency = len(jobs)
	}

	results := make([]*outcome, len(jobs))
	runIndexedWorkers(batchConcurrency, len(jobs), func(i int) {
		o := probeNode(ctx, addrs[i], jobs[i], opts)
		results[i] = o
		// Classification rides the hot instance INSIDE this worker (design
		// §1.3): the node is fully checked (liveness + geo/media) as soon as
		// its classifier call returns, without waiting for the batch
		// barrier. A dead wave context skips it, exactly as the old
		// post-pass did.
		if o != nil && o.alive && opts.Classifier != nil && ctx.Err() == nil {
			opts.Classifier(ctx, jobs[i].node, addrs[i], o.exitIP, o.rttMS)
		}
		emitSettled(opts, jobs[i], o)
	})

	if cerr := ctx.Err(); cerr != nil {
		return results, fmt.Errorf("batch context ended mid-probe: %w", cerr)
	}
	return results, nil
}

// runIndexedWorkers runs fn for every index in [0,n) on at most workers
// goroutines and returns after all calls finish.
func runIndexedWorkers(workers, n int, fn func(i int)) {
	if n <= 0 {
		return
	}
	if workers > n {
		workers = n
	}
	if workers < 1 {
		workers = 1
	}
	var wg sync.WaitGroup
	tasks := make(chan int)
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for i := range tasks {
				fn(i)
			}
		}()
	}
	for i := range n {
		tasks <- i
	}
	close(tasks)
	wg.Wait()
}

// unprobedIdxs returns never-started or interrupted failures. Completed
// failures stand even when a sibling's work was canceled later.
func unprobedIdxs(out []*outcome) []int {
	var idxs []int
	for i, o := range out {
		if o == nil || o.carried() || (!o.completed && !o.alive) {
			idxs = append(idxs, i)
		}
	}
	return idxs
}

// carryOver marks every unprobed node of a failed batch as carried over:
// the slot becomes the carry-over sentinel (no verdict; the class names the
// cause, the one-lined reason goes to the debug sink only).
func carryOver(out []*outcome, idxs []int, jobs []*probeJob, class string, err error) {
	for _, idx := range idxs {
		out[idx] = &outcome{host: jobs[idx].host, carryClass: class, reason: oneLine(err.Error())}
	}
}

// probeNode probes a single node through the given address.
func probeNode(ctx context.Context, addr string, job *probeJob, opts Options) *outcome {
	o := &outcome{host: job.host, completed: true}
	var ttfbs, totals []float64
	tc := checker.NewTunnelClient(addr, opts.Timeout)
	for range opts.Attempts {
		if ctx.Err() != nil {
			o.completed = false
		}
		attempt, aerr := tc.Get(ctx, opts.URL)
		if cerr := ctx.Err(); cerr != nil && errors.Is(aerr, cerr) {
			o.completed = false
		}
		if aerr != nil && attempt.Verdict == "" {
			attempt.Verdict = checker.VerdictFor(aerr, attempt.ConnectMS > 0)
		}
		o.total++
		if attempt.Verdict == checker.VerdictSuccess {
			o.checks++
			ttfbs = append(ttfbs, attempt.TTFBMS)
			totals = append(totals, attempt.TotalMS)
		} else {
			o.noteFailure(attempt)
		}
	}

	switch {
	case o.checks == o.total && o.total > 0:
		o.status, o.alive = "passed", true
	case o.checks > 0:
		o.status, o.alive = "semi-passed", true
	default:
		o.status, o.alive = "failed", false
	}

	if o.alive {
		o.rttMS = median(ttfbs)
		if o.rttMS <= 0 {
			o.rttMS = median(totals)
		}
		measureAliveExtras(ctx, tc, o, opts)
	}
	return o
}

// runJob drives one unique link: temp instance → attempts → exit IP →
// speedtest → aggregation. An instance that fails to boot is a carry-over
// without a verdict (class no-port or instance-boot), never a wave error.
func runJob(ctx context.Context, f Factory, job *probeJob, opts Options) *outcome {
	progressf(opts.Progress, "probing %s (%s)…", job.keys[0], job.host)
	inst, err := f(ctx, job.node)
	if err != nil {
		// The node was never probed: a carry-over, never a verdict.
		return &outcome{host: job.host, carryClass: carryClass(ctx, err), reason: oneLine(err.Error())}
	}
	defer func() { _ = inst.Close() }()

	// The same attempt loop, aggregation and alive-only anchors as the
	// batch path's probeNode — one verdict implementation.
	o := probeNode(ctx, inst.Addr(), job, opts)
	if !o.completed && !o.alive {
		// Cancellation interrupted this node's attempts. A completed failure
		// cannot be reclassified by a later parent cancellation.
		return &outcome{
			host: job.host, carryClass: carryWaveEnded,
			reason: oneLine("wave context ended mid-probe: " + ctx.Err().Error()),
		}
	}
	if o.alive && opts.Classifier != nil && ctx.Err() == nil {
		// Classification rides the hot single-node instance (same contract
		// as the batch path): the battery runs BEFORE the deferred teardown,
		// and never against a dead wave context.
		opts.Classifier(ctx, job.node, inst.Addr(), o.exitIP, o.rttMS)
	}
	emitSettled(opts, job, o)
	return o
}

// measureAliveExtras fills the alive-only anchors: the D8 exit-IP echo and
// the optional through-tunnel speedtest. The echo defaults ON (nil means
// on — production waves build Options without touching the field);
// best-effort — an unreachable echo leaves the anchor empty and never
// fails the probe.
func measureAliveExtras(ctx context.Context, tc *checker.TunnelClient, o *outcome, opts Options) {
	if opts.ExitProbe == nil || *opts.ExitProbe {
		o.exitIP = exitIPOf(ctx, tc, opts.ExitIPURL)
	}
	if opts.Speedtest && opts.SpeedtestURL != "" {
		o.speedBPS = speedSample(ctx, tc, opts.SpeedtestURL, opts.SpeedtestTimeout)
	}
}

// noteFailure records one failed attempt's verdict class and reason. The
// failure kind keeps the FIRST failure class seen (deterministic tie-break —
// mixed failure classes on one node are rare and any honest class beats a
// misleading aggregate).
func (o *outcome) noteFailure(a checker.Attempt) {
	if o.failureKind == "" && a.Verdict != "" && a.Verdict != checker.VerdictSuccess {
		o.failureKind = string(a.Verdict)
	}
	if o.reason == "" {
		switch {
		case a.Signature != "":
			o.reason = "blockpage: " + a.Signature
		case a.Err != "":
			o.reason = oneLine(a.Err)
		case a.Status != 0:
			o.reason = fmt.Sprintf("http %d", a.Status)
		}
	}
}

// exitIPOf reads the tunnel exit IP (D8) through the node's own instance —
// the same self-report the classification pass makes. Best-effort: a failed
// echo leaves the anchor empty (the classification ladder falls back
// gracefully); it must never fail the probe of an alive node.
func exitIPOf(ctx context.Context, tc *checker.TunnelClient, endpoint string) string {
	if endpoint == "" {
		endpoint = exitIPURL
	}
	var payload struct {
		Query string `json:"query"`
	}
	if _, err := tc.GetJSON(ctx, endpoint, &payload); err != nil {
		return ""
	}
	return strings.TrimSpace(payload.Query)
}

// speedSample downloads ONE sample through the node's instance and returns
// bytes/second (0 on any failure — a missing measurement is honest, an
// invented one is not).
func speedSample(ctx context.Context, tc *checker.TunnelClient, url string, window time.Duration) int64 {
	bytes, elapsed, err := tc.DownloadWindow(ctx, url, window)
	if err != nil || bytes == 0 || elapsed <= 0 {
		return 0
	}
	return int64(float64(bytes) / elapsed.Seconds())
}

// median returns the median of a float sample (0 on empty — never invented).
func median(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	sorted := append([]float64(nil), xs...)
	sort.Float64s(sorted)
	if len(sorted)%2 == 1 {
		return sorted[len(sorted)/2]
	}
	return (sorted[len(sorted)/2-1] + sorted[len(sorted)/2]) / 2
}

// freshSkipSet resolves the [probe].skip_fresh_within skip list: a node is
// skipped when its latest outcome is exactly `passed` (strict — semi-passed
// is re-probed) and its age is inside the window. Journal-bounded (audit
// M4/F7): ONE summary line with the skip count goes to Progress; the
// per-node detail lines go to DebugProgress (nil = discarded — the daemon
// journal never carries thousands of per-node skips per wave).
func freshSkipSet(nodes []*model.Node, opts Options, now time.Time) map[string]bool {
	if opts.SkipFreshWithin <= 0 || len(opts.Latest) == 0 {
		return nil
	}
	var skipped map[string]bool
	for _, n := range nodes {
		pr, ok := opts.Latest[n.Key]
		if !ok || pr.Status != "passed" {
			continue
		}
		if age := now.Sub(pr.CheckedAt); age < opts.SkipFreshWithin {
			if skipped == nil {
				skipped = map[string]bool{}
			}
			skipped[n.Key] = true
			progressf(opts.DebugProgress,
				"skipping %s (%s): latest passed %s ago, within skip_fresh_within %s",
				n.Key, n.Host, age.Round(time.Second), opts.SkipFreshWithin)
		}
	}
	if len(skipped) > 0 {
		progressf(opts.Progress,
			"skipping %d fresh-within passes (skip_fresh_within %s; per-node detail at debug)",
			len(skipped), opts.SkipFreshWithin)
	}
	return skipped
}

// knownAliveSkipSet resolves the KnownAlive skip list: a node present in the
// KnownAlive set is skipped when its entry is still within KnownAliveTTL.
// Both `passed` and `semi-passed` (and any non-failed known-alive) entries
// are skipped — the whole point of the redesign. Journal-bounded (audit
// M4/F7): ONE summary line with the skip count on Progress, per-node detail
// on DebugProgress.
func knownAliveSkipSet(nodes []*model.Node, opts Options, now time.Time) map[string]bool {
	if opts.KnownAliveTTL <= 0 || len(opts.KnownAlive) == 0 {
		return nil
	}
	if opts.KnownAliveMu != nil {
		opts.KnownAliveMu.RLock()
		defer opts.KnownAliveMu.RUnlock()
	}
	var skipped map[string]bool
	for _, n := range nodes {
		rec, ok := opts.KnownAlive[n.Key]
		if !ok {
			continue
		}
		if age := now.Sub(rec.LastSeen); age < opts.KnownAliveTTL {
			status := rec.LastStatus
			if status == "failed" {
				continue
			}
			if skipped == nil {
				skipped = map[string]bool{}
			}
			skipped[n.Key] = true
			progressf(opts.DebugProgress,
				"skipping known-alive node %s (%s): last seen %s ago",
				n.Key, n.Host, age.Round(time.Second))
		}
	}
	if len(skipped) > 0 {
		progressf(opts.Progress,
			"skipping %d known-alive nodes (TTL %s; per-node detail at debug)",
			len(skipped), opts.KnownAliveTTL)
	}
	return skipped
}

// KnownAliveSkipSet is the exported form of knownAliveSkipSet (tests in
// external packages).
func KnownAliveSkipSet(nodes []*model.Node, opts Options, now time.Time) map[string]bool {
	return knownAliveSkipSet(nodes, opts, now)
}

func progressf(w io.Writer, format string, args ...any) {
	if w == nil {
		return
	}
	_, _ = fmt.Fprintf(w, format+"\n", args...)
}

func oneLine(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if len(s) > 200 {
		return s[:200]
	}
	return s
}
