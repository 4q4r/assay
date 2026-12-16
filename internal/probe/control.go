package probe

// Wave-independent control dial (owner-approved «А» + control dial).
//
// A wave's cheap TCP pre-filter dial treats a refusal as a node failure
// verdict (owner ruling «А», 2026-11-30). The 2026-12-15 start-refusal
// experiment showed that the ENVIRONMENT can refuse new TCP connections in
// the LAN band (local RST p50 0.135 ms, gateway RST p50 1.708 ms, observed
// refusals p50 2.27-2.54 ms, WAN RTT 49-61 ms): during such an episode a
// pre-filter refusal says nothing about the node. The control sampler is a
// daemon-lifetime, wave-independent dialer that dials configured known-good
// endpoints every tcp_control_interval; the wave asks it, per refused
// pre-filter dial, whether a LAN-band refusal was sampled within one
// sampling interval of that dial. If so, the refusal is written as a
// carry-over (environment-degraded) instead of a failed verdict.
//
// Precedence and window semantics:
//   - Window: inclusive [t-interval, t+interval]. The sampler observes an
//     endpoint at most once per interval, so a refusal within one interval
//     either side of the node's dial belongs to the same sampling
//     neighbourhood around the node attempt (one interval each side).
//   - Endpoint disagreement: ANY LAN-band refused control sample in the
//     window wins over ok/other/timeout from another endpoint. A confirmed
//     LAN-band RST proves the environment refused a fresh TCP connection;
//     another endpoint succeeding does not cancel that evidence.
//   - Multiple matching refusals: the sample closest in time to t wins
//     (tie: endpoint name ascending, then earlier timestamp) — deterministic
//     identity for the wave summary's M dedup.

import (
	"context"
	"net"
	"slices"
	"sort"
	"strconv"
	"sync"
	"time"
)

// Control-dial outcome classes. Closed set: every dial ends in exactly one.
const (
	ControlOutcomeOK      = "ok"
	ControlOutcomeRefused = "refused"
	ControlOutcomeTimeout = "timeout"
	ControlOutcomeOther   = "other"
)

// The guard's fallback defaults, mirroring the [probe].tcp_control*
// defaults (config.DefaultProbeControl*). The config path resolves and
// materializes them; these keep a hand-built ControlOptions well-defined.
const (
	defaultControlInterval     = 2 * time.Second
	defaultControlTimeout      = time.Second
	defaultControlLANCeiling   = 10 * time.Millisecond
	defaultControlHistoryLimit = 4096
)

// ControlSample is one control endpoint's dial result at one instant.
// LANBand reports a refused dial at or below the configured LAN ceiling —
// the exact predicate the wave guard consumes.
type ControlSample struct {
	Endpoint string
	At       time.Time
	Outcome  string
	Latency  time.Duration
	LANBand  bool
}

// ControlRefusal identifies the control sample that degraded a pre-filter
// refusal. Endpoint + At is the sample identity the wave summary's M count
// deduplicates on.
type ControlRefusal struct {
	Endpoint string
	At       time.Time
}

// ControlDialGuard is the read-only query the probe wave performs for a
// refused pre-filter dial: was there a LAN-band control refusal in the
// window around t?
type ControlDialGuard interface {
	ControlRefusal(t time.Time) (ControlRefusal, bool)
}

// ControlOptions configures a ControlSampler. Zero durations fall back to
// the defaults; nil Dial/Now fall back to net.Dialer/time.Now.
type ControlOptions struct {
	Endpoints  []string
	Interval   time.Duration
	Timeout    time.Duration
	LANCeiling time.Duration
	// Dial is the TCP dial seam (fake dialer in tests).
	Dial dialFunc
	// Now is the clock seam for sample timestamps and dial latency (fake
	// clock in tests).
	Now func() time.Time
	// Tick, when non-nil, replaces the interval ticker in Run: each value
	// received triggers one sampling round; closing it ends Run (test seam).
	Tick <-chan time.Time
}

// ControlSampler is the long-lived, wave-independent control dialer. Run
// samples every configured endpoint once immediately and then once per
// interval; record/query are race-safe.
type ControlSampler struct {
	endpoints    []string
	interval     time.Duration
	timeout      time.Duration
	ceiling      time.Duration
	dial         dialFunc
	now          func() time.Time
	tick         <-chan time.Time
	historyLimit int

	mu      sync.Mutex
	samples []ControlSample // sorted by At, then Endpoint
}

// NewControlSampler builds a sampler from resolved options.
func NewControlSampler(opts ControlOptions) *ControlSampler {
	interval := opts.Interval
	if interval <= 0 {
		interval = defaultControlInterval
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultControlTimeout
	}
	ceiling := opts.LANCeiling
	if ceiling <= 0 {
		ceiling = defaultControlLANCeiling
	}
	dial := opts.Dial
	if dial == nil {
		var d net.Dialer
		dial = d.DialContext
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return &ControlSampler{
		endpoints:    slices.Clone(opts.Endpoints),
		interval:     interval,
		timeout:      timeout,
		ceiling:      ceiling,
		dial:         dial,
		now:          now,
		tick:         opts.Tick,
		historyLimit: defaultControlHistoryLimit,
	}
}

// Run blocks until ctx is canceled (or an injected tick channel closes),
// sampling all endpoints immediately and then once per interval. Every dial
// is bounded by the per-dial timeout and aborted by ctx; Run waits for all
// in-flight dials before returning, so no goroutine is left behind. A
// sampler with no endpoints returns immediately (the caller does not start
// one — the guard-disabled path).
func (s *ControlSampler) Run(ctx context.Context) {
	if len(s.endpoints) == 0 {
		return
	}
	s.sampleRound(ctx)
	var tick <-chan time.Time
	if s.tick != nil {
		tick = s.tick
	} else {
		ticker := time.NewTicker(s.interval)
		defer ticker.Stop()
		tick = ticker.C
	}
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-tick:
			if !ok || ctx.Err() != nil {
				return
			}
			s.sampleRound(ctx)
		}
	}
}

// sampleRound dials every endpoint once in parallel (bounded by the
// per-dial timeout) and records each completed sample.
func (s *ControlSampler) sampleRound(ctx context.Context) {
	var wg sync.WaitGroup
	for _, endpoint := range s.endpoints {
		wg.Add(1)
		go func(endpoint string) {
			defer wg.Done()
			sample, ok := dialControlSample(ctx, s.dial, s.now, endpoint, s.timeout, s.ceiling)
			if !ok {
				return
			}
			s.record(sample)
		}(endpoint)
	}
	wg.Wait()
}

// record inserts one sample keeping the history sorted by (At, Endpoint)
// and bounded to historyLimit samples.
func (s *ControlSampler) record(sample ControlSample) {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := sort.Search(len(s.samples), func(i int) bool {
		a := s.samples[i]
		if a.At.Equal(sample.At) {
			return a.Endpoint >= sample.Endpoint
		}
		return a.At.After(sample.At)
	})
	s.samples = slices.Insert(s.samples, idx, sample)
	if extra := len(s.samples) - s.historyLimit; extra > 0 {
		s.samples = slices.Delete(s.samples, 0, extra)
	}
}

// ControlRefusal reports the LAN-band refused control sample in the
// inclusive window [t-interval, t+interval]. Any LAN-band refusal in the
// window wins over non-refused samples; among several refusals the one
// closest to t is returned (tie: endpoint ascending, then earlier At).
func (s *ControlSampler) ControlRefusal(t time.Time) (ControlRefusal, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.samples) == 0 {
		return ControlRefusal{}, false
	}
	lo := t.Add(-s.interval)
	hi := t.Add(s.interval)
	start := sort.Search(len(s.samples), func(i int) bool {
		return !s.samples[i].At.Before(lo)
	})
	var best ControlSample
	found := false
	for _, sample := range s.samples[start:] {
		if sample.At.After(hi) {
			break
		}
		if !sample.LANBand {
			continue
		}
		if !found || controlRefusalCloser(sample, best, t) {
			best = sample
			found = true
		}
	}
	if !found {
		return ControlRefusal{}, false
	}
	return ControlRefusal{Endpoint: best.Endpoint, At: best.At}, true
}

// controlRefusalCloser orders two qualifying refusal samples for the
// deterministic tie-break: closest to t, then endpoint name ascending, then
// earlier timestamp.
func controlRefusalCloser(a, b ControlSample, t time.Time) bool {
	da, db := absDuration(a.At.Sub(t)), absDuration(b.At.Sub(t))
	if da != db {
		return da < db
	}
	if a.Endpoint != b.Endpoint {
		return a.Endpoint < b.Endpoint
	}
	return a.At.Before(b.At)
}

func absDuration(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

// controlRefusalKey is the M-dedup identity of one matched control refusal
// sample: endpoint + timestamp.
func controlRefusalKey(ref ControlRefusal) string {
	return ref.Endpoint + "@" + strconv.FormatInt(ref.At.UTC().UnixNano(), 10)
}

// controlOutcome maps one dial result to the closed outcome set:
// nil = ok, refused = refused, timeout = timeout, everything else = other.
func controlOutcome(err error) string {
	if err == nil {
		return ControlOutcomeOK
	}
	switch classifyDialFailure(err) {
	case dialClassRefused:
		return ControlOutcomeRefused
	case dialClassTimeout:
		return ControlOutcomeTimeout
	default:
		return ControlOutcomeOther
	}
}

// controlLANBand is the LAN-band refusal predicate: a refused dial at or
// below the inclusive ceiling (local RST p50 0.135 ms, gateway RST p50
// 1.708 ms; the 10 ms default ceiling brackets the observed LAN refusal
// band and stays orders of magnitude below the 18.7-50.2 ms remote band).
func controlLANBand(outcome string, latency, ceiling time.Duration) bool {
	return outcome == ControlOutcomeRefused && latency <= ceiling
}

// dialControlSample performs one control dial. It returns ok=false when the
// parent context was canceled (shutdown abort: not a sample). The per-dial
// timeout is classified as outcome timeout (parent still alive).
func dialControlSample(
	ctx context.Context, dial dialFunc, now func() time.Time,
	endpoint string, timeout, ceiling time.Duration,
) (ControlSample, bool) {
	if timeout <= 0 {
		timeout = defaultControlTimeout
	}
	if ceiling <= 0 {
		ceiling = defaultControlLANCeiling
	}
	if dial == nil {
		var d net.Dialer
		dial = d.DialContext
	}
	if now == nil {
		now = time.Now
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := now()
	conn, err := dial(dialCtx, "tcp", endpoint)
	if conn != nil {
		_ = conn.Close()
	}
	if ctx.Err() != nil {
		return ControlSample{}, false
	}
	at := now()
	latency := at.Sub(start)
	outcome := controlOutcome(err)
	return ControlSample{
		Endpoint: endpoint,
		At:       at,
		Outcome:  outcome,
		Latency:  latency,
		LANBand:  controlLANBand(outcome, latency, ceiling),
	}, true
}

// controlDialFunc is the once-dial seam: one endpoint in, its sample plus a
// completion flag out. ok == false means the parent context was canceled and
// no sample is recorded.
type controlDialFunc = func(ctx context.Context, endpoint string) (ControlSample, bool)

// ControlOnce dials every endpoint once for the read-only status
// diagnostic and returns the completed samples in endpoint order. A dial
// aborted by a canceled parent context yields no sample (never a zero-value
// placeholder). It writes nothing and never runs a wave.
func ControlOnce(ctx context.Context, endpoints []string, timeout, ceiling time.Duration) []ControlSample {
	return controlOnce(ctx, endpoints, func(ctx context.Context, endpoint string) (ControlSample, bool) {
		return dialControlSample(ctx, nil, nil, endpoint, timeout, ceiling)
	})
}

// controlOnce is the injectable once-dial body: completed samples are
// returned in endpoint order regardless of dial completion order, and an
// aborted dial (ok == false) is omitted.
func controlOnce(ctx context.Context, endpoints []string, dial controlDialFunc) []ControlSample {
	samples := make([]ControlSample, len(endpoints))
	collected := make([]bool, len(endpoints))
	var wg sync.WaitGroup
	for i, endpoint := range endpoints {
		wg.Add(1)
		go func(i int, endpoint string) {
			defer wg.Done()
			sample, ok := dial(ctx, endpoint)
			if ok {
				samples[i] = sample
				collected[i] = true
			}
		}(i, endpoint)
	}
	wg.Wait()
	out := make([]ControlSample, 0, len(endpoints))
	for i, sample := range samples {
		if collected[i] {
			out = append(out, sample)
		}
	}
	return out
}
