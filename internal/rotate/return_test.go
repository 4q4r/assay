package rotate

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"assay/internal/config"
	"assay/internal/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- deterministic seams -------------------------------------------------

// fakeClock is the deterministic Clock for return-policy tests: NewTimer
// records the deadline, Advance fires every due timer. It is safe for the
// scheduler goroutine and the test goroutine.
type fakeClock struct {
	mu      sync.Mutex
	now     time.Time
	timers  []*fakeTimer
	created int
}

type fakeTimer struct {
	clock   *fakeClock
	at      time.Time
	ch      chan time.Time
	stopped bool
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

//nolint:ireturn // the Clock interface requires returning the Timer seam type.
func (c *fakeClock) NewTimer(after time.Duration) Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.created++
	timer := &fakeTimer{clock: c, at: c.now.Add(after), ch: make(chan time.Time, 1)}
	c.timers = append(c.timers, timer)
	return timer
}

func (c *fakeClock) timersCreated() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.created
}

func (c *fakeClock) Advance(after time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(after)
	now := c.now
	var due []*fakeTimer
	remaining := c.timers[:0]
	for _, timer := range c.timers {
		switch {
		case timer.stopped:
		case !timer.at.After(now):
			due = append(due, timer)
		default:
			remaining = append(remaining, timer)
		}
	}
	c.timers = remaining
	c.mu.Unlock()
	for _, timer := range due {
		select {
		case timer.ch <- timer.at:
		default:
		}
	}
}

func (t *fakeTimer) C() <-chan time.Time { return t.ch }

func (t *fakeTimer) Stop() bool {
	t.clock.mu.Lock()
	defer t.clock.mu.Unlock()
	if t.stopped {
		return false
	}
	t.stopped = true
	return true
}

// sequenceRandom returns the configured values in order and repeats the last.
type sequenceRandom struct {
	mu     sync.Mutex
	values []float64
	next   int
}

func (r *sequenceRandom) Float64() float64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.values) == 0 {
		return 0.5
	}
	value := r.values[min(r.next, len(r.values)-1)]
	r.next++
	return value
}

// --- fixtures ------------------------------------------------------------

func dur(value time.Duration) config.Duration { return config.Duration{Duration: value} }

func byteSize(size uint64) config.ByteSize { return config.ByteSize{Bytes: size} }

func fixedConfig(name string, cooldown, maximum time.Duration) config.ReturnPolicyConfig {
	return config.ReturnPolicyConfig{
		Name:     name,
		Kind:     "fixed",
		Cooldown: dur(cooldown),
		Max:      dur(maximum),
	}
}

func probeConfig(url string, attempts int) config.ReturnPolicyConfig {
	return config.ReturnPolicyConfig{
		Name:         "health",
		Kind:         "probe",
		Attempts:     attempts,
		Concurrency:  1,
		RatePerSec:   1000,
		OnExhausted:  "evict",
		Backoff:      dur(time.Second),
		BackoffMax:   dur(8 * time.Second),
		InitialDelay: dur(0),
		Request: &config.ProbeRequestConfig{
			URL:             url,
			Timeout:         dur(2 * time.Second),
			MaxResponseBody: byteSize(64 << 10),
		},
		Match: &config.RawExpr{StatusIn: []int{200}},
	}
}

func extractConfig(extract *config.ExtractPolicyConfig) config.ReturnPolicyConfig {
	return config.ReturnPolicyConfig{
		Name:      "provider",
		Kind:      "extract",
		From:      "trigger",
		OnMissing: "evict",
		Extract:   extract,
	}
}

func policyConfigEngine(
	t *testing.T,
	clock Clock,
	random Random,
	core CoreAPI,
	cfg EngineConfig,
) *Engine {
	t.Helper()
	if cfg.SecretFile == "" {
		cfg.SecretFile = engineSecretPath(t)
	}
	if cfg.Slots == 0 {
		cfg.Slots = 2
	}
	if cfg.MaxConns == 0 {
		cfg.MaxConns = cfg.Slots * 4
	}
	if cfg.AcquireTimeout == 0 {
		cfg.AcquireTimeout = time.Second
	}
	engine, err := New(cfg, EngineDeps{Core: core, Clock: clock, Random: random})
	require.NoError(t, err)
	return engine
}

func twoNodeSelection() *model.Selection {
	return engineSelection(
		engineNode("pool-test-01", "key-a", 10),
		engineNode("pool-test-02", "key-b", 20),
	)
}

func stateOf(t *testing.T, engine *Engine, key string) (nodeState, bool) {
	t.Helper()
	engine.mu.Lock()
	defer engine.mu.Unlock()
	index, ok := engine.indexByKey[key]
	if !ok || index >= len(engine.states) {
		return nodeState{}, false
	}
	return engine.states[index], true
}

func refreshAt(engine *Engine, now time.Time) {
	engine.mu.Lock()
	engine.refreshCoolingLocked(now)
	engine.mu.Unlock()
}

// --- fixed and cycle -----------------------------------------------------

// TestFixedJitterBounds pins §6.5.3: jitter is uniform in [-jitter,+jitter],
// sampled per release, and the raw value stays inside the bounds.
func TestFixedJitterBounds(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	policy := &Policy{
		Name:     "short",
		Kind:     PolicyFixed,
		Cooldown: 10 * time.Second,
		Jitter:   2 * time.Second,
	}

	low := policy.fixedDue(now, &sequenceRandom{values: []float64{0}})
	high := policy.fixedDue(now, &sequenceRandom{values: []float64{1}})
	middle := policy.fixedDue(now, &sequenceRandom{values: []float64{0.5}})

	assert.Equal(t, now.Add(8*time.Second), low, "float 0 samples -jitter")
	assert.Equal(t, now.Add(12*time.Second), high, "float 1 samples +jitter")
	assert.Equal(t, now.Add(10*time.Second), middle, "float 0.5 samples the centre")
	assert.False(t, low.Before(now.Add(8*time.Second)))
	assert.False(t, high.After(now.Add(12*time.Second)))
}

// TestFixedClamps pins the clamp order of §6.5.3: jitter, then max(min, due),
// then min(max, due); max = 0 means no upper clamp and a past due is now.
func TestFixedClamps(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	random := &sequenceRandom{values: []float64{0.5}}

	minimum := &Policy{Kind: PolicyFixed, Cooldown: time.Second, Min: 5 * time.Second}
	assert.Equal(t, now.Add(5*time.Second), minimum.fixedDue(now, random), "min raises a short cooldown")

	maximum := &Policy{Kind: PolicyFixed, Cooldown: 10 * time.Second, Max: 6 * time.Second}
	assert.Equal(t, now.Add(6*time.Second), maximum.fixedDue(now, random), "max lowers a long cooldown")

	both := &Policy{Kind: PolicyFixed, Cooldown: 4 * time.Second, Min: 5 * time.Second, Max: 5 * time.Second}
	assert.Equal(t, now.Add(5*time.Second), both.fixedDue(now, random), "min == max pins the due time")

	immediate := &Policy{Kind: PolicyFixed}
	assert.Equal(t, now, immediate.fixedDue(now, random), "a zero cooldown is due now")
}

// TestCycleLap pins the built-in cycle policy: a node returns on the next
// cursor lap, never before every unused node has been assigned once.
func TestCycleLap(t *testing.T) {
	engine := policyConfigEngine(t, nil, nil, &engineFakeCore{}, EngineConfig{Slots: 1})
	engine.Update(twoNodeSelection(), nil, nil)

	first := engineAcquire(t, engine, "session-0")
	require.Equal(t, "pool-test-01", first.OutboundTag)
	engine.Release(first)

	second := engineAcquire(t, engine, "session-1")
	require.Equal(t, "pool-test-02", second.OutboundTag)
	engine.Release(second)

	third := engineAcquire(t, engine, "session-2")
	assert.Equal(t, "pool-test-01", third.OutboundTag, "the second lap re-enables the cycle-cooled node")
	assert.Equal(t, uint64(1), engine.counters.Cycles.Load())

	state, ok := stateOf(t, engine, "key-a")
	require.True(t, ok)
	require.NotNil(t, state.plan.Policy)
	assert.Equal(t, PolicyCycle, state.plan.Policy.Kind)
	assert.True(t, state.plan.Due.IsZero(), "cycle cooling has no explicit deadline")
}

// --- policy resolution ---------------------------------------------------

// TestPolicyPrecedence pins §6.5.2: a trigger override applies to that release
// only, a clean release uses the pool policy, and no policy means cycle.
func TestPolicyPrecedence(t *testing.T) {
	clock := newFakeClock()
	engine := policyConfigEngine(t, clock, &sequenceRandom{values: []float64{0.5}}, &engineFakeCore{}, EngineConfig{
		Slots:      1,
		PoolReturn: "pool-short",
		ReturnPolicies: []config.ReturnPolicyConfig{
			fixedConfig("pool-short", 30*time.Second, 0),
			fixedConfig("trigger-short", 5*time.Second, 0),
		},
		TriggerReturns: map[string]string{"captcha": "trigger-short"},
	})
	engine.Update(engineSelection(
		engineNode("pool-test-01", "key-a", 10),
		engineNode("pool-test-02", "key-b", 20),
		engineNode("pool-test-03", "key-c", 30),
	), nil, nil)

	slot := engineAcquire(t, engine, "session-0")
	require.Equal(t, "pool-test-01", slot.OutboundTag)

	rotated, err := engine.Rotate(context.Background(), slot, "captcha")
	require.NoError(t, err)
	require.Equal(t, "pool-test-02", rotated.OutboundTag)

	state, ok := stateOf(t, engine, "key-a")
	require.True(t, ok)
	require.NotNil(t, state.plan.Policy)
	assert.Equal(t, "trigger-short", state.plan.Policy.Name, "the trigger policy wins for its release")
	assert.Equal(t, clock.Now().Add(5*time.Second), state.plan.Due)

	rotated, err = engine.Rotate(context.Background(), rotated, "unknown-trigger")
	require.NoError(t, err)
	require.Equal(t, "pool-test-03", rotated.OutboundTag)
	state, ok = stateOf(t, engine, "key-b")
	require.True(t, ok)
	require.NotNil(t, state.plan.Policy)
	assert.Equal(t, "pool-short", state.plan.Policy.Name,
		"an unknown trigger falls through to the pool policy")
	assert.Equal(t, clock.Now().Add(30*time.Second), state.plan.Due)

	engine.Release(rotated)
	state, ok = stateOf(t, engine, "key-c")
	require.True(t, ok)
	assert.Equal(t, "pool-short", state.plan.Policy.Name,
		"a clean release uses the pool policy")

	defaults := policyConfigEngine(t, clock, nil, &engineFakeCore{}, EngineConfig{Slots: 1})
	defaults.Update(twoNodeSelection(), nil, nil)
	clean := engineAcquire(t, defaults, "session-0")
	defaults.Release(clean)
	state, ok = stateOf(t, defaults, "key-a")
	require.True(t, ok)
	require.NotNil(t, state.plan.Policy)
	assert.Equal(t, PolicyCycle, state.plan.Policy.Kind, "with no named policy the release is cycle")
}

// TestUnknownPolicyReferenceFailsLoudly pins the constructor contract: a
// missing or wrong-kind reference is an error, never a silent re-validation or
// a fallback.
func TestUnknownPolicyReferenceFailsLoudly(t *testing.T) {
	secret := engineSecretPath(t)
	cases := []struct {
		name     string
		cfg      EngineConfig
		contains string
	}{
		{
			name: "pool reference",
			cfg: EngineConfig{
				Slots: 2, MaxConns: 8, AcquireTimeout: time.Second, SecretFile: secret,
				PoolReturn: "missing",
			},
			contains: "missing",
		},
		{
			name: "trigger reference",
			cfg: EngineConfig{
				Slots: 2, MaxConns: 8, AcquireTimeout: time.Second, SecretFile: secret,
				TriggerReturns: map[string]string{"captcha": "missing"},
			},
			contains: "missing",
		},
		{
			name: "chain step reference",
			cfg: EngineConfig{
				Slots: 2, MaxConns: 8, AcquireTimeout: time.Second, SecretFile: secret,
				ReturnPolicies: []config.ReturnPolicyConfig{
					{Name: "combo", Kind: "chain", Steps: []string{"missing"}},
				},
			},
			contains: "missing",
		},
		{
			name: "fallback kind",
			cfg: EngineConfig{
				Slots: 3, MaxConns: 8, AcquireTimeout: time.Second, SecretFile: secret,
				ProbeMaxParallel: 1,
				ReturnPolicies: []config.ReturnPolicyConfig{
					func() config.ReturnPolicyConfig {
						extract := extractConfig(&config.ExtractPolicyConfig{
							Source: "header", Name: "Retry-After", Format: "retry_after", Scope: "node",
						})
						extract.OnMissing = "fallback"
						extract.Fallback = "health"
						return extract
					}(),
					probeConfig("http://example.test/ping", 1),
				},
				TriggerReturns: map[string]string{"trig": "provider"},
			},
			contains: "fallback",
		},
		{
			name: "chain of chains",
			cfg: EngineConfig{
				Slots: 2, MaxConns: 8, AcquireTimeout: time.Second, SecretFile: secret,
				ReturnPolicies: []config.ReturnPolicyConfig{
					{Name: "inner", Kind: "chain", Steps: []string{"short"}},
					{Name: "outer", Kind: "chain", Steps: []string{"inner"}},
					fixedConfig("short", time.Second, 0),
				},
			},
			contains: "inner",
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := New(testCase.cfg, EngineDeps{Core: &engineFakeCore{}})
			require.Error(t, err, "a broken reference must not construct an engine")
			assert.Contains(t, err.Error(), testCase.contains)
		})
	}

	// A valid chain resolves and applies its first step.
	engine := policyConfigEngine(t, nil, nil, &engineFakeCore{}, EngineConfig{
		Slots:      1,
		PoolReturn: "combo",
		ReturnPolicies: []config.ReturnPolicyConfig{
			{Name: "combo", Kind: "chain", Steps: []string{"short"}},
			fixedConfig("short", 2*time.Second, 0),
		},
	})
	engine.Update(twoNodeSelection(), nil, nil)
	slot := engineAcquire(t, engine, "session-0")
	engine.Release(slot)
	state, ok := stateOf(t, engine, "key-a")
	require.True(t, ok)
	require.NotNil(t, state.plan.Policy)
	assert.Equal(t, PolicyChain, state.plan.Policy.Kind)
	assert.Equal(t, 0, state.plan.Step)
}

// --- extract -------------------------------------------------------------

func triggerFacts(headers http.Header, body string) *Facts {
	if headers == nil {
		headers = http.Header{}
	}
	return &Facts{Status: 200, Headers: headers, BodyPrefix: []byte(body)}
}

// TestExtractTriggerHeaderBody pins §6.5.5: from=trigger reads the response
// that fired the trigger, from a case-insensitive header or a body selector.
func TestExtractTriggerHeaderBody(t *testing.T) {
	now := newFakeClock().Now()

	headerPolicy := &Policy{
		Name: "provider", Kind: PolicyExtract, From: "trigger", OnMissing: "evict",
		Extract: &extractSpec{source: "header", name: "Retry-After", format: "retry_after", scope: "node"},
	}
	plan := headerPolicy.Plan(PlanContext{Now: now, TriggerFacts: triggerFacts(http.Header{
		"retry-after": {"90"},
	}, "")})
	require.Equal(t, ReturnCool, plan.Action)
	assert.Equal(t, now.Add(90*time.Second), plan.Due)

	jsonPolicy := &Policy{
		Name: "provider", Kind: PolicyExtract, From: "trigger", OnMissing: "evict",
		Extract: &extractSpec{
			source: "body", jsonPath: []pathSegment{{name: "data"}, {name: "retry_after"}},
			format: "duration", scope: "node",
		},
	}
	plan = jsonPolicy.Plan(PlanContext{Now: now, TriggerFacts: triggerFacts(nil, `{"data":{"retry_after":"2m"}}`)})
	require.Equal(t, ReturnCool, plan.Action)
	assert.Equal(t, now.Add(2*time.Minute), plan.Due)

	regexPolicy := &Policy{
		Name: "provider", Kind: PolicyExtract, From: "trigger", OnMissing: "evict",
		Extract: &extractSpec{
			source: "body", regex: mustRegex(t, `retry_after=(\d+)`), format: "duration", scope: "node",
		},
	}
	plan = regexPolicy.Plan(PlanContext{Now: now, TriggerFacts: triggerFacts(nil, "retry_after=120")})
	require.Equal(t, ReturnCool, plan.Action)
	assert.Equal(t, now.Add(120*time.Second), plan.Due)

	// Engine integration: RotateWithFacts carries the trigger response.
	engine := policyConfigEngine(t, newFakeClock(), nil, &engineFakeCore{}, EngineConfig{
		Slots:            3,
		ProbeMaxParallel: 1,
		TriggerReturns:   map[string]string{"trig": "provider"},
		ReturnPolicies: []config.ReturnPolicyConfig{
			extractConfig(&config.ExtractPolicyConfig{
				Source: "header", Name: "Retry-After", Format: "retry_after", Scope: "node",
			}),
		},
	})
	engine.Update(twoNodeSelection(), nil, nil)
	slot := engineAcquire(t, engine, "session-0")
	_, err := engine.RotateWithFacts(context.Background(), slot, "trig",
		triggerFacts(http.Header{"Retry-After": {"45"}}, ""))
	require.NoError(t, err)
	state, ok := stateOf(t, engine, "key-a")
	require.True(t, ok)
	require.NotNil(t, state.plan.Policy)
	assert.Equal(t, "provider", state.plan.Policy.Name)
	assert.Equal(t, engine.clock.Now().Add(45*time.Second), state.plan.Due)
}

// TestExtractConfiguredRequest pins from=request: the policy issues its own
// bounded request through the node and applies the parsed instant.
func TestExtractConfiguredRequest(t *testing.T) {
	clock := newFakeClock()
	reset := clock.Now().Add(60 * time.Second).Unix()
	var mu sync.Mutex
	var seenSlot *Slot

	engine := policyConfigEngine(t, clock, nil, &engineFakeCore{}, EngineConfig{
		Slots:            3,
		ProbeMaxParallel: 1,
		PoolReturn:       "provider",
		ReturnPolicies: []config.ReturnPolicyConfig{{
			Name:      "provider",
			Kind:      "extract",
			From:      "request",
			OnMissing: "evict",
			Extract: &config.ExtractPolicyConfig{
				Source: "header", Name: "X-RateLimit-Reset", Format: "unix", Scope: "node",
				Min: dur(0), Max: dur(0), ClockSkew: dur(5 * time.Second), MaxClockSkew: dur(24 * time.Hour),
			},
			Request: &config.ProbeRequestConfig{
				URL:             "http://provider.test/quota",
				Timeout:         dur(time.Second),
				MaxResponseBody: byteSize(1024),
			},
		}},
	})
	engine.probeDo = func(_ context.Context, slot *Slot, _ ProbeRequest) (ProbeResult, error) {
		mu.Lock()
		copied := *slot
		seenSlot = &copied
		mu.Unlock()
		return ProbeResult{
			Status:  http.StatusOK,
			Headers: http.Header{"X-Ratelimit-Reset": {strconvFormatInt(reset)}},
		}, nil
	}
	engine.Update(twoNodeSelection(), nil, nil)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go engine.Run(ctx)

	slot := engineAcquire(t, engine, "session-0")
	engine.Release(slot)

	require.Eventually(t, func() bool {
		state, ok := stateOf(t, engine, "key-a")
		return ok && state.status == nodeCooling && !state.plan.Due.IsZero() &&
			state.plan.Due.Equal(time.Unix(reset, 0))
	}, 2*time.Second, 10*time.Millisecond, "the extract request applies the parsed instant")

	mu.Lock()
	defer mu.Unlock()
	require.NotNil(t, seenSlot)
	assert.GreaterOrEqual(t, seenSlot.Index, 2, "the request used a reserved slot")
	assert.Equal(t, "pool-test-01", seenSlot.OutboundTag)
}

func strconvFormatInt(value int64) string {
	return json.Number(fmtInt(value)).String()
}

func fmtInt(value int64) string {
	if value == 0 {
		return "0"
	}
	var digits [20]byte
	index := len(digits)
	for value > 0 {
		index--
		digits[index] = byte('0' + value%10)
		value /= 10
	}
	return string(digits[index:])
}

func mustRegex(t *testing.T, pattern string) *regexpWrapper {
	t.Helper()
	compiled, err := compileExtractRegex(pattern)
	require.NoError(t, err)
	return compiled
}

// TestExtractFormats pins every accepted §6.5.5 format.
func TestExtractFormats(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	spec := func(format string) *extractSpec {
		return &extractSpec{format: format, clockSkew: 5 * time.Second, maxClockSkew: 24 * time.Hour}
	}

	cases := []struct {
		format string
		raw    string
		want   time.Time
	}{
		{"duration", "90s", now.Add(90 * time.Second)},
		{"duration", "90", now.Add(90 * time.Second)},
		{"retry_after", "120", now.Add(120 * time.Second)},
		{"retry_after", now.Add(3 * time.Hour).Format(http.TimeFormat), now.Add(3 * time.Hour)},
		{"unix", "1893456000", time.Unix(1893456000, 0)},
		{"unix", "1893456000000", time.Unix(1893456000, 0)},
		{"rfc3339", now.Add(2 * time.Hour).Format(time.RFC3339), now.Add(2 * time.Hour)},
		{"http_date", now.Add(4 * time.Hour).Format(http.TimeFormat), now.Add(4 * time.Hour)},
	}
	for _, testCase := range cases {
		t.Run(testCase.format+" "+testCase.raw, func(t *testing.T) {
			parsed, err := parseInstant(testCase.raw, spec(testCase.format), now)
			require.NoError(t, err)
			assert.True(t, parsed.Equal(testCase.want), "parsed %s as %s, want %s",
				testCase.raw, parsed, testCase.want)
		})
	}

	// Unix milliseconds are only recognised at/above 1e12.
	milliseconds, err := parseInstant("999999999999", spec("unix"), now)
	require.NoError(t, err)
	assert.True(t, milliseconds.Equal(time.Unix(999999999999, 0)),
		"a sub-1e12 value is seconds")
}

// TestExtractMalformed pins the failure semantics: missing values, bad
// formats, clock skew, min/max clamps, past instants and the two on_missing
// branches.
func TestExtractMalformed(t *testing.T) {
	now := newFakeClock().Now()
	fallback := &Policy{Name: "short", Kind: PolicyFixed, Cooldown: 20 * time.Second}
	spec := &extractSpec{
		source: "header", name: "Retry-After", format: "retry_after", scope: "node",
		clockSkew: 5 * time.Second, maxClockSkew: 24 * time.Hour,
	}

	base := func() *Policy {
		return &Policy{
			Name: "provider", Kind: PolicyExtract, From: "trigger",
			OnMissing: "fallback", Fallback: fallback, Extract: spec,
		}
	}

	missing := base().Plan(PlanContext{Now: now, TriggerFacts: triggerFacts(nil, "")})
	require.Equal(t, ReturnCool, missing.Action)
	assert.Equal(t, now.Add(20*time.Second), missing.Due, "a missing header takes the fixed fallback")

	unparsable := base().Plan(PlanContext{Now: now, TriggerFacts: triggerFacts(http.Header{
		"Retry-After": {"not-a-date"},
	}, "")})
	require.Equal(t, ReturnCool, unparsable.Action)
	assert.Equal(t, now.Add(20*time.Second), unparsable.Due)
	assert.Equal(t, "unparsable", unparsable.Reason)

	skewed := base().Plan(PlanContext{Now: now, TriggerFacts: triggerFacts(http.Header{
		"Retry-After": {now.Add(72 * time.Hour).Format(http.TimeFormat)},
	}, "")})
	require.Equal(t, ReturnCool, skewed.Action)
	assert.Equal(t, now.Add(20*time.Second), skewed.Due, "a far-future absolute date is malformed")
	assert.Equal(t, "clock_skew", skewed.Reason)

	evict := &Policy{
		Name: "provider", Kind: PolicyExtract, From: "trigger", OnMissing: "evict", Extract: spec,
	}
	evicted := evict.Plan(PlanContext{Now: now, TriggerFacts: triggerFacts(nil, "")})
	assert.Equal(t, ReturnEvict, evicted.Action)
	assert.Equal(t, "missing_header", evicted.Reason)

	clampSpec := &extractSpec{
		source: "header", name: "Retry-After", format: "retry_after", scope: "node",
		min: 30 * time.Second, max: 60 * time.Second,
		clockSkew: 5 * time.Second, maxClockSkew: 24 * time.Hour,
	}
	clampPolicy := &Policy{
		Name: "provider", Kind: PolicyExtract, From: "trigger", OnMissing: "evict", Extract: clampSpec,
	}
	below := clampPolicy.Plan(PlanContext{Now: now, TriggerFacts: triggerFacts(http.Header{
		"Retry-After": {"5"},
	}, "")})
	assert.Equal(t, now.Add(30*time.Second), below.Due, "min raises a short delay")
	above := clampPolicy.Plan(PlanContext{Now: now, TriggerFacts: triggerFacts(http.Header{
		"Retry-After": {"600"},
	}, "")})
	assert.Equal(t, now.Add(60*time.Second), above.Due, "max lowers a long delay")

	past := base().Plan(PlanContext{Now: now, TriggerFacts: triggerFacts(http.Header{
		"Retry-After": {now.Add(-time.Hour).Format(http.TimeFormat)},
	}, "")})
	require.Equal(t, ReturnCool, past.Action)
	assert.Equal(t, now, past.Due, "a past instant clamps to now")

	jsonSpec := &extractSpec{
		source: "body", jsonPath: []pathSegment{{name: "data", indices: []int{0}}},
		format: "duration", scope: "node", clockSkew: 5 * time.Second, maxClockSkew: 24 * time.Hour,
	}
	jsonPolicy := &Policy{
		Name: "provider", Kind: PolicyExtract, From: "trigger", OnMissing: "evict", Extract: jsonSpec,
	}
	missingPath := jsonPolicy.Plan(PlanContext{Now: now, TriggerFacts: triggerFacts(nil, `{"data":[]}`)})
	assert.Equal(t, ReturnEvict, missingPath.Action)
	assert.Equal(t, "missing_path", missingPath.Reason)
}

// TestExtractScopeGates pins §6.5.5 scope semantics: node cools only itself;
// pool/global install gates keyed by (scope, gate) that block every pick.
func TestExtractScopeGates(t *testing.T) {
	clock := newFakeClock()
	engine := policyConfigEngine(t, clock, nil, &engineFakeCore{}, EngineConfig{
		Slots:            3,
		ProbeMaxParallel: 1,
		PoolReturn:       "provider",
		ReturnPolicies: []config.ReturnPolicyConfig{
			extractConfig(&config.ExtractPolicyConfig{
				Source: "header", Name: "Retry-After", Format: "retry_after", Scope: "pool", Gate: "provider-a",
			}),
		},
		TriggerReturns: map[string]string{"trig": "provider"},
	})
	engine.Update(engineSelection(
		engineNode("pool-test-01", "key-a", 10),
		engineNode("pool-test-02", "key-b", 20),
		engineNode("pool-test-03", "key-c", 30),
	), nil, nil)

	slot := engineAcquire(t, engine, "session-0")
	_, err := engine.RotateWithFacts(context.Background(), slot, "trig",
		triggerFacts(http.Header{"Retry-After": {"60"}}, ""))
	require.NoError(t, err)

	engine.mu.Lock()
	due, gated := engine.gates[gateKey{Scope: "pool", Gate: "provider-a"}]
	engine.mu.Unlock()
	require.True(t, gated, "the pool scope installs a gate")
	assert.Equal(t, clock.Now().Add(60*time.Second), due)

	// The gate blocks every pick, even nodes that are otherwise available.
	_, err = engine.Acquire(context.Background(), "session-1")
	require.ErrorIs(t, err, ErrExhausted)
	engine.mu.Lock()
	assert.Equal(t, uint64(1), engine.counters.GateHits.Load())
	engine.mu.Unlock()

	// Past the gate the nodes are pickable again without an explicit release.
	clock.Advance(61 * time.Second)
	refreshAt(engine, clock.Now())
	next := engineAcquire(t, engine, "session-2")
	assert.NotEmpty(t, next.OutboundTag)

	// Node scope: only the released node is blocked.
	nodeScoped := policyConfigEngine(t, clock, nil, &engineFakeCore{}, EngineConfig{
		Slots:            3,
		ProbeMaxParallel: 1,
		PoolReturn:       "provider",
		ReturnPolicies: []config.ReturnPolicyConfig{
			extractConfig(&config.ExtractPolicyConfig{
				Source: "header", Name: "Retry-After", Format: "retry_after", Scope: "node",
			}),
		},
		TriggerReturns: map[string]string{"trig": "provider"},
	})
	nodeScoped.Update(twoNodeSelection(), nil, nil)
	held := engineAcquire(t, nodeScoped, "session-0")
	_, err = nodeScoped.RotateWithFacts(context.Background(), held, "trig",
		triggerFacts(http.Header{"Retry-After": {"60"}}, ""))
	require.NoError(t, err)
	nodeScoped.mu.Lock()
	_, gated = nodeScoped.gates[gateKey{Scope: "pool", Gate: "provider-a"}]
	nodeScoped.mu.Unlock()
	assert.False(t, gated, "node scope installs no gate")
}

// TestChainOrderAndShortCircuit pins §6.5.2 chain semantics: steps run in
// order, the node returns only after all pass, and a terminal failure follows
// on_failure without starting the remaining steps.
func TestChainOrderAndShortCircuit(t *testing.T) {
	clock := newFakeClock()
	var mu sync.Mutex
	var requests []string

	engine := policyConfigEngine(t, clock, nil, &engineFakeCore{}, EngineConfig{
		Slots:            3,
		ProbeMaxParallel: 1,
		PoolReturn:       "combo",
		ReturnPolicies: []config.ReturnPolicyConfig{
			{
				Name: "combo", Kind: "chain",
				Steps:     []string{"short", "health", "slow"},
				OnFailure: "fallback",
			},
			fixedConfig("short", 5*time.Second, 0),
			probeConfig("http://provider.test/health", 1),
			fixedConfig("slow", 5*time.Second, 0),
			fixedConfig("fallback", 30*time.Second, 0),
		},
	})
	engine.probeDo = func(_ context.Context, _ *Slot, request ProbeRequest) (ProbeResult, error) {
		mu.Lock()
		requests = append(requests, request.URL)
		mu.Unlock()
		return ProbeResult{Status: http.StatusInternalServerError}, nil
	}
	engine.Update(twoNodeSelection(), nil, nil)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go engine.Run(ctx)

	slot := engineAcquire(t, engine, "session-0")
	engine.Release(slot)

	state, ok := stateOf(t, engine, "key-a")
	require.True(t, ok)
	require.NotNil(t, state.plan.Policy)
	assert.Equal(t, "combo", state.plan.Policy.Name)
	assert.Equal(t, 0, state.plan.Step, "the chain starts at its first step")
	assert.Equal(t, clock.Now().Add(5*time.Second), state.plan.Due, "fixed step runs first")

	clock.Advance(5 * time.Second)
	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(requests) == 1
	}, 2*time.Second, 10*time.Millisecond, "the probe step starts after the fixed step")

	require.Eventually(t, func() bool {
		current, ok := stateOf(t, engine, "key-a")
		return ok && current.plan.Policy != nil && current.plan.Policy.Name == "fallback" &&
			!current.plan.Due.IsZero()
	}, 2*time.Second, 10*time.Millisecond, "a failed terminal step applies on_failure")

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, []string{"http://provider.test/health"}, requests,
		"short-circuit: the step after the failure is never started")
}

// TestNodeRemovedWhileCooling pins §13.3: a node dropped by a wave while
// cooling is not resurrected by a stale scheduler entry; a later re-admission
// starts available (runtime cooling state is not persisted in memory).
func TestNodeRemovedWhileCooling(t *testing.T) {
	clock := newFakeClock()
	engine := policyConfigEngine(t, clock, nil, &engineFakeCore{}, EngineConfig{
		Slots:      1,
		PoolReturn: "short",
		ReturnPolicies: []config.ReturnPolicyConfig{
			fixedConfig("short", 30*time.Second, 0),
		},
	})
	engine.Update(twoNodeSelection(), nil, nil)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go engine.Run(ctx)

	slot := engineAcquire(t, engine, "session-0")
	engine.Release(slot)

	engine.Update(engineSelection(engineNode("pool-test-02", "key-b", 20)), nil, nil)
	_, ok := stateOf(t, engine, "key-a")
	assert.False(t, ok, "the removed key has no state")

	clock.Advance(31 * time.Second)
	clock.Advance(time.Second)
	refreshAt(engine, clock.Now())
	_, ok = stateOf(t, engine, "key-a")
	assert.False(t, ok, "the scheduler did not resurrect the removed node")

	engine.Update(twoNodeSelection(), nil, nil)
	state, ok := stateOf(t, engine, "key-a")
	require.True(t, ok)
	assert.Equal(t, nodeAvailable, state.status,
		"a runtime cooling deadline does not survive removal")
}

// TestNodeReaddedBeforePersistedDeadline pins §6.5.6: a deadline loaded from
// the state file resumes cooling when the key reappears, and it is clamped to
// the policy max.
func TestNodeReaddedBeforePersistedDeadline(t *testing.T) {
	clock := newFakeClock()
	dir := t.TempDir()
	due := clock.Now().Add(90 * time.Second)
	writeStateFile(t, filepath.Join(dir, "return-state.json"), stateDisk{
		Version: 1,
		SavedAt: clock.Now(),
		Nodes:   []stateNode{{Key: "key-a", DueAt: due, Policy: "short"}},
	})

	engine := policyConfigEngine(t, clock, nil, &engineFakeCore{}, EngineConfig{
		Slots:        1,
		StateFileDir: dir,
		PoolReturn:   "short",
		ReturnPolicies: []config.ReturnPolicyConfig{
			fixedConfig("short", time.Second, 0),
		},
	})
	engine.Update(twoNodeSelection(), nil, nil)

	state, ok := stateOf(t, engine, "key-a")
	require.True(t, ok)
	assert.Equal(t, nodeCooling, state.status, "the persisted deadline resumes cooling")
	assert.True(t, state.plan.Due.Equal(due))

	slot := engineAcquire(t, engine, "session-0")
	assert.Equal(t, "pool-test-02", slot.OutboundTag,
		"a node inside its persisted deadline is never picked")
	engine.Release(slot)

	clock.Advance(91 * time.Second)
	refreshAt(engine, clock.Now())
	reacquired := engineAcquire(t, engine, "session-1")
	assert.Equal(t, "pool-test-01", reacquired.OutboundTag,
		"the node returns once the persisted deadline passes")
}

func writeStateFile(t *testing.T, path string, disk stateDisk) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	raw, err := json.Marshal(disk)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, raw, 0o600))
}

// --- probe ---------------------------------------------------------------

// TestProbePassFailBackoffEvictTimeout pins §6.5.4: a passing probe returns
// the node, a failing one backs off, exhausted attempts evict, and a timeout
// counts as a failure.
func TestProbePassFailBackoffEvictTimeout(t *testing.T) {
	clock := newFakeClock()
	var mu sync.Mutex
	results := []ProbeResult{
		{Status: http.StatusInternalServerError},
		{Status: http.StatusInternalServerError},
	}
	engine := policyConfigEngine(t, clock, &sequenceRandom{values: []float64{0.5}}, &engineFakeCore{},
		EngineConfig{
			Slots:            3,
			ProbeMaxParallel: 1,
			PoolReturn:       "health",
			ReturnPolicies:   []config.ReturnPolicyConfig{probeConfig("http://provider.test/ping", 2)},
		})
	engine.probeDo = func(_ context.Context, _ *Slot, _ ProbeRequest) (ProbeResult, error) {
		mu.Lock()
		defer mu.Unlock()
		result := results[0]
		results = results[1:]
		return result, nil
	}
	engine.Update(twoNodeSelection(), nil, nil)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go engine.Run(ctx)

	slot := engineAcquire(t, engine, "session-0")
	engine.Release(slot)

	require.Eventually(t, func() bool {
		return engine.counters.ProbeAttempts.Load() == 1
	}, 2*time.Second, 10*time.Millisecond, "the first probe attempt runs at once")

	state, ok := stateOf(t, engine, "key-a")
	require.True(t, ok)
	assert.Equal(t, nodeCooling, state.status)
	require.NotNil(t, state.plan.Policy)
	assert.Equal(t, 1, state.attempt)
	assert.Equal(t, clock.Now().Add(time.Second), state.plan.Due, "backoff doubles per attempt")

	clock.Advance(time.Second)
	require.Eventually(t, func() bool {
		return engine.counters.ProbeAttempts.Load() == 2
	}, 2*time.Second, 10*time.Millisecond, "the second attempt runs after the backoff")

	require.Eventually(t, func() bool {
		state, ok := stateOf(t, engine, "key-a")
		return ok && state.status == nodeRemoved
	}, 2*time.Second, 10*time.Millisecond, "exhausted attempts evict the node")
	assert.Equal(t, uint64(2), engine.counters.ProbeFailures.Load())

	// A passing probe returns the node.
	passClock := newFakeClock()
	passEngine := policyConfigEngine(t, passClock, nil, &engineFakeCore{}, EngineConfig{
		Slots:            3,
		ProbeMaxParallel: 1,
		PoolReturn:       "health",
		ReturnPolicies:   []config.ReturnPolicyConfig{probeConfig("http://provider.test/ping", 2)},
	})
	passEngine.probeDo = func(context.Context, *Slot, ProbeRequest) (ProbeResult, error) {
		return ProbeResult{Status: http.StatusOK}, nil
	}
	passEngine.Update(twoNodeSelection(), nil, nil)
	passCtx, passCancel := context.WithCancel(context.Background())
	defer passCancel()
	go passEngine.Run(passCtx)

	passSlot := engineAcquire(t, passEngine, "session-0")
	passEngine.Release(passSlot)
	require.Eventually(t, func() bool {
		state, ok := stateOf(t, passEngine, "key-a")
		return ok && state.status == nodeAvailable
	}, 2*time.Second, 10*time.Millisecond, "a passing probe returns the node")

	// A transport timeout is a probe failure.
	timeoutClock := newFakeClock()
	timeoutEngine := policyConfigEngine(t, timeoutClock, nil, &engineFakeCore{}, EngineConfig{
		Slots:            3,
		ProbeMaxParallel: 1,
		PoolReturn:       "health",
		ReturnPolicies:   []config.ReturnPolicyConfig{probeConfig("http://provider.test/ping", 1)},
	})
	timeoutEngine.probeDo = func(context.Context, *Slot, ProbeRequest) (ProbeResult, error) {
		return ProbeResult{}, context.DeadlineExceeded
	}
	timeoutEngine.Update(twoNodeSelection(), nil, nil)
	timeoutCtx, timeoutCancel := context.WithCancel(context.Background())
	defer timeoutCancel()
	go timeoutEngine.Run(timeoutCtx)

	timeoutSlot := engineAcquire(t, timeoutEngine, "session-0")
	timeoutEngine.Release(timeoutSlot)
	require.Eventually(t, func() bool {
		state, ok := stateOf(t, timeoutEngine, "key-a")
		return ok && state.status == nodeRemoved
	}, 2*time.Second, 10*time.Millisecond, "a timeout counts as a failed attempt")
}

// logEngine builds an engine whose §6.5.8 event lines go to a locked buffer.
func logEngine(t *testing.T, clock Clock, random Random, cfg EngineConfig) (*Engine, *lockedBuffer) {
	t.Helper()
	logs := &lockedBuffer{}
	if cfg.SecretFile == "" {
		cfg.SecretFile = engineSecretPath(t)
	}
	if cfg.Slots == 0 {
		cfg.Slots = 2
	}
	if cfg.MaxConns == 0 {
		cfg.MaxConns = cfg.Slots * 4
	}
	if cfg.AcquireTimeout == 0 {
		cfg.AcquireTimeout = time.Second
	}
	engine, err := New(cfg, EngineDeps{
		Core: &engineFakeCore{}, Clock: clock, Random: random, LogOut: logs,
	})
	require.NoError(t, err)
	return engine, logs
}

// TestExtractFailLoggedOnFallback pins R48: an on_missing="fallback" plan is
// counted and logged as an extraction failure even though the node cools.
func TestExtractFailLoggedOnFallback(t *testing.T) {
	clock := newFakeClock()
	engine, logs := logEngine(t, clock, &sequenceRandom{values: []float64{0.5}}, EngineConfig{
		Slots: 2, ProbeMaxParallel: 1,
		PoolReturn: "provider",
		ReturnPolicies: []config.ReturnPolicyConfig{
			{
				Name: "provider", Kind: "extract", From: "trigger",
				OnMissing: "fallback", Fallback: "default",
				Extract: &config.ExtractPolicyConfig{
					Source: "header", Name: "Retry-After",
					Format: "retry_after", Scope: "node",
				},
			},
			fixedConfig("default", 30*time.Second, 0),
		},
	})
	engine.Update(twoNodeSelection(), nil, nil)

	slot := engineAcquire(t, engine, "session-0")
	engine.Release(slot)

	assert.Contains(t, logs.String(),
		"event=extract_fail node=pool-test-01 policy=provider reason=missing_value")
	assert.Equal(t, uint64(1), engine.counters.ExtractFailures.Load())

	state, ok := stateOf(t, engine, "key-a")
	require.True(t, ok)
	assert.Equal(t, nodeCooling, state.status, "the fallback still cools the node")
	require.NotNil(t, state.plan.Policy)
	assert.Equal(t, "default", state.plan.Policy.Name)
}

// TestExtractFailLoggedOnTrigger pins R48 for the release-path evict branch: a
// trigger-sourced extract failure is counted and logged before the node drops.
func TestExtractFailLoggedOnTrigger(t *testing.T) {
	clock := newFakeClock()
	engine, logs := logEngine(t, clock, &sequenceRandom{values: []float64{0.5}}, EngineConfig{
		Slots: 2, ProbeMaxParallel: 1,
		PoolReturn: "provider",
		ReturnPolicies: []config.ReturnPolicyConfig{
			extractConfig(&config.ExtractPolicyConfig{
				Source: "header", Name: "Retry-After",
				Format: "retry_after", Scope: "node",
			}),
		},
	})
	engine.Update(twoNodeSelection(), nil, nil)

	slot := engineAcquire(t, engine, "session-0")
	engine.Release(slot)

	assert.Contains(t, logs.String(),
		"event=extract_fail node=pool-test-01 policy=provider reason=missing_value")
	assert.Equal(t, uint64(1), engine.counters.ExtractFailures.Load())
	state, ok := stateOf(t, engine, "key-a")
	require.True(t, ok)
	assert.Equal(t, nodeRemoved, state.status)
}

// TestAwaitingPlanIsNotExtractFailure pins R54: issuing the configured
// from=request extract request is the normal plan, not an extraction failure.
// A clean release leaves the counter at zero and logs no extract_fail line; a
// real failure afterwards is then counted exactly once, not twice.
func TestAwaitingPlanIsNotExtractFailure(t *testing.T) {
	clock := newFakeClock()
	var calls atomic.Int32
	engine, logs := logEngine(t, clock, &sequenceRandom{values: []float64{0.5}}, EngineConfig{
		Slots: 2, ProbeMaxParallel: 1,
		PoolReturn: "provider",
		ReturnPolicies: []config.ReturnPolicyConfig{
			{
				Name: "provider", Kind: "extract", From: "request",
				Extract: &config.ExtractPolicyConfig{
					Source: "header", Name: "X-Ratelimit-Reset",
					Format: "unix", Scope: "node",
				},
				Request: &config.ProbeRequestConfig{
					URL: "http://provider.test/quota", Timeout: dur(time.Second),
				},
			},
		},
	})
	engine.probeDo = func(context.Context, *Slot, ProbeRequest) (ProbeResult, error) {
		if calls.Add(1) == 1 {
			return ProbeResult{
				Status: http.StatusOK,
				Headers: http.Header{"X-Ratelimit-Reset": {
					strconv.FormatInt(clock.Now().Add(10*time.Second).Unix(), 10),
				}},
			}, nil
		}
		return ProbeResult{Status: http.StatusOK}, nil
	}
	engine.Update(engineSelection(engineNode("pool-test-01", "key-a", 10)), nil, nil)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go engine.Run(ctx)

	slot := engineAcquire(t, engine, "session-0")
	engine.Release(slot)

	due := clock.Now().Add(10 * time.Second)
	require.Eventually(t, func() bool {
		state, ok := stateOf(t, engine, "key-a")
		return ok && state.status == nodeCooling && state.plan.Due.Equal(due)
	}, 2*time.Second, 5*time.Millisecond, "the successful extract response is applied")

	assert.Equal(t, uint64(0), engine.counters.ExtractFailures.Load(),
		"issuing the extract request is not an extraction failure")
	assert.NotContains(t, logs.String(), "event=extract_fail")

	require.Eventually(t, func() bool { return clock.timersCreated() >= 1 },
		2*time.Second, 5*time.Millisecond, "the extract deadline is armed")
	clock.Advance(10 * time.Second)
	require.Eventually(t, func() bool {
		state, ok := stateOf(t, engine, "key-a")
		return ok && state.status == nodeAvailable
	}, 2*time.Second, 5*time.Millisecond, "the successful extract returns the node")

	// A real extraction failure afterwards is counted exactly once. Gate on
	// the log line, not the counter: recordExtractFailureLocked increments
	// ExtractFailures before it writes the line under e.mu, so a visible line
	// proves the increment already happened, while an observed counter alone
	// can still precede the log write.
	slot = engineAcquire(t, engine, "session-0")
	engine.Release(slot)
	require.Eventually(t, func() bool {
		return strings.Contains(logs.String(),
			"event=extract_fail node=pool-test-01 policy=provider reason=missing_header")
	}, 2*time.Second, 5*time.Millisecond, "the real failure is logged")
	assert.Equal(t, uint64(1), engine.counters.ExtractFailures.Load())
	assert.Equal(t, 1, strings.Count(logs.String(), "event=extract_fail"),
		"one failing attempt yields exactly one failure event")
}

// TestExtractFailLoggedOnChainStep pins R48 for a chain step: a failed extract
// step is counted and logged before the chain's on_failure branch runs.
func TestExtractFailLoggedOnChainStep(t *testing.T) {
	clock := newFakeClock()
	engine, logs := logEngine(t, clock, &sequenceRandom{values: []float64{0.5}}, EngineConfig{
		Slots: 2, ProbeMaxParallel: 1,
		PoolReturn: "provider-chain",
		ReturnPolicies: []config.ReturnPolicyConfig{
			{Name: "provider-chain", Kind: "chain", Steps: []string{"quota"}, OnFailure: "evict"},
			{
				Name: "quota", Kind: "extract", From: "request",
				Extract: &config.ExtractPolicyConfig{
					Source: "header", Name: "Retry-After",
					Format: "retry_after", Scope: "node",
				},
				Request: &config.ProbeRequestConfig{
					URL: "http://provider.test/quota", Timeout: dur(time.Second),
				},
			},
		},
	})
	engine.probeDo = func(context.Context, *Slot, ProbeRequest) (ProbeResult, error) {
		return ProbeResult{Status: http.StatusOK}, nil
	}
	engine.Update(twoNodeSelection(), nil, nil)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go engine.Run(ctx)

	slot := engineAcquire(t, engine, "session-0")
	engine.Release(slot)

	// Gate on the log line: recordExtractFailureLocked increments the counter
	// before it writes the line under e.mu, so waiting for the line orders the
	// counter assertion behind it; waiting on the counter alone races the log.
	require.Eventually(t, func() bool {
		return strings.Contains(logs.String(),
			"event=extract_fail node=pool-test-01 policy=quota reason=missing_header")
	}, 2*time.Second, 5*time.Millisecond, "the chain step failure is logged")
	assert.Equal(t, uint64(1), engine.counters.ExtractFailures.Load(),
		"the chain step failure is counted")
	require.Eventually(t, func() bool {
		state, ok := stateOf(t, engine, "key-a")
		return ok && state.status == nodeRemoved
	}, 2*time.Second, 5*time.Millisecond, "the chain's on_failure evicts the node")
}

// TestPoolExhaustedLoggedOnAcquire pins R46 site (a): Acquire logs the ring
// counts and the next return when no node is available.
func TestPoolExhaustedLoggedOnAcquire(t *testing.T) {
	clock := newFakeClock()
	engine, logs := logEngine(t, clock, &sequenceRandom{values: []float64{0.5}}, EngineConfig{
		Slots:      2,
		PoolReturn: "short",
		ReturnPolicies: []config.ReturnPolicyConfig{
			fixedConfig("short", 30*time.Second, 0),
		},
	})
	engine.Update(engineSelection(engineNode("pool-test-01", "key-a", 10)), nil, nil)

	first := engineAcquire(t, engine, "session-0")
	require.NotNil(t, first)

	_, err := engine.Acquire(context.Background(), "session-1")
	require.ErrorIs(t, err, ErrExhausted)
	assert.Contains(t, logs.String(),
		"event=pool_exhausted available=0 in_use=1 cooling=0")
	assert.Contains(t, logs.String(), "next_return=-")
}

// TestPoolExhaustedLoggedOnFreeSlotExhaustion pins R56: the free-slot timeout
// path logs the ring counts even though the pick path never ran, so it reports
// the still-available node the pick path would have taken.
func TestPoolExhaustedLoggedOnFreeSlotExhaustion(t *testing.T) {
	clock := newFakeClock()
	engine, logs := logEngine(t, clock, &sequenceRandom{values: []float64{0.5}}, EngineConfig{
		Slots:      1,
		PoolReturn: "short",
		ReturnPolicies: []config.ReturnPolicyConfig{
			fixedConfig("short", 30*time.Second, 0),
		},
	})
	engine.Update(twoNodeSelection(), nil, nil)

	held := engineAcquire(t, engine, "session-0")
	require.NotNil(t, held)

	done := make(chan error, 1)
	go func() {
		_, err := engine.Acquire(context.Background(), "session-1")
		done <- err
	}()
	require.Eventually(t, func() bool { return clock.timersCreated() >= 1 },
		2*time.Second, 5*time.Millisecond, "the free-slot wait is armed")
	clock.Advance(time.Second)

	require.ErrorIs(t, <-done, ErrExhausted)
	assert.Contains(t, logs.String(),
		"event=pool_exhausted available=1 in_use=1 cooling=0",
		"the free-slot path sees the available node the pick path never reached")
	assert.Contains(t, logs.String(), "next_return=-")
}

// TestPoolExhaustedLoggedOnRotate pins R46 site (b): a Rotate that cannot pick
// the next node logs the same §6.5.8 exhaustion line.
func TestPoolExhaustedLoggedOnRotate(t *testing.T) {
	clock := newFakeClock()
	engine, logs := logEngine(t, clock, &sequenceRandom{values: []float64{0.5}}, EngineConfig{
		Slots:      1,
		PoolReturn: "short",
		ReturnPolicies: []config.ReturnPolicyConfig{
			fixedConfig("short", 30*time.Second, 0),
		},
	})
	engine.Update(engineSelection(engineNode("pool-test-01", "key-a", 10)), nil, nil)

	slot := engineAcquire(t, engine, "session-0")
	_, err := engine.Rotate(context.Background(), slot, "")
	require.ErrorIs(t, err, ErrExhausted)
	assert.Contains(t, logs.String(),
		"event=pool_exhausted available=0 in_use=1 cooling=0")
	assert.Contains(t, logs.String(), "next_return=-")
}

// TestNodeReturnedLogsCooledMs pins R51: node_returned carries the measured
// cooling duration in milliseconds.
func TestNodeReturnedLogsCooledMs(t *testing.T) {
	clock := newFakeClock()
	engine, logs := logEngine(t, clock, &sequenceRandom{values: []float64{0.5}}, EngineConfig{
		Slots:      1,
		PoolReturn: "short",
		ReturnPolicies: []config.ReturnPolicyConfig{
			fixedConfig("short", 5*time.Second, 0),
		},
	})
	engine.Update(twoNodeSelection(), nil, nil)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go engine.scheduler.run(ctx)

	slot := engineAcquire(t, engine, "session-0")
	engine.Release(slot)
	require.Eventually(t, func() bool { return clock.timersCreated() >= 1 },
		2*time.Second, 5*time.Millisecond, "the fixed deadline is armed")

	// R55: a snapshot publish while the node cools must not erase the cooling
	// start, so the later return still measures the whole cooling window.
	engine.Update(twoNodeSelection(), nil, nil)

	clock.Advance(5 * time.Second)
	require.Eventually(t, func() bool {
		state, ok := stateOf(t, engine, "key-a")
		return ok && state.status == nodeAvailable
	}, 2*time.Second, 5*time.Millisecond, "the scheduler returns the node")

	assert.Contains(t, logs.String(),
		"event=node_returned node=pool-test-01 policy=short cooled_ms=5000")
}
