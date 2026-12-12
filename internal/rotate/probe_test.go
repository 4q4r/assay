package rotate

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"assay/internal/config"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// lockedBuffer is a goroutine-safe log sink for tests that read the event
// lines while the engine workers are still running.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestProbeRequestValidation pins §17.5: probe/extract requests are bounded
// and only http/https URLs are accepted; file:// and every other scheme is an
// SSRF rejection at construction.
func TestProbeRequestValidation(t *testing.T) {
	for _, raw := range []string{
		"file:///etc/passwd",
		"ftp://provider.test/quota",
		"provider.test/ping",
		"http:///no-host",
	} {
		_, err := newProbeRequest(&config.ProbeRequestConfig{URL: raw})
		require.Error(t, err, "%q must be rejected", raw)
	}

	request, err := newProbeRequest(&config.ProbeRequestConfig{URL: "https://provider.test/ping"})
	require.NoError(t, err)
	assert.Equal(t, http.MethodGet, request.Method)
	assert.Equal(t, probeDefaultTimeout, request.Timeout)
	assert.Equal(t, uint64(probeDefaultResponseBody), request.MaxResponseBody)

	custom, err := newProbeRequest(&config.ProbeRequestConfig{
		URL:             "http://provider.test/ping",
		Method:          "post",
		Timeout:         dur(time.Second),
		MaxResponseBody: byteSize(16),
		Headers:         map[string]string{"X-Probe": "1"},
	})
	require.NoError(t, err)
	assert.Equal(t, http.MethodPost, custom.Method)
	assert.Equal(t, time.Second, custom.Timeout)
	assert.Equal(t, uint64(16), custom.MaxResponseBody)
	assert.Equal(t, "1", custom.Headers["X-Probe"])

	absent, err := newProbeRequest(nil)
	require.NoError(t, err)
	assert.Nil(t, absent)
}

// TestProbeBodyCap pins max_response_body: the body is a bound, not an error,
// so an oversized response is truncated instead of failing the probe.
func TestProbeBodyCap(t *testing.T) {
	read, err := readBoundedBody(bytes.NewReader(bytes.Repeat([]byte("a"), 1<<20)), 1024)
	require.NoError(t, err)
	assert.Len(t, read, 1024)

	short, err := readBoundedBody(strings.NewReader("short"), 1<<20)
	require.NoError(t, err)
	assert.Equal(t, "short", string(short))

	huge, err := readBoundedBody(strings.NewReader("x"), ^uint64(0)>>1)
	require.NoError(t, err)
	assert.Equal(t, "x", string(huge))
}

// TestProbeNoRedirectsByDefault pins §6.5.4: the probe reads the response
// itself, so a 3xx is returned as its status and the Location is never
// followed. It also pins the proxy request shape: absolute-form URL plus the
// slot's Proxy-Authorization.
func TestProbeNoRedirectsByDefault(t *testing.T) {
	engine := policyConfigEngine(t, nil, nil, &engineFakeCore{}, EngineConfig{Slots: 2})
	client, server := net.Pipe()
	engine.dialProbe = func(context.Context, *Slot) (net.Conn, error) { return client, nil }

	type observation struct {
		url      string
		auth     string
		followed bool
	}
	seen := make(chan observation, 1)
	go func() {
		defer func() { _ = server.Close() }()
		reader := bufio.NewReader(server)
		request, err := http.ReadRequest(reader)
		if err != nil {
			seen <- observation{}
			return
		}
		observed := observation{
			url:  request.URL.String(),
			auth: request.Header.Get("Proxy-Authorization"),
		}
		_, _ = server.Write([]byte(
			"HTTP/1.1 302 Found\r\nLocation: http://evil.test/\r\nContent-Length: 0\r\n\r\n"))
		_ = server.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		if _, err := http.ReadRequest(reader); err == nil {
			observed.followed = true
		}
		seen <- observed
	}()

	slot := &Slot{Index: 0, User: "rot-0", Pass: "secret", OutboundTag: "pool-test-01"}
	result, err := engine.doProbe(context.Background(), slot, ProbeRequest{
		URL:             "http://provider.test/ping",
		Timeout:         time.Second,
		MaxResponseBody: 1024,
	})
	require.NoError(t, err)
	assert.Equal(t, http.StatusFound, result.Status)
	assert.Equal(t, "http://evil.test/", result.Headers.Get("Location"))

	observed := <-seen
	assert.False(t, observed.followed, "redirects are never followed")
	assert.Equal(t, "http://provider.test/ping", observed.url)
	assert.Equal(t, "Basic "+base64.StdEncoding.EncodeToString([]byte("rot-0:secret")), observed.auth)
}

// TestProbeTimeout pins request.timeout: a peer that never answers is cut off
// by the connection deadline instead of hanging the worker.
func TestProbeTimeout(t *testing.T) {
	engine := policyConfigEngine(t, nil, nil, &engineFakeCore{}, EngineConfig{Slots: 2})
	client, server := net.Pipe()
	defer func() { _ = server.Close() }()
	engine.dialProbe = func(context.Context, *Slot) (net.Conn, error) { return client, nil }

	start := time.Now()
	_, err := engine.doProbe(context.Background(), &Slot{User: "rot-0", Pass: "secret"}, ProbeRequest{
		URL:     "http://provider.test/slow",
		Timeout: 40 * time.Millisecond,
	})
	require.Error(t, err)
	assert.Less(t, time.Since(start), 2*time.Second, "the request timeout bounds the dial path")
}

// TestRateLimiterSpacing pins rate_per_sec: a fixed interval per request on
// the clock seam, and a disabled limiter never waits.
func TestRateLimiterSpacing(t *testing.T) {
	clock := newFakeClock()
	limiter := newRateLimiter(2)
	ctx := context.Background()

	require.NoError(t, limiter.wait(ctx, clock))
	assert.Equal(t, 0, clock.timersCreated(), "the first request takes the free slot")

	waited := make(chan error, 1)
	go func() { waited <- limiter.wait(ctx, clock) }()
	require.Eventually(t, func() bool { return clock.timersCreated() == 1 },
		2*time.Second, 5*time.Millisecond, "the second request waits one interval")
	select {
	case err := <-waited:
		require.NoError(t, err)
		t.Fatal("the second request bypassed the rate limit")
	default:
	}
	clock.Advance(500 * time.Millisecond)
	require.NoError(t, <-waited)

	var disabled *rateLimiter
	require.NoError(t, disabled.wait(ctx, clock))
	require.NoError(t, newRateLimiter(0).wait(ctx, clock))
}

// TestConcurrencyCap pins per-policy concurrency: the token channel blocks the
// next request until the holder releases.
func TestConcurrencyCap(t *testing.T) {
	policy := &Policy{Concurrency: 1}
	policy.prepareLimiters()
	require.NoError(t, policy.acquireConcurrency(context.Background()))

	acquired := make(chan struct{})
	go func() {
		if policy.acquireConcurrency(context.Background()) == nil {
			close(acquired)
		}
	}()
	select {
	case <-acquired:
		t.Fatal("the concurrency cap was bypassed")
	case <-time.After(50 * time.Millisecond):
	}

	policy.releaseConcurrency()
	select {
	case <-acquired:
	case <-time.After(2 * time.Second):
		t.Fatal("a released concurrency token did not admit the waiting request")
	}
	policy.releaseConcurrency()
}

// TestProbeReservedSlotNeverClientSlot pins §5.3: internal requests use the
// last probe_max_parallel slot indices, never the client channel, and the
// reserved budget is probe_max_parallel.
func TestProbeReservedSlotNeverClientSlot(t *testing.T) {
	engine := policyConfigEngine(t, newFakeClock(), nil, &engineFakeCore{}, EngineConfig{
		Slots:            3,
		ProbeMaxParallel: 1,
		PoolReturn:       "health",
		ReturnPolicies: []config.ReturnPolicyConfig{
			probeConfig("http://provider.test/ping", 1),
		},
	})
	engine.Update(twoNodeSelection(), nil, nil)
	assert.Equal(t, 2, cap(engine.free.free), "client capacity is slots - probe_max_parallel")
	assert.Equal(t, 1, cap(engine.probeSem), "the internal request budget is probe_max_parallel")
	assert.Equal(t, 1, cap(engine.reservedFree.free))

	first := engineAcquire(t, engine, "session-0")
	second := engineAcquire(t, engine, "session-1")
	assert.Equal(t, 0, first.Index)
	assert.Equal(t, 1, second.Index)

	var seen Slot
	engine.probeDo = func(_ context.Context, slot *Slot, _ ProbeRequest) (ProbeResult, error) {
		seen = *slot
		return ProbeResult{Status: http.StatusOK}, nil
	}
	result, err := engine.probeThrough(context.Background(), "key-a", "pool-test-01",
		ProbeRequest{URL: "http://provider.test/ping", Timeout: time.Second})
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, result.Status)
	assert.Equal(t, 2, seen.Index, "the request used the reserved slot")

	engine.mu.Lock()
	firstKey := engine.bindings[first.Index].key
	secondKey := engine.bindings[second.Index].key
	probeEpoch := engine.bindings[2].epoch
	engine.mu.Unlock()
	assert.Equal(t, "key-a", firstKey)
	assert.Equal(t, "key-b", secondKey)
	assert.Zero(t, probeEpoch, "the probe binding is cleared after the request")

	_, taken := engine.free.take()
	assert.False(t, taken, "the reserved slot never enters the client pool")
}

// TestProbeMatcherEvaluation pins that probe observations are evaluated by the
// same compiled Expr as trigger facts.
func TestProbeMatcherEvaluation(t *testing.T) {
	healthy := "systems normal"
	headerValue := "ok"
	match, err := Compile(config.RawExpr{
		All: []config.RawExpr{
			{StatusIn: []int{http.StatusOK}},
			{Header: &config.PredicateConfig{Name: "X-Health", ValueEquals: &headerValue}},
			{BodyContains: &healthy},
		},
	})
	require.NoError(t, err)

	passed := &ProbeResult{
		Status:     http.StatusOK,
		Headers:    http.Header{"X-Health": {"ok"}},
		BodyPrefix: []byte("all systems normal"),
		TTFB:       2 * time.Millisecond,
		Total:      3 * time.Millisecond,
	}
	assert.True(t, match.Eval(*factsFromProbe(passed)))

	failed := &ProbeResult{Status: http.StatusServiceUnavailable, Headers: passed.Headers, BodyPrefix: passed.BodyPrefix}
	assert.False(t, match.Eval(*factsFromProbe(failed)))

	assert.Nil(t, factsFromProbe(nil))
}

// TestProbeLogsNoPayload pins §6.5.8: event lines carry the policy, node tag,
// status and attempt — never the URL, request headers or response payload.
func TestProbeLogsNoPayload(t *testing.T) {
	logs := &lockedBuffer{}
	clock := newFakeClock()
	engine, err := New(EngineConfig{
		Slots:            3,
		MaxConns:         8,
		AcquireTimeout:   time.Second,
		ProbeMaxParallel: 1,
		PoolReturn:       "health",
		SecretFile:       engineSecretPath(t),
		ReturnPolicies: []config.ReturnPolicyConfig{
			probeConfig("http://provider.test/secret-path", 2),
		},
	}, EngineDeps{
		Core:   &engineFakeCore{},
		Clock:  clock,
		Random: &sequenceRandom{values: []float64{0.5}},
		LogOut: logs,
	})
	require.NoError(t, err)
	engine.probeDo = func(context.Context, *Slot, ProbeRequest) (ProbeResult, error) {
		return ProbeResult{
			Status:  http.StatusUnauthorized,
			Headers: http.Header{"Set-Cookie": {"session=topsecret"}},
		}, nil
	}
	engine.Update(twoNodeSelection(), nil, nil)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		engine.Run(ctx)
	}()

	slot := engineAcquire(t, engine, "session-0")
	engine.Release(slot)
	require.Eventually(t, func() bool { return engine.counters.ProbeAttempts.Load() >= 1 },
		2*time.Second, 5*time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after cancellation")
	}

	output := logs.String()
	require.Contains(t, output, "event=probe_attempt")
	assert.Contains(t, output, "attempt=1")
	assert.NotContains(t, output, "provider.test")
	assert.NotContains(t, output, "topsecret")
	assert.NotContains(t, output, "Set-Cookie")
}

// probeHopRecord is one dialed hop observed by the fake exit.
type probeHopRecord struct {
	url  string
	auth string
}

// probeRedirectHarness serves one bounded HTTP response per dialed connection
// and records every hop's absolute URL and proxy credentials.
func probeRedirectHarness(
	t *testing.T, respond func(hop int) string,
) (*Engine, <-chan probeHopRecord, *atomic.Int32) {
	t.Helper()
	engine := policyConfigEngine(t, nil, nil, &engineFakeCore{}, EngineConfig{Slots: 2})
	hops := make(chan probeHopRecord, probeMaxRedirects+2)
	var dialed atomic.Int32
	engine.dialProbe = func(context.Context, *Slot) (net.Conn, error) {
		client, server := net.Pipe()
		hop := int(dialed.Add(1) - 1)
		go func() {
			defer func() { _ = server.Close() }()
			request, err := http.ReadRequest(bufio.NewReader(server))
			if err != nil {
				return
			}
			hops <- probeHopRecord{
				url:  request.URL.String(),
				auth: request.Header.Get("Proxy-Authorization"),
			}
			_, _ = server.Write([]byte(respond(hop)))
		}()
		return client, nil
	}
	return engine, hops, &dialed
}

// TestProbeRedirectFollowedWhenEnabled pins follow_redirects: the first hop's
// Location is resolved and requested through the same reserved slot, and the
// final hop's response is the probe observation.
func TestProbeRedirectFollowedWhenEnabled(t *testing.T) {
	engine, hops, dialed := probeRedirectHarness(t, func(hop int) string {
		if hop == 0 {
			return "HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n"
		}
		return "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nokay"
	})

	result, err := engine.doProbe(context.Background(), &Slot{
		Index: 0, User: "rot-0", Pass: "secret", OutboundTag: "pool-test-01",
	}, ProbeRequest{
		URL:             "http://provider.test/start",
		Timeout:         time.Second,
		MaxResponseBody: 1024,
		FollowRedirects: true,
	})
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, result.Status)
	assert.Equal(t, "okay", string(result.BodyPrefix))
	assert.EqualValues(t, 2, dialed.Load(), "the redirect is followed once")

	first := <-hops
	second := <-hops
	assert.Equal(t, "http://provider.test/start", first.url)
	assert.Equal(t, "http://provider.test/next", second.url, "the relative Location is resolved")
	expectedAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("rot-0:secret"))
	assert.Equal(t, expectedAuth, first.auth)
	assert.Equal(t, expectedAuth, second.auth, "every hop uses the same reserved slot")
}

// TestProbeRedirectHopCap pins the bounded redirect loop: at most
// probeMaxRedirects hops, then the probe fails loudly instead of looping.
func TestProbeRedirectHopCap(t *testing.T) {
	engine, _, dialed := probeRedirectHarness(t, func(int) string {
		return "HTTP/1.1 302 Found\r\nLocation: http://provider.test/again\r\nContent-Length: 0\r\n\r\n"
	})

	_, err := engine.doProbe(context.Background(), &Slot{
		User: "rot-0", Pass: "secret",
	}, ProbeRequest{
		URL:             "http://provider.test/start",
		Timeout:         time.Second,
		FollowRedirects: true,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "exceeded")
	assert.EqualValues(t, probeMaxRedirects+1, dialed.Load(),
		"one initial request plus at most probeMaxRedirects followed hops")
}

// TestProbeBackoffTable pins §6.5.4 exponential backoff with the cap: 1s, 2s,
// 4s, backoff_max, backoff_max for attempts 1..5.
func TestProbeBackoffTable(t *testing.T) {
	policy := &Policy{Backoff: time.Second, BackoffMax: 8 * time.Second}
	random := &sequenceRandom{values: []float64{0.5}}
	cases := []struct {
		attempt int
		want    time.Duration
	}{
		{1, time.Second},
		{2, 2 * time.Second},
		{3, 4 * time.Second},
		{4, 8 * time.Second},
		{5, 8 * time.Second},
	}
	for _, testCase := range cases {
		assert.Equal(t, testCase.want, policy.probeBackoff(testCase.attempt, random),
			"attempt %d", testCase.attempt)
	}
}

// TestProbeBackoffJitterBounds pins the ±20% jitter around the exponential
// delay and the cap that bounds the jittered result.
func TestProbeBackoffJitterBounds(t *testing.T) {
	policy := &Policy{Backoff: time.Second, BackoffMax: 8 * time.Second}

	assert.Equal(t, 800*time.Millisecond,
		policy.probeBackoff(1, &sequenceRandom{values: []float64{0}}),
		"float 0 samples -20%")
	assert.Equal(t, 1200*time.Millisecond,
		policy.probeBackoff(1, &sequenceRandom{values: []float64{1}}),
		"float 1 samples +20%")

	assert.Equal(t, 6400*time.Millisecond,
		policy.probeBackoff(4, &sequenceRandom{values: []float64{0}}),
		"the jittered delay starts from the capped exponential value")
	assert.Equal(t, 8*time.Second,
		policy.probeBackoff(4, &sequenceRandom{values: []float64{1}}),
		"backoff_max bounds the jittered result")
}
