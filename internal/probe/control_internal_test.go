package probe

import (
	"context"
	"errors"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeClock is the deterministic clock seam for the control-dial tests.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func requireGoroutinesAtMost(t *testing.T, limit int, msg string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		got := runtime.NumGoroutine()
		if got <= limit {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: %d goroutines, want <= %d", msg, got, limit)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// TestDialControlSampleClassification pins the closed outcome set
// (ok/refused/timeout/other) and the LAN-band ceiling boundaries (just
// below, exactly at, just above the inclusive ceiling) through the injected
// dialer and fake clock — no real network.
func TestDialControlSampleClassification(t *testing.T) {
	base := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	const ceiling = 10 * time.Millisecond
	cases := []struct {
		name        string
		err         error
		latency     time.Duration
		wantOutcome string
		wantLAN     bool
	}{
		{"ok", nil, 500 * time.Microsecond, ControlOutcomeOK, false},
		{"refused just below ceiling", syscall.ECONNREFUSED, ceiling - time.Nanosecond, ControlOutcomeRefused, true},
		{"refused at ceiling", syscall.ECONNREFUSED, ceiling, ControlOutcomeRefused, true},
		{"refused just above ceiling", syscall.ECONNREFUSED, ceiling + time.Nanosecond, ControlOutcomeRefused, false},
		{"timeout", os.ErrDeadlineExceeded, ceiling - time.Nanosecond, ControlOutcomeTimeout, false},
		{"other", errors.New("boom"), ceiling - time.Nanosecond, ControlOutcomeOther, false},
		{"dns is other", &net.DNSError{Err: "no such host"}, time.Millisecond, ControlOutcomeOther, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clock := &fakeClock{t: base}
			dial := func(_ context.Context, _, _ string) (net.Conn, error) {
				clock.Advance(tc.latency)
				return nil, tc.err
			}
			sample, ok := dialControlSample(
				context.Background(), dial, clock.Now, "ctl.example:443", time.Second, ceiling)
			require.True(t, ok)
			assert.Equal(t, "ctl.example:443", sample.Endpoint)
			assert.Equal(t, tc.wantOutcome, sample.Outcome)
			assert.Equal(t, tc.latency, sample.Latency)
			assert.Equal(t, base.Add(tc.latency), sample.At)
			assert.Equal(t, tc.wantLAN, sample.LANBand)
		})
	}
}

// TestDialControlSampleShutdownAbortIsNotASample pins the teardown rule: a
// dial aborted by parent context cancellation produces no sample.
func TestDialControlSampleShutdownAbortIsNotASample(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	dial := func(context.Context, string, string) (net.Conn, error) {
		return nil, syscall.ECONNREFUSED
	}
	_, ok := dialControlSample(ctx, dial, time.Now, "ctl.example:443", time.Second, 10*time.Millisecond)
	assert.False(t, ok, "a shutdown-aborted dial must not record a sample")
}

// TestControlSamplerWindowEdges pins the inclusive window [t-interval,
// t+interval]: a LAN-band refusal exactly on either edge hits; one nanosecond
// beyond misses; a non-refused sample in the window never matches.
func TestControlSamplerWindowEdges(t *testing.T) {
	const interval = 2 * time.Second
	s := NewControlSampler(ControlOptions{
		Endpoints:  []string{"a.example:443"},
		Interval:   interval,
		LANCeiling: 10 * time.Millisecond,
	})
	t0 := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	s.record(ControlSample{
		Endpoint: "a.example:443",
		At:       t0,
		Outcome:  ControlOutcomeRefused,
		Latency:  2 * time.Millisecond,
		LANBand:  true,
	})

	for _, tc := range []struct {
		name  string
		query time.Time
		hit   bool
	}{
		{"exact sample instant", t0, true},
		{"at upper edge", t0.Add(interval), true},
		{"past upper edge", t0.Add(interval + time.Nanosecond), false},
		{"at lower edge", t0.Add(-interval), true},
		{"past lower edge", t0.Add(-interval - time.Nanosecond), false},
		{"outside window far", t0.Add(24 * time.Hour), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ref, ok := s.ControlRefusal(tc.query)
			assert.Equal(t, tc.hit, ok)
			if tc.hit {
				assert.Equal(t, ControlRefusal{Endpoint: "a.example:443", At: t0}, ref)
			}
		})
	}

	// A non-LAN-band sample (ok or a refused-at-WAN-latency sample) never
	// matches even inside the window.
	nonLAN := NewControlSampler(ControlOptions{
		Endpoints:  []string{"b.example:443", "c.example:443"},
		Interval:   interval,
		LANCeiling: 10 * time.Millisecond,
	})
	nonLAN.record(ControlSample{
		Endpoint: "b.example:443",
		At:       t0,
		Outcome:  ControlOutcomeOK,
		Latency:  time.Millisecond,
		LANBand:  false,
	})
	nonLAN.record(ControlSample{
		Endpoint: "c.example:443",
		At:       t0,
		Outcome:  ControlOutcomeRefused,
		Latency:  40 * time.Millisecond,
		LANBand:  false,
	})
	_, ok := nonLAN.ControlRefusal(t0)
	assert.False(t, ok)
	_, ok = nonLAN.ControlRefusal(t0.Add(30 * time.Second))
	assert.False(t, ok)
}

// TestControlSamplerTwoEndpointPrecedence pins the disagreement rules: any
// LAN-band refusal in the window wins over another endpoint's ok; among
// several qualifying refusals the closest to the query instant wins, ties
// break by endpoint name ascending then earlier timestamp.
func TestControlSamplerTwoEndpointPrecedence(t *testing.T) {
	const interval = 2 * time.Second
	t0 := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	newSampler := func() *ControlSampler {
		return NewControlSampler(ControlOptions{
			Endpoints:  []string{"a.example:443", "b.example:443"},
			Interval:   interval,
			LANCeiling: 10 * time.Millisecond,
		})
	}

	t.Run("refusal wins over other endpoint ok", func(t *testing.T) {
		s := newSampler()
		s.record(ControlSample{Endpoint: "a.example:443", At: t0, Outcome: ControlOutcomeOK})
		s.record(ControlSample{
			Endpoint: "b.example:443", At: t0, Outcome: ControlOutcomeRefused,
			Latency: 2 * time.Millisecond, LANBand: true,
		})
		ref, ok := s.ControlRefusal(t0)
		require.True(t, ok)
		assert.Equal(t, "b.example:443", ref.Endpoint)
	})

	t.Run("closest refusal wins", func(t *testing.T) {
		s := newSampler()
		s.record(ControlSample{
			Endpoint: "a.example:443", At: t0.Add(time.Second), Outcome: ControlOutcomeRefused,
			Latency: 2 * time.Millisecond, LANBand: true,
		})
		s.record(ControlSample{
			Endpoint: "b.example:443", At: t0.Add(200 * time.Millisecond), Outcome: ControlOutcomeRefused,
			Latency: 2 * time.Millisecond, LANBand: true,
		})
		ref, ok := s.ControlRefusal(t0)
		require.True(t, ok)
		assert.Equal(t, "b.example:443", ref.Endpoint)
	})

	t.Run("equal distance tie breaks by endpoint ascending", func(t *testing.T) {
		s := newSampler()
		s.record(ControlSample{
			Endpoint: "b.example:443", At: t0.Add(-500 * time.Millisecond), Outcome: ControlOutcomeRefused,
			Latency: 2 * time.Millisecond, LANBand: true,
		})
		s.record(ControlSample{
			Endpoint: "a.example:443", At: t0.Add(500 * time.Millisecond), Outcome: ControlOutcomeRefused,
			Latency: 2 * time.Millisecond, LANBand: true,
		})
		ref, ok := s.ControlRefusal(t0)
		require.True(t, ok)
		assert.Equal(t, "a.example:443", ref.Endpoint)
	})
}

// TestControlSamplerHistoryBounded pins the bounded history: insertions stay
// sorted and the oldest samples drop past historyLimit.
func TestControlSamplerHistoryBounded(t *testing.T) {
	s := NewControlSampler(ControlOptions{Endpoints: []string{"a.example:443"}, Interval: time.Second})
	s.historyLimit = 3
	t0 := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	for i := range 5 {
		s.record(ControlSample{
			Endpoint: "a.example:443",
			At:       t0.Add(time.Duration(5-i) * time.Second), // inserted out of order
			Outcome:  ControlOutcomeOK,
		})
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	require.Len(t, s.samples, 3)
	for i, sample := range s.samples {
		assert.Equal(t, t0.Add(time.Duration(i+3)*time.Second), sample.At, "sorted and oldest timestamps dropped")
	}
}

// TestControlSamplerRunTickAndCleanShutdown drives Run deterministically
// through the injected tick channel + fake dialer/clock: immediate round,
// one tick round, ctx cancel shutdown, no leftover goroutines.
func TestControlSamplerRunTickAndCleanShutdown(t *testing.T) {
	base := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	clock := &fakeClock{t: base}
	dial := func(_ context.Context, _, address string) (net.Conn, error) {
		clock.Advance(time.Millisecond)
		if address == "a.example:443" {
			return nil, syscall.ECONNREFUSED
		}
		return nil, nil
	}
	tick := make(chan time.Time)
	s := NewControlSampler(ControlOptions{
		Endpoints:  []string{"a.example:443", "b.example:443"},
		Interval:   time.Second,
		Timeout:    time.Second,
		LANCeiling: 10 * time.Millisecond,
		Dial:       dial,
		Now:        clock.Now,
		Tick:       tick,
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	baseG := runtime.NumGoroutine()
	go func() {
		s.Run(ctx)
		close(done)
	}()

	require.Eventually(t, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return len(s.samples) == 2
	}, 2*time.Second, time.Millisecond, "immediate first round records both endpoints")

	// The refused endpoint's sample is LAN-band; the ok endpoint is not.
	s.mu.Lock()
	first := append([]ControlSample(nil), s.samples...)
	s.mu.Unlock()
	byEndpoint := map[string]ControlSample{}
	for _, sample := range first {
		byEndpoint[sample.Endpoint] = sample
	}
	assert.Equal(t, ControlOutcomeRefused, byEndpoint["a.example:443"].Outcome)
	assert.True(t, byEndpoint["a.example:443"].LANBand)
	assert.Equal(t, ControlOutcomeOK, byEndpoint["b.example:443"].Outcome)
	assert.False(t, byEndpoint["b.example:443"].LANBand)
	ref, ok := s.ControlRefusal(byEndpoint["a.example:443"].At)
	require.True(t, ok)
	assert.Equal(t, "a.example:443", ref.Endpoint)

	tick <- clock.Now()
	require.Eventually(t, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return len(s.samples) == 4
	}, 2*time.Second, time.Millisecond, "one tick triggers one more round")

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("sampler Run did not return after ctx cancel")
	}
	requireGoroutinesAtMost(t, baseG, "no goroutine survives Run")
}

// TestControlSamplerRunRaceAndConcurrentQueries is the race/leak pin: a
// short-interval real ticker drives rounds while concurrent query goroutines
// hammer ControlRefusal; cancel shuts the sampler down cleanly.
func TestControlSamplerRunRaceAndConcurrentQueries(t *testing.T) {
	var dialCalls atomic.Int64
	dial := func(context.Context, string, string) (net.Conn, error) {
		dialCalls.Add(1)
		runtime.Gosched()
		return nil, syscall.ECONNREFUSED
	}
	s := NewControlSampler(ControlOptions{
		Endpoints:  []string{"a.example:443", "b.example:443"},
		Interval:   time.Millisecond,
		Timeout:    50 * time.Millisecond,
		LANCeiling: 10 * time.Millisecond,
		Dial:       dial,
	})
	runtime.GC()
	baseG := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		s.Run(ctx)
		close(done)
	}()

	var queries sync.WaitGroup
	for range 4 {
		queries.Go(func() {
			for i := range 100 {
				_, _ = s.ControlRefusal(time.Now().Add(time.Duration(i) * time.Millisecond))
				runtime.Gosched()
			}
		})
	}
	require.Eventually(t, func() bool { return dialCalls.Load() >= 8 },
		2*time.Second, time.Millisecond, "the real ticker keeps sampling")
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("sampler Run did not return after ctx cancel")
	}
	queries.Wait()
	requireGoroutinesAtMost(t, baseG, "no goroutine survives Run")
}

// TestControlSamplerRunNoEndpointsReturnsImmediately pins the guard-disabled
// path: an endpointless sampler does not spin or block.
func TestControlSamplerRunNoEndpointsReturnsImmediately(t *testing.T) {
	s := NewControlSampler(ControlOptions{})
	done := make(chan struct{})
	go func() {
		s.Run(context.Background())
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("an endpointless sampler must return immediately")
	}
}

// TestControlOnceAllCompleteKeepsEndpointOrder pins the once-dialer's output
// order: completed samples come back in endpoint order even when their dials
// finish out of order.
func TestControlOnceAllCompleteKeepsEndpointOrder(t *testing.T) {
	endpoints := []string{"a.example:443", "b.example:443", "c.example:443"}
	cDone := make(chan struct{})
	dial := func(_ context.Context, endpoint string) (ControlSample, bool) {
		switch endpoint {
		case "a.example:443":
			select {
			case <-cDone:
			case <-time.After(2 * time.Second):
				return ControlSample{}, false
			}
			return ControlSample{Endpoint: endpoint, Outcome: ControlOutcomeRefused}, true
		case "b.example:443":
			return ControlSample{Endpoint: endpoint, Outcome: ControlOutcomeTimeout}, true
		case "c.example:443":
			close(cDone)
			return ControlSample{Endpoint: endpoint, Outcome: ControlOutcomeOK}, true
		}
		return ControlSample{}, false
	}
	got := controlOnce(context.Background(), endpoints, dial)
	require.Len(t, got, 3)
	assert.Equal(t, []string{"a.example:443", "b.example:443", "c.example:443"},
		[]string{got[0].Endpoint, got[1].Endpoint, got[2].Endpoint})
	assert.Equal(t, []string{ControlOutcomeRefused, ControlOutcomeTimeout, ControlOutcomeOK},
		[]string{got[0].Outcome, got[1].Outcome, got[2].Outcome})
}

// TestControlOncePartialCancelDropsOnlyAbortedDial pins the cancellation
// rule: an endpoint whose dial is aborted by the canceled parent context is
// omitted while the endpoints that completed still return, in endpoint order.
func TestControlOncePartialCancelDropsOnlyAbortedDial(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	endpoints := []string{"a.example:443", "b.example:443", "c.example:443"}
	bStarted := make(chan struct{})
	dial := func(dctx context.Context, endpoint string) (ControlSample, bool) {
		if endpoint == "b.example:443" {
			close(bStarted)
			<-dctx.Done()
			return ControlSample{}, false
		}
		return ControlSample{Endpoint: endpoint, Outcome: ControlOutcomeOK}, true
	}
	result := make(chan []ControlSample, 1)
	go func() {
		result <- controlOnce(ctx, endpoints, dial)
	}()
	select {
	case <-bStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("b.example:443 dial never started")
	}
	cancel()
	var got []ControlSample
	select {
	case got = <-result:
	case <-time.After(2 * time.Second):
		t.Fatal("controlOnce did not return after cancel")
	}
	require.Len(t, got, 2, "only the aborted dial is dropped")
	assert.Equal(t, []string{"a.example:443", "c.example:443"},
		[]string{got[0].Endpoint, got[1].Endpoint})
	assert.Equal(t, []string{ControlOutcomeOK, ControlOutcomeOK},
		[]string{got[0].Outcome, got[1].Outcome})
}
