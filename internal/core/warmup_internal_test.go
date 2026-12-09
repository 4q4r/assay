package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEffectiveObservatoryInterval(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		raw  string
		want time.Duration
		ok   bool
	}{
		{
			name: "explicit 30s",
			raw:  `{"observatory":{"subjectSelector":["pool-"],"probeInterval":"30s","enableConcurrency":true}}`,
			want: 30 * time.Second,
			ok:   true,
		},
		{
			name: "adaptive 60s for pools up to 300 nodes",
			raw:  `{"observatory":{"subjectSelector":["pool-"],"probeInterval":"1m0s","enableConcurrency":true}}`,
			want: 60 * time.Second,
			ok:   true,
		},
		{
			name: "adaptive 136s for 680-node pool",
			raw:  `{"observatory":{"subjectSelector":["pool-"],"probeInterval":"2m16s","enableConcurrency":true}}`,
			want: 136 * time.Second,
			ok:   true,
		},
		{
			name: "explicit zero uses xray 10s default",
			raw:  `{"observatory":{"subjectSelector":["pool-"],"probeInterval":"0s"}}`,
			want: 10 * time.Second,
			ok:   true,
		},
		{
			name: "omitted probeInterval uses xray 10s default",
			raw:  `{"observatory":{"subjectSelector":["pool-"]}}`,
			want: 10 * time.Second,
			ok:   true,
		},
		{
			name: "absent observatory returns false",
			raw:  `{"inbounds":[{"port":10810}]}`,
			want: 0,
			ok:   false,
		},
		{
			name: "null observatory returns false",
			raw:  `{"observatory":null}`,
			want: 0,
			ok:   false,
		},
		{
			name: "invalid duration returns false without panic",
			raw:  `{"observatory":{"probeInterval":"not-a-duration"}}`,
			want: 0,
			ok:   false,
		},
		{
			name: "negative duration returns false",
			raw:  `{"observatory":{"probeInterval":"-5s"}}`,
			want: 0,
			ok:   false,
		},
		{
			name: "invalid json returns false without panic",
			raw:  `{not-json`,
			want: 0,
			ok:   false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := EffectiveObservatoryInterval([]byte(tc.raw))
			assert.Equal(t, tc.ok, ok)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestHealthWarmupWindow(t *testing.T) {
	t.Parallel()

	// Formula derived from xray-core v26.11.9 app/observatory/observer.go:
	//   Round 1 (5s) + probeInterval + Round 2 (5s) + healthTimeout (10s) = P + 20s.
	// largest is the largest whole-minute interval time.ParseDuration accepts
	// (the parser EffectiveObservatoryInterval and xray's loader share; the
	// exact limit is 2562047h47m16.854775807s = MaxInt64 nanoseconds): under
	// the limit by less than the 20s margin, so probeInterval + margin overflows.
	largest, err := time.ParseDuration("2562047h47m0s")
	require.NoError(t, err)
	cases := []struct {
		name          string
		probeInterval time.Duration
		want          time.Duration
	}{
		{name: "zero returns zero", probeInterval: 0, want: 0},
		{name: "negative returns zero", probeInterval: -5 * time.Second, want: 0},
		{name: "xray default 10s", probeInterval: 10 * time.Second, want: 30 * time.Second},
		{name: "explicit 30s", probeInterval: 30 * time.Second, want: 50 * time.Second},
		{name: "adaptive 60s (140 nodes)", probeInterval: 60 * time.Second, want: 80 * time.Second},
		{name: "adaptive 136s (680 nodes)", probeInterval: 136 * time.Second, want: 156 * time.Second},
		{name: "adaptive 200s (1000 nodes)", probeInterval: 200 * time.Second, want: 220 * time.Second},
		{name: "exact cap boundary 280s (1400 nodes)", probeInterval: 280 * time.Second, want: 5 * time.Minute},
		{name: "one tick below the cap boundary 280s-1ns maps to 5m-1ns", probeInterval: 280*time.Second - time.Nanosecond, want: 5*time.Minute - time.Nanosecond},
		{name: "large explicit 10m is capped at 5m", probeInterval: 10 * time.Minute, want: 5 * time.Minute},
		{name: "absurd explicit 1h is capped at 5m (below darwin 1h selfwatchdog)", probeInterval: time.Hour, want: 5 * time.Minute},
		{name: "largest parseable interval 2562047h47m0s is capped at 5m without overflow", probeInterval: largest, want: 5 * time.Minute},
		{name: "max time.Duration is capped at 5m without overflow", probeInterval: time.Duration(1<<63 - 1), want: 5 * time.Minute},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, HealthWarmupWindow(tc.probeInterval))
		})
	}
}

func TestWrapChildExitErrFallbackOnGenerationAdvance(t *testing.T) {
	t.Parallel()

	waitErr := errors.New("exit status 1")
	lastErr := errors.New("core: health leg 2 — outbound fetch: no HTTP response: unexpected EOF")

	t.Run("same generation wraps child waitErr", func(t *testing.T) {
		t.Parallel()
		m := &Manager{generation: 2, waitErr: waitErr}
		err := m.wrapChildExitErr(2, lastErr)
		require.ErrorIs(t, err, waitErr)
		assert.NotErrorIs(t, err, lastErr)
	})

	t.Run("advanced generation falls back to lastErr", func(t *testing.T) {
		t.Parallel()
		// Crash supervision revived a newer child before wrapChildExitErr read
		// m.waitErr, so the old generation's exit error is no longer in m.waitErr.
		m := &Manager{generation: 3, waitErr: waitErr}
		err := m.wrapChildExitErr(2, lastErr)
		require.ErrorIs(t, err, lastErr)
		assert.NotErrorIs(t, err, waitErr)
	})
}

func TestIsDeadlineArtifact(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		err  error
		want bool
	}{
		{name: "wrapped context deadline", err: fmt.Errorf("probe: %w", context.DeadlineExceeded), want: true},
		{name: "wrapped socket deadline", err: fmt.Errorf("probe: %w", os.ErrDeadlineExceeded), want: true},
		{name: "wrapped EOF", err: fmt.Errorf("probe: %w", io.EOF), want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, isDeadlineArtifact(tc.err))
		})
	}
}
