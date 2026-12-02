package core

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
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
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, HealthWarmupWindow(tc.probeInterval))
		})
	}
}
