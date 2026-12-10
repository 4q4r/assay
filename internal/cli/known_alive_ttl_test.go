package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"assay/internal/model"
	"assay/internal/probe"
	"assay/internal/store"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestKnownAliveTTLDerivedFromRefresh pins the owner ruling (2026-12-10):
// the known-alive TTL is refresh_interval + the 1h grace, never the old
// fixed 2h — that constant equalled the production refresh interval, so a
// rescued node expired exactly when the next wave needed it.
func TestKnownAliveTTLDerivedFromRefresh(t *testing.T) {
	tests := []struct {
		name    string
		refresh time.Duration
		want    time.Duration
	}{
		{"unset falls back to the 1h default", 0, 2 * time.Hour},
		{"default refresh 1h", time.Hour, 2 * time.Hour},
		{"production refresh 2h", 2 * time.Hour, 3 * time.Hour},
		{"floor refresh 5m", 5 * time.Minute, 65 * time.Minute},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, knownAliveTTL(tt.refresh))
		})
	}
}

// TestKnownAliveTTLWiringDerivedFromRefresh drives the production wiring: the
// real loadKnownAliveForProbe — the sole production path that fills
// probe.Options.KnownAliveTTL — must derive the TTL from the caller's refresh
// interval. A mutation passing 0 at the runProbe call site fails here.
func TestKnownAliveTTLWiringDerivedFromRefresh(t *testing.T) {
	tests := []struct {
		name    string
		refresh time.Duration
		want    time.Duration
	}{
		{"production refresh 2h", 2 * time.Hour, 3 * time.Hour},
		{"unset refresh falls back to the 1h default", 0, 2 * time.Hour},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := paths{knownAlive: filepath.Join(t.TempDir(), "known-alive.jsonl")}
			ka := map[string]store.KnownAliveRecord{
				"rescued": {
					Key:        "rescued",
					Host:       "rescued.example.com",
					LastSeen:   time.Now().UTC(),
					LastStatus: "passed",
				},
			}
			require.NoError(t, store.WriteKnownAlive(p.knownAlive, ka))

			_, opts, err := loadKnownAliveForProbe(p, probe.Options{}, tt.refresh, nil)
			require.NoError(t, err)
			assert.Equal(t, tt.want, opts.KnownAliveTTL)
		})
	}
}

// TestKnownAliveWiringSurvivesNextWave pins the owner requirement end to end:
// with production refresh 2h, the rescue set loaded through the production
// wiring still skips the rescued key at T0+2h — one full next wave — which a
// fixed 2h TTL cannot do (age 2h is not < 2h).
func TestKnownAliveWiringSurvivesNextWave(t *testing.T) {
	t0 := time.Date(2026, 11, 30, 14, 51, 0, 0, time.UTC)
	p := paths{knownAlive: filepath.Join(t.TempDir(), "known-alive.jsonl")}
	ka := map[string]store.KnownAliveRecord{
		"rescued": {Key: "rescued", Host: "rescued.example.com", LastSeen: t0, LastStatus: "passed"},
	}
	require.NoError(t, store.WriteKnownAlive(p.knownAlive, ka))

	_, opts, err := loadKnownAliveForProbe(p, probe.Options{}, 2*time.Hour, nil)
	require.NoError(t, err)

	nodes := []*model.Node{{Key: "rescued", Host: "rescued.example.com"}}
	skipped := probe.KnownAliveSkipSet(nodes, opts, t0.Add(2*time.Hour))
	assert.True(t, skipped["rescued"],
		"the derived 3h TTL keeps the rescued node skipped at T0+2h (one full next wave)")
}

// TestKnownAliveTTLWiringCallSitePassesRefreshInterval pins the runProbe call
// site itself: the tests above call loadKnownAliveForProbe directly and cannot
// see which argument production passes, while runProbe itself is not runnable
// hermetically (it spawns temp xray instances). Passing a constant (0 or a
// hard-coded duration) at the call site must fail the suite here.
func TestKnownAliveTTLWiringCallSitePassesRefreshInterval(t *testing.T) {
	src, err := os.ReadFile("pipeline.go")
	require.NoError(t, err)
	call := ""
	for line := range strings.SplitSeq(string(src), "\n") {
		if strings.Contains(line, "loadKnownAliveForProbe(p, opts") {
			call = strings.TrimSpace(line)
			break
		}
	}
	require.NotEmpty(t, call, "runProbe call site not found in pipeline.go")
	assert.Contains(t, call, "cfg.Maintain.RefreshInterval.Duration",
		"runProbe must pass the live [maintain].refresh_interval to the known-alive loader")
}

// TestUpdateKnownAliveSetSurvivesLongWave is the regression pin for the
// production defect: with the derived 3h TTL (production refresh 2h) an
// entry written at the probe-stage start must survive a wave that runs past
// the 2h refresh interval and expire only after the 3h TTL.
func TestUpdateKnownAliveSetSurvivesLongWave(t *testing.T) {
	t0 := time.Date(2026, 11, 30, 14, 51, 0, 0, time.UTC)
	cmd := &cobra.Command{}
	cmd.SetOut(&strings.Builder{})
	opts := probe.Options{KnownAliveTTL: knownAliveTTL(2 * time.Hour)}

	ka := map[string]store.KnownAliveRecord{}
	results := []store.ProbeResult{
		{Key: "rescued", Host: "rescued.example.com", Alive: true, Status: "passed", CheckedAt: t0},
	}
	nodeKeys := map[string]bool{"rescued": true}

	// The wave ends at T0+2h (the old fixed-TTL boundary). The entry was
	// stamped at the probe-stage start, so LastSeen must stay T0 — not the
	// wave-end clock — and the entry survives the prune at that same moment.
	require.NoError(t, updateKnownAliveSet(cmd, opts, ka, nodeKeys, results, t0.Add(2*time.Hour)))
	require.Equal(t, t0, ka["rescued"].LastSeen, "LastSeen is the probe-stage start, not the wave end")

	// Wave end + 30m, still inside the 3h TTL: the rescue set must not prune
	// itself mid-wave.
	require.NoError(t, updateKnownAliveSet(cmd, opts, ka, map[string]bool{}, nil, t0.Add(2*time.Hour+30*time.Minute)))
	require.Contains(t, ka, "rescued", "entry retained at T0+2h30m under the 3h TTL")

	// Past the derived TTL: normal decay still applies.
	require.NoError(t, updateKnownAliveSet(cmd, opts, ka, map[string]bool{}, nil, t0.Add(3*time.Hour+time.Minute)))
	assert.NotContains(t, ka, "rescued", "entry pruned at T0+3h01m once the TTL is exceeded")
}
