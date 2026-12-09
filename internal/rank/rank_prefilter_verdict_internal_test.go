package rank

// Consumer pin for the pre-filter verdict (owner ruling «А» (d), 2026-11-30):
// selection admission must treat a pre-filter failed verdict exactly as it
// treats a real probe failure — on every path of admitCandidate: the plain
// rejection, the known-alive rescue (aliveEvidence / probeAllows) and the
// fresh-evidence gate (freshEvidence). rank reads only Alive (and the
// record's presence) from the journal verdict, never the failure kind, so
// the two verdict kinds are indistinguishable here by construction; this
// test pins that equality path by path.

import (
	"testing"
	"time"

	"assay/internal/config"
	"assay/internal/model"
	"assay/internal/store"

	"github.com/stretchr/testify/assert"
)

const rankPinPrefilterKind = "prefilter-dead" // probe.FailureKindPrefilter (rank must not import probe)

func TestPrefilterVerdictFollowsProbeFailureInAdmission(t *testing.T) {
	now := time.Now().UTC()
	freshStamp := now.Format(time.RFC3339)
	staleStamp := now.Add(-25 * time.Hour).Format(time.RFC3339)

	probeFailed := model.NewNode("s", "vless", "uuid-pin-real", "real.example.com", 443, nil)
	prefiltered := model.NewNode("s", "vless", "uuid-pin-prefiltered", "prefiltered.example.com", 443, nil)
	nodes := []*model.Node{probeFailed, prefiltered}
	probeByKey := map[string]store.ProbeResult{
		probeFailed.Key: {Key: probeFailed.Key, Alive: false, Status: "failed", FailureKind: "dial-fail", CheckedAt: now},
		prefiltered.Key: {Key: prefiltered.Key, Alive: false, Status: "failed", FailureKind: rankPinPrefilterKind, CheckedAt: now},
	}
	geoRecord := func(n *model.Node, lastProbe string) *model.GeoRecord {
		return &model.GeoRecord{
			Tag: "pool-de-" + n.Host, Source: "s", Scheme: n.Scheme, Host: n.Host, Port: n.Port,
			Country: "de", City: "Berlin", Alive: false, LastProbe: lastProbe,
			FirstSeen: freshStamp, LastSeen: freshStamp,
		}
	}
	freshEntry := map[string]store.KnownAliveRecord{
		probeFailed.Key: {Key: probeFailed.Key, LastSeen: now.Add(-time.Minute), LastStatus: "passed"},
		prefiltered.Key: {Key: prefiltered.Key, LastSeen: now.Add(-time.Minute), LastStatus: "passed"},
	}

	tests := []struct {
		name        string
		lastProbe   string
		maxAliveAge time.Duration
		ka          map[string]store.KnownAliveRecord
		wantAdmit   bool
	}{
		{
			name:      "no known-alive entry: both kinds are rejected",
			lastProbe: freshStamp, maxAliveAge: 24 * time.Hour, ka: nil, wantAdmit: false,
		},
		{
			// The known-alive rescue (owner ruling 2026-11-04, F7): a dead
			// latest probe still admits while a known-alive entry exists.
			// Same for both kinds — the pre-filter verdict inherits the
			// rescue exactly like a real failure (report section 10).
			name:      "known-alive entry: both kinds are rescued (probeAllows / aliveEvidence)",
			lastProbe: freshStamp, maxAliveAge: 24 * time.Hour, ka: freshEntry, wantAdmit: true,
		},
		{
			name:      "expired liveness, no entry: both kinds fail the fresh-evidence gate",
			lastProbe: staleStamp, maxAliveAge: 24 * time.Hour, ka: nil, wantAdmit: false,
		},
		{
			name:      "expired liveness with a fresh entry: the fresh-evidence rescue admits both kinds",
			lastProbe: staleStamp, maxAliveAge: 24 * time.Hour, ka: freshEntry, wantAdmit: true,
		},
		{
			name:      "expired liveness with an expired entry: both kinds are rejected",
			lastProbe: staleStamp, maxAliveAge: 24 * time.Hour,
			ka: map[string]store.KnownAliveRecord{
				probeFailed.Key: {Key: probeFailed.Key, LastSeen: now.Add(-30 * time.Hour), LastStatus: "passed"},
				prefiltered.Key: {Key: prefiltered.Key, LastSeen: now.Add(-30 * time.Hour), LastStatus: "passed"},
			},
			wantAdmit: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			geo := []*model.GeoRecord{geoRecord(probeFailed, tt.lastProbe), geoRecord(prefiltered, tt.lastProbe)}
			sel := Select(nodes, geo, probeByKey, config.SelectConfig{}, tt.maxAliveAge, tt.ka)
			admitted := map[string]bool{}
			for _, sn := range sel.Nodes {
				admitted[sn.Key] = true
			}
			assert.Equal(t, tt.wantAdmit, admitted[probeFailed.Key], "the real probe failure")
			assert.Equal(t, tt.wantAdmit, admitted[prefiltered.Key], "the pre-filter verdict follows the same path")
			if tt.wantAdmit {
				for _, sn := range sel.Nodes {
					assert.Equal(t, 1, sn.Checks, "a dead latest probe never contributes check counts")
					assert.Equal(t, 1, sn.Total)
				}
			}
		})
	}
}

// TestAdmitCandidateNeverReadsTheFailureKind pins the mechanism behind the
// path equality: the admission decision is a function of Alive alone — two
// journals that differ only in failure_kind admit the same set.
func TestAdmitCandidateNeverReadsTheFailureKind(t *testing.T) {
	now := time.Now()
	n := model.NewNode("s", "vless", "uuid-pin-kind", "kind.example.com", 443, nil)
	geo := map[string]*model.GeoRecord{
		model.GeoIdentityOf(n.Scheme, n.Host, n.Port): {
			Tag: "pool-de-kind", Scheme: n.Scheme, Host: n.Host, Port: n.Port,
			Country: "de", Alive: false, LastProbe: now.UTC().Format(time.RFC3339),
		},
	}
	for _, kind := range []string{"dial-fail", "timeout", rankPinPrefilterKind, ""} {
		probeByKey := map[string]store.ProbeResult{n.Key: {Key: n.Key, Alive: false, FailureKind: kind}}
		_, admitted, hijacked := admitCandidate(n, geo, probeByKey, config.SelectConfig{}, 24*time.Hour, map[string]store.KnownAliveRecord{}, now)
		assert.False(t, admitted, "failure kind %q", kind)
		assert.False(t, hijacked)
		// The same node with an ALIVE geo record and an alive journal
		// verdict admits whatever the failure kind says.
		aliveGeo := map[string]*model.GeoRecord{
			model.GeoIdentityOf(n.Scheme, n.Host, n.Port): {
				Tag: "pool-de-kind", Scheme: n.Scheme, Host: n.Host, Port: n.Port,
				Country: "de", Alive: true, LastProbe: now.UTC().Format(time.RFC3339),
			},
		}
		alive := map[string]store.ProbeResult{n.Key: {Key: n.Key, Alive: true, FailureKind: kind, Checks: 2, TotalChecks: 2}}
		c, admitted, _ := admitCandidate(n, aliveGeo, alive, config.SelectConfig{}, 24*time.Hour, map[string]store.KnownAliveRecord{}, now)
		assert.True(t, admitted, "an alive record admits whatever the kind: %q", kind)
		assert.Equal(t, 2, c.checks)
	}
}
