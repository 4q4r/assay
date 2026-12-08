package probe

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"assay/internal/checker"
	"assay/internal/model"
	"assay/internal/store"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCompletedFailureSurvivesLaterCancellation(t *testing.T) {
	n := node(t, "completed-failure")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	o := probeNode(ctx, "127.0.0.1:1", &probeJob{node: n, host: n.Host}, Options{
		URL: "http://127.0.0.1:9/", Timeout: time.Second, Attempts: 1,
	})
	require.NoError(t, ctx.Err(), "the entire attempt finished before cancellation")
	require.Equal(t, 1, o.total)
	require.Equal(t, string(checker.VerdictDialFail), o.failureKind)
	require.False(t, o.alive)
	cancel()
	assert.Equal(t, []int{1}, unprobedIdxs([]*outcome{o, nil}),
		"only the never-started slot is unprobed")
}

func TestBatchCancellationKeepsCompletedFailureVerdict(t *testing.T) {
	nodes := halvingNodes(t, "cancel-completed", 2)
	stalled := delayedRefuseSocks(t, time.Second)
	ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancel()
	path := filepath.Join(t.TempDir(), "probe-results.jsonl")
	old := store.ProbeResult{
		Key: nodes[0].Key, Alive: true, Status: "passed", CheckedAt: time.Now().UTC().Add(-time.Hour),
	}
	require.NoError(t, store.AppendProbeResults(path, []store.ProbeResult{old}))
	bf := func(context.Context, []*model.Node) (BatchSocksInstance, error) {
		return &fakeBatchInstance{addrs: []string{"127.0.0.1:1", stalled}}, nil
	}
	var report WaveReport
	got, err := RunWithBatchFactory(ctx, nodes, nil, bf, Options{
		URL: "http://127.0.0.1:9/", Timeout: 2 * time.Second, Attempts: 1,
		Threads: 1, BatchSize: 2, BatchConcurrency: 2, TCPPrefilter: prefilterOff(), Report: &report,
	}, path)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, nodes[0].Key, got[0].Key)
	assert.False(t, got[0].Alive)
	assert.Equal(t, 1, got[0].TotalChecks)
	assert.Equal(t, 1, report.Probed)
	assert.Equal(t, 1, report.CarriedOver)
	assert.Equal(t, 1, report.CarryClasses[carryWaveEnded])
	latest, err := store.LatestProbeByKey(path)
	require.NoError(t, err)
	assert.Equal(t, "failed", latest[nodes[0].Key].Status, "completed failure replaces its old PASS")
	assert.NotContains(t, latest, nodes[1].Key, "interrupted sibling writes no verdict")
}
