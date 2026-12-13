package cli

// Task 12 pipeline hooks (design §18.5): the select tail feeds Engine.Update
// and a streaming apply feeds Engine.Reconcile. The seams are tested
// behaviourally with a fake engine and pinned at their production call sites.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"assay/internal/config"
	"assay/internal/model"
	"assay/internal/store"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// rotationUpdate is one recorded engine.Update call.
type rotationUpdate struct {
	sel  *model.Selection
	geo  map[string]*model.GeoRecord
	live []string
}

// fakeRotationEngine is the pipeline's engine seam double.
type fakeRotationEngine struct {
	mu         sync.Mutex
	updates    []rotationUpdate
	reconciles [][]string
}

func (f *fakeRotationEngine) Update(sel *model.Selection, geo map[string]*model.GeoRecord, live []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updates = append(f.updates, rotationUpdate{sel: sel, geo: geo, live: append([]string(nil), live...)})
}

func (f *fakeRotationEngine) Reconcile(liveTags []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reconciles = append(f.reconciles, append([]string(nil), liveTags...))
}

func (f *fakeRotationEngine) recorded() ([]rotationUpdate, [][]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]rotationUpdate(nil), f.updates...), append([][]string(nil), f.reconciles...)
}

// fakeRotationFlows is the CONNECT-UDP flow-close seam double.
type fakeRotationFlows struct {
	mu      sync.Mutex
	removed [][]string
}

func (f *fakeRotationFlows) CloseRemoved(liveTags []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removed = append(f.removed, append([]string(nil), liveTags...))
}

func (f *fakeRotationFlows) recorded() [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]string(nil), f.removed...)
}

// installFakeRotation installs the pipeline sink for one test.
func installFakeRotation(t *testing.T, engine rotationEngine, flows rotationFlowCloser) {
	t.Helper()
	installRotationState(&rotationState{
		engine: engine,
		flows:  flows,
		live: func(context.Context) ([]string, error) {
			return []string{"pool-de-01"}, nil
		},
		out: io.Discard,
	})
	t.Cleanup(uninstallRotationState)
}

// TestPipelineUpdatesEngineAfterSelection pins the select-tail call site: the
// selection written to selection.json reaches Engine.Update with the geo join
// and the running core's live tags.
func TestPipelineUpdatesEngineAfterSelection(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{DataDir: dir}
	cfg.Geo.TTL.Duration = time.Hour
	p := newPaths(cfg)
	n1 := selSyncRealityNode(t, "00000000-0000-0000-0000-0000000000a1", "Task12.Example.com", "AA")
	raw, err := json.Marshal(n1)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(p.filtered, append(raw, '\n'), 0o600))
	geoRec := &model.GeoRecord{
		Tag: n1.Key[:12], Source: "test", Scheme: n1.Scheme, Host: n1.Host, Port: n1.Port,
		Country: "de", City: "Berlin", Alive: true,
		LastProbe: time.Now().UTC().Format(time.RFC3339),
	}
	require.NoError(t, store.WriteGeo(p.geoBase, []*model.GeoRecord{geoRec}))

	engine := &fakeRotationEngine{}
	installFakeRotation(t, engine, &fakeRotationFlows{})

	cmd := &cobra.Command{}
	cmd.SetOut(&bytes.Buffer{})
	require.NoError(t, runSelect(cmd, cfg, nil))

	updates, _ := engine.recorded()
	require.Len(t, updates, 1, "the select tail updates the rotation engine exactly once")
	require.NotNil(t, updates[0].sel)
	require.Len(t, updates[0].sel.Nodes, 1)
	assert.Equal(t, n1.Key, updates[0].sel.Nodes[0].Key)
	require.Contains(t, updates[0].geo, n1.Key, "geo evidence is joined by selected key")
	assert.Equal(t, []string{"pool-de-01"}, updates[0].live,
		"live tags come from the running core (R20)")

	// Call-site pin: the update lands AFTER the sole selection.json writer.
	src, err := os.ReadFile("pipeline.go")
	require.NoError(t, err)
	norm := strings.Join(strings.Fields(string(src)), " ")
	writeIdx := strings.Index(norm, "store.WriteSelection(p.selection, sel)")
	updateIdx := strings.Index(norm, "updateRotationAfterSelection(sel, nodes, geoRecs)")
	require.Positive(t, writeIdx, "selection writer present")
	require.Positive(t, updateIdx, "rotation update present")
	assert.Greater(t, updateIdx, writeIdx,
		"Engine.Update runs after selection.json is written")
}

// TestPipelineReconcilesAfterStreamingApply pins the streaming hook: the
// applied live tag set reaches Engine.Reconcile and the flow registry, and the
// production stream.Config installs that exact callback.
func TestPipelineReconcilesAfterStreamingApply(t *testing.T) {
	engine := &fakeRotationEngine{}
	flows := &fakeRotationFlows{}
	installFakeRotation(t, engine, flows)

	reconcileRotationAfterApply(map[string]bool{
		"pool-us-02": true,
		"pool-de-01": true,
	})

	_, reconciles := engine.recorded()
	require.Len(t, reconciles, 1)
	assert.Equal(t, []string{"pool-de-01", "pool-us-02"}, reconciles[0],
		"the applied tag set is reconciled in deterministic order")
	assert.Equal(t, [][]string{{"pool-de-01", "pool-us-02"}}, flows.recorded(),
		"flows pinned to removed tags are closed with the same set")

	// Call-site pin: the streaming coordinator receives the callback.
	src, err := os.ReadFile("pipeline.go")
	require.NoError(t, err)
	norm := strings.Join(strings.Fields(string(src)), " ")
	assert.Contains(t, norm, "OnApply: reconcileRotationAfterApply",
		"stream.Config carries the rotation apply hook")
}
