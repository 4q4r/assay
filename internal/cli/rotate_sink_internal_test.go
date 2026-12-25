package cli

// Task 12 pipeline hooks (design §4.3): the select tail feeds Engine.Update.
// S4 (F5) redesigns the streaming/apply hook; S3 removed Engine.Reconcile (m6/R3),
// so the hook is a no-op placeholder and tests pin that wiring.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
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
	mu       sync.Mutex
	onUpdate func()
	updates  []rotationUpdate

	reapplyCalls int
	reapplyErr   error
	pinsApplied  bool
	pinsSet      bool
	// onReapply runs at the top of ReapplyPins, before the call is counted:
	// tests model mid-flight events (a generation completing during the
	// re-apply, a lock probe) with it.
	onReapply func()
}

func (f *fakeRotationEngine) Update(sel *model.Selection, geo map[string]*model.GeoRecord, live []string) {
	if f.onUpdate != nil {
		f.onUpdate()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updates = append(f.updates, rotationUpdate{sel: sel, geo: geo, live: append([]string(nil), live...)})
}

func (f *fakeRotationEngine) ReapplyPins(context.Context) error {
	if f.onReapply != nil {
		f.onReapply()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reapplyCalls++
	return f.reapplyErr
}

func (f *fakeRotationEngine) PinsApplied() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.pinsSet {
		return true
	}
	return f.pinsApplied
}

func (f *fakeRotationEngine) recorded() []rotationUpdate {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]rotationUpdate(nil), f.updates...)
}

// installFakeRotation installs the pipeline sink for one test.
func installFakeRotation(t *testing.T, engine rotationEngine) {
	t.Helper()
	installRotationState(&rotationState{
		engine: engine,
		live: func(context.Context) ([]string, error) {
			return []string{"pool-de-01"}, nil
		},
		out: io.Discard,
	})
	t.Cleanup(uninstallRotationState)
}

// TestPipelineSelectTailDoesNotFeedRotation pins F5 S4: the select tail writes
// selection.json but must not feed the rotation engine (verified provenance is
// the only feed door).
func TestPipelineSelectTailDoesNotFeedRotation(t *testing.T) {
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
	installFakeRotation(t, engine)

	cmd := &cobra.Command{}
	cmd.SetOut(&bytes.Buffer{})
	require.NoError(t, runSelect(cmd, cfg, nil))

	updates := engine.recorded()
	assert.Empty(t, updates, "F5 S4: select tail must not feed rotation engine")
	sel, err := store.ReadSelection(p.selection)
	require.NoError(t, err)
	require.NotNil(t, sel)
	require.Len(t, sel.Nodes, 1)
	assert.Equal(t, n1.Key, sel.Nodes[0].Key)
}

// TestPipelineReconcilesAfterStreamingApply pins F5 S4: streaming apply feeds a
// verified selection + geo join + applied tags + live digest.
func TestPipelineReconcilesAfterStreamingApply(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{DataDir: dir}
	p := newPaths(cfg)
	livePath := ownLivePath(p)
	require.NoError(t, os.MkdirAll(filepath.Dir(livePath), 0o750))
	raw := []byte(`{"outbounds":[],"routing":{"rules":[]}}`)
	require.NoError(t, os.WriteFile(livePath, raw, 0o600))
	sel := &model.Selection{Nodes: []model.SelectedNode{{Key: "k1", Tag: "pool-de-01", Country: "de", City: "Berlin"}}}
	engine := &fakeRotationEngine{}
	installRotationState(&rotationState{
		engine: engine,
		paths:  p,
		live:   func(context.Context) ([]string, error) { return []string{"pool-de-01"}, nil },
		out:    io.Discard,
	})
	t.Cleanup(uninstallRotationState)

	reconcileRotationAfterApply(sel, map[string]*model.GeoRecord{"k1": {Country: "de", City: "Berlin"}}, map[string]bool{"pool-de-01": true}, store.LiveProvenanceDigest(raw))

	updates := engine.recorded()
	require.Len(t, updates, 1)
	require.NotNil(t, updates[0].sel)
	assert.Equal(t, []string{"pool-de-01"}, updates[0].live)
	assert.Equal(t, "Berlin", updates[0].geo["k1"].City)
	st, ok := currentRotationState().snapshot(), true
	_ = ok
	assert.Equal(t, rotationLiveConfigVerified, st.State)
	assert.Equal(t, model.LiveProvenanceSourceStreaming, st.Source)
}
