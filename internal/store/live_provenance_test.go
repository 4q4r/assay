package store_test

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"assay/internal/model"
	"assay/internal/store"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLiveProvenanceRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rendered", "live-selection.json")

	live := []byte(`{"outbounds":[{"tag":"pool-de-01"}]}`)
	wantDigest := store.LiveProvenanceDigest(live)
	sum := sha256.Sum256(live)
	assert.Equal(t, wantDigest, hex.EncodeToString(sum[:]))

	rec := &model.LiveProvenance{
		Schema:     model.LiveProvenanceSchema,
		LiveSHA256: wantDigest,
		Source:     model.LiveProvenanceSourceActivation,
		WrittenAt:  time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC),
		Selection: model.Selection{
			GeneratedAt: time.Date(2026, 12, 23, 11, 59, 0, 0, time.UTC),
			CapApplied:  2,
			CitiesAlive: 1,
			Nodes: []model.SelectedNode{
				{Tag: "pool-de-01", Key: "k1", Country: "de", City: "Frankfurt", RTTMs: 40, Speed: 1000, Checks: 3, Total: 3, IsClean: true},
			},
		},
	}

	require.NoError(t, store.WriteLiveProvenance(path, rec))

	// Atomic write leaves no temp files behind.
	entries, err := os.ReadDir(filepath.Dir(path))
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, "live-selection.json", entries[0].Name())

	got, err := store.ReadLiveProvenance(path)
	require.NoError(t, err)
	require.NotNil(t, got)

	assert.Equal(t, model.LiveProvenanceSchema, got.Schema)
	assert.Equal(t, wantDigest, got.LiveSHA256)
	assert.Equal(t, model.LiveProvenanceSourceActivation, got.Source)
	assert.True(t, rec.WrittenAt.Equal(got.WrittenAt), "written_at: want %v got %v", rec.WrittenAt, got.WrittenAt)
	require.Len(t, got.Selection.Nodes, 1)
	assert.Equal(t, "pool-de-01", got.Selection.Nodes[0].Tag)
	assert.Equal(t, "k1", got.Selection.Nodes[0].Key)
	assert.Equal(t, "de", got.Selection.Nodes[0].Country)
	assert.Equal(t, "Frankfurt", got.Selection.Nodes[0].City)
	assert.Equal(t, 2, got.Selection.CapApplied)
	assert.Equal(t, 1, got.Selection.CitiesAlive)
}

func TestReadLiveProvenanceMissingReturnsNilNil(t *testing.T) {
	dir := t.TempDir()
	got, err := store.ReadLiveProvenance(filepath.Join(dir, "missing-live-selection.json"))
	require.NoError(t, err)
	assert.Nil(t, got)
}

func TestLiveProvenanceDigest(t *testing.T) {
	live := []byte("assay-live-config")
	got := store.LiveProvenanceDigest(live)

	sum := sha256.Sum256(live)
	want := hex.EncodeToString(sum[:])
	assert.Equal(t, want, got)
	assert.Len(t, got, 64)

	// Different bytes produce a different digest.
	other := store.LiveProvenanceDigest([]byte("assay-live-config-v2"))
	assert.NotEqual(t, got, other)
}

func TestWriteLiveProvenanceNilRecord(t *testing.T) {
	dir := t.TempDir()
	err := store.WriteLiveProvenance(filepath.Join(dir, "live-selection.json"), nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "nil")
}
