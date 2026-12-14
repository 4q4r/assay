package store_test

// Decode-target zero-reset pins (allocation audit F8b). The readers reuse one
// decode target across lines to keep encoding/json from leaking a fresh struct
// per record to the heap; the explicit reset is what preserves Unmarshal's
// absent-field semantics. If the reset is dropped (or a reader is later hoisted
// without one), a line that omits a field inherits the previous line's value —
// these tests feed a full record followed by a sparse one and assert every
// omitted field decodes to its zero value.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"assay/internal/store"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeRawJSONL(t *testing.T, lines ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "records.jsonl")
	require.NoError(t, os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600))
	return path
}

// TestReadNodesAbsentFieldsStayZero pins the per-line decode target of
// ReadNodes: the second line omits port, params, fragment and timestamps, so
// every one of them must decode as zero rather than being inherited from the
// full first line.
func TestReadNodesAbsentFieldsStayZero(t *testing.T) {
	path := writeRawJSONL(t,
		`{"key":"a","source":"s","scheme":"vless","uuid":"u1","host":"h1","port":8443,"params":{"type":"tcp"},"fragment":"first","first_seen":"2026-12-01T00:00:00Z","last_seen":"2026-12-01T01:00:00Z"}`,
		`{"key":"b","scheme":"vless","host":"h2"}`,
	)
	nodes, err := store.ReadNodes(path)
	require.NoError(t, err)
	require.Len(t, nodes, 2)
	assert.Equal(t, 8443, nodes[0].Port, "first line keeps its port")
	assert.Equal(t, "first", nodes[0].Fragment, "first line keeps its fragment")

	sparse := nodes[1]
	assert.Equal(t, "b", sparse.Key)
	assert.Empty(t, sparse.Source, "omitted source must stay empty")
	assert.Zero(t, sparse.Port, "omitted port must decode as zero, not inherit the previous line")
	assert.Nil(t, sparse.Params, "omitted params must stay nil")
	assert.Empty(t, sparse.Fragment, "omitted fragment must stay empty")
	assert.Zero(t, sparse.FirstSeen, "omitted first_seen must stay zero")
	assert.Zero(t, sparse.LastSeen, "omitted last_seen must stay zero")
	assert.Empty(t, sparse.UUID, "omitted uuid must stay empty")
}

// TestReadProbeResultsAbsentFieldsStayZero pins the reused ProbeResult decode
// target of ReadProbeResults: the sparse second line must not inherit alive,
// status, reason, exit IP, RTT, speed, check counters or failure kind from the
// full first line.
func TestReadProbeResultsAbsentFieldsStayZero(t *testing.T) {
	path := writeRawJSONL(t,
		`{"key":"a","host":"h1","alive":true,"status":"passed","reason":"ok","exit_ip":"203.0.113.7","rtt_ms":123.5,"speed_bps":9000000,"checks":3,"total_checks":3,"failure_kind":"timeout","checked_at":"2026-12-01T00:00:00Z"}`,
		`{"key":"b","host":"h2","checked_at":"2026-12-01T00:10:00Z"}`,
	)
	recs, err := store.ReadProbeResults(path)
	require.NoError(t, err)
	require.Len(t, recs, 2)
	assert.True(t, recs[0].Alive, "first line keeps its verdict")
	assert.InDelta(t, 123.5, recs[0].RTTMs, 1e-9, "first line keeps its RTT")
	assert.Equal(t, "timeout", recs[0].FailureKind, "first line keeps its failure kind")

	sparse := recs[1]
	assert.Equal(t, "b", sparse.Key)
	assert.False(t, sparse.Alive, "omitted alive must decode false, not inherit true")
	assert.Empty(t, sparse.Status, "omitted status must stay empty")
	assert.Empty(t, sparse.Reason, "omitted reason must stay empty")
	assert.Empty(t, sparse.ExitIP, "omitted exit_ip must stay empty")
	assert.Zero(t, sparse.RTTMs, "omitted rtt_ms must stay zero")
	assert.Zero(t, sparse.SpeedBPS, "omitted speed_bps must stay zero")
	assert.Zero(t, sparse.Checks, "omitted checks must stay zero")
	assert.Zero(t, sparse.TotalChecks, "omitted total_checks must stay zero")
	assert.Empty(t, sparse.FailureKind, "omitted failure_kind must stay empty")
	require.False(t, sparse.CheckedAt.IsZero(), "the sparse line still carries its own timestamp")
	assert.True(t, sparse.CheckedAt.Equal(time.Date(2026, 12, 1, 0, 10, 0, 0, time.UTC)))
}

// TestLatestProbeByKeyAbsentFieldsStayZero pins the journal-wide decode target
// of LatestProbeByKey. The sparse line carries a DIFFERENT key, so the map
// keeps both entries and the assertion reads the second one's decoded struct
// rather than the reduce winner of a repeated key.
func TestLatestProbeByKeyAbsentFieldsStayZero(t *testing.T) {
	path := writeRawJSONL(t,
		`{"key":"a","host":"h1","alive":true,"status":"passed","reason":"ok","exit_ip":"203.0.113.7","rtt_ms":123.5,"speed_bps":9000000,"checks":3,"total_checks":3,"failure_kind":"timeout","checked_at":"2026-12-01T00:00:00Z"}`,
		`{"key":"b","checked_at":"2026-12-01T00:10:00Z"}`,
	)
	latest, err := store.LatestProbeByKey(path)
	require.NoError(t, err)
	require.Len(t, latest, 2)
	assert.True(t, latest["a"].Alive, "first key keeps its verdict")
	assert.Equal(t, "timeout", latest["a"].FailureKind, "first key keeps its failure kind")

	sparse := latest["b"]
	assert.Equal(t, "b", sparse.Key)
	assert.Empty(t, sparse.Host, "omitted host must stay empty, not inherit the previous line")
	assert.False(t, sparse.Alive, "omitted alive must decode false, not inherit true")
	assert.Empty(t, sparse.Status, "omitted status must stay empty")
	assert.Empty(t, sparse.Reason, "omitted reason must stay empty")
	assert.Empty(t, sparse.ExitIP, "omitted exit_ip must stay empty")
	assert.Zero(t, sparse.RTTMs, "omitted rtt_ms must stay zero")
	assert.Zero(t, sparse.SpeedBPS, "omitted speed_bps must stay zero")
	assert.Zero(t, sparse.Checks, "omitted checks must stay zero")
	assert.Zero(t, sparse.TotalChecks, "omitted total_checks must stay zero")
	assert.Empty(t, sparse.FailureKind, "omitted failure_kind must stay empty")
}
