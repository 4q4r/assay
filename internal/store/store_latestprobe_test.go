package store_test

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"assay/internal/store"

	"github.com/stretchr/testify/require"
)

// readAllReduce is the pre-streaming algorithm shape (ReadProbeResults +
// reduce over the materialized slice) kept here as the semantic oracle.
func readAllReduce(path string) (map[string]store.ProbeResult, error) {
	all, err := store.ReadProbeResults(path)
	if err != nil {
		return nil, err
	}
	out := make(map[string]store.ProbeResult, len(all))
	for _, r := range all {
		if prev, ok := out[r.Key]; !ok || !r.CheckedAt.Before(prev.CheckedAt) {
			out[r.Key] = r
		}
	}
	return out, nil
}

func journalLine(t *testing.T, r store.ProbeResult) string {
	t.Helper()
	b, err := json.Marshal(r)
	require.NoError(t, err)
	return string(b)
}

func TestLatestProbeByKeySemantics(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	later := base.Add(time.Hour)
	zero := time.Time{}

	cases := []struct {
		name    string
		lines   []string // journal content joined with "\n"; nil = missing file
		missing bool
		want    map[string]store.ProbeResult
		wantErr string
	}{
		{
			name:    "missing file is an empty map",
			missing: true,
			want:    map[string]store.ProbeResult{},
		},
		{
			name:  "empty journal",
			lines: nil,
			want:  map[string]store.ProbeResult{},
		},
		{
			name:  "single record",
			lines: []string{journalLine(t, store.ProbeResult{Key: "a", Host: "h1", CheckedAt: base})},
			want:  map[string]store.ProbeResult{"a": {Key: "a", Host: "h1", CheckedAt: base}},
		},
		{
			name: "repeated keys out of order keep the newest",
			lines: []string{
				journalLine(t, store.ProbeResult{Key: "a", Host: "a-late", CheckedAt: later}),
				journalLine(t, store.ProbeResult{Key: "b", Host: "b", CheckedAt: base}),
				journalLine(t, store.ProbeResult{Key: "a", Host: "a-early", CheckedAt: base}),
			},
			want: map[string]store.ProbeResult{
				"a": {Key: "a", Host: "a-late", CheckedAt: later},
				"b": {Key: "b", Host: "b", CheckedAt: base},
			},
		},
		{
			name: "equal timestamps: later record wins",
			lines: []string{
				journalLine(t, store.ProbeResult{Key: "a", Host: "first", CheckedAt: base}),
				journalLine(t, store.ProbeResult{Key: "a", Host: "second", CheckedAt: base}),
			},
			want: map[string]store.ProbeResult{"a": {Key: "a", Host: "second", CheckedAt: base}},
		},
		{
			name: "zero timestamp first loses to a real timestamp",
			lines: []string{
				journalLine(t, store.ProbeResult{Key: "a", Host: "zero", CheckedAt: zero}),
				journalLine(t, store.ProbeResult{Key: "a", Host: "real", CheckedAt: base}),
			},
			want: map[string]store.ProbeResult{"a": {Key: "a", Host: "real", CheckedAt: base}},
		},
		{
			name: "zero timestamp last does not overwrite a real timestamp",
			lines: []string{
				journalLine(t, store.ProbeResult{Key: "a", Host: "real", CheckedAt: base}),
				journalLine(t, store.ProbeResult{Key: "a", Host: "zero", CheckedAt: zero}),
			},
			want: map[string]store.ProbeResult{"a": {Key: "a", Host: "real", CheckedAt: base}},
		},
		{
			name: "equal zero timestamps: later record wins",
			lines: []string{
				journalLine(t, store.ProbeResult{Key: "a", Host: "first", CheckedAt: zero}),
				journalLine(t, store.ProbeResult{Key: "a", Host: "second", CheckedAt: zero}),
			},
			want: map[string]store.ProbeResult{"a": {Key: "a", Host: "second", CheckedAt: zero}},
		},
		{
			name: "empty key participates in the reduce",
			lines: []string{
				journalLine(t, store.ProbeResult{Key: "", Host: "empty-early", CheckedAt: base}),
				journalLine(t, store.ProbeResult{Key: "", Host: "empty-late", CheckedAt: later}),
				journalLine(t, store.ProbeResult{Key: "a", Host: "a", CheckedAt: base}),
			},
			want: map[string]store.ProbeResult{
				"":  {Key: "", Host: "empty-late", CheckedAt: later},
				"a": {Key: "a", Host: "a", CheckedAt: base},
			},
		},
		{
			name: "blank, whitespace-only and CRLF lines are skipped",
			lines: []string{
				"",
				"   ",
				journalLine(t, store.ProbeResult{Key: "a", Host: "first", CheckedAt: base}) + "\r",
				"",
				" " + journalLine(t, store.ProbeResult{Key: "a", Host: "second", CheckedAt: later}) + " " + "\r",
				"\r",
			},
			want: map[string]store.ProbeResult{"a": {Key: "a", Host: "second", CheckedAt: later}},
		},
		{
			name:    "corrupt line rejects the whole journal",
			lines:   []string{journalLine(t, store.ProbeResult{Key: "a", Host: "h", CheckedAt: base}), `{"key":`},
			wantErr: "decode ",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "probe-results.jsonl")
			if !tc.missing {
				require.NoError(t, os.WriteFile(path, []byte(strings.Join(tc.lines, "\n")), 0o600))
			}

			got, gotErr := store.LatestProbeByKey(path)

			want, wantErr := readAllReduce(path)
			require.Equal(t, wantErr, gotErr, "streaming error must equal the read-all oracle error")
			require.Equal(t, want, got, "streaming map must equal the read-all oracle map")

			if tc.wantErr != "" {
				require.Error(t, gotErr)
				require.Contains(t, gotErr.Error(), tc.wantErr+path+":")
				require.Nil(t, got)
				return
			}
			require.NoError(t, gotErr)
			require.NotNil(t, got)
			require.Equal(t, tc.want, got)
		})
	}
}

// TestLatestProbeByKeyEquivalence drives both implementations over generated
// journals (duplicate keys, equal and zero timestamps, the empty key, blank
// lines, CRLF, corrupt lines and an over-limit line) and requires identical
// maps and identical error strings.
func TestLatestProbeByKeyEquivalence(t *testing.T) {
	rng := rand.New(rand.NewSource(20261209))
	keys := []string{"", "a", "b", "c", "d", "e", "a"}
	times := []time.Time{
		{},
		time.Unix(1000, 0).UTC(),
		time.Unix(2000, 0).UTC(),
		time.Unix(2000, 0).UTC(),
		time.Unix(3000, 0).UTC(),
	}

	for i := range 40 {
		var b strings.Builder
		for j := range rng.Intn(150) {
			line, err := json.Marshal(store.ProbeResult{
				Key:       keys[rng.Intn(len(keys))],
				Host:      fmt.Sprintf("h%d-%d", i, j),
				Alive:     rng.Intn(2) == 0,
				CheckedAt: times[rng.Intn(len(times))],
			})
			require.NoError(t, err)
			b.Write(line)
			if rng.Intn(6) == 0 {
				b.WriteString("\r\n")
			} else {
				b.WriteString("\n")
			}
			if rng.Intn(8) == 0 {
				b.WriteString("\n   \n")
			}
		}

		path := filepath.Join(t.TempDir(), fmt.Sprintf("generated-%d.jsonl", i))
		require.NoError(t, os.WriteFile(path, []byte(b.String()), 0o600))

		got, gotErr := store.LatestProbeByKey(path)
		want, wantErr := readAllReduce(path)
		require.Equal(t, wantErr, gotErr)
		require.Equal(t, want, got)
	}

	bad := []string{
		`{"key":`,
		`not json`,
		`{"key":"a","checked_at":"not-a-time"}`,
		`{"key":"a","rtt_ms":"NaN"}`,
	}
	for i, line := range bad {
		journal := journalLine(t, store.ProbeResult{Key: "ok", Host: "h", CheckedAt: time.Unix(1000, 0).UTC()}) +
			"\n" + line + "\n" +
			journalLine(t, store.ProbeResult{Key: "ok2", Host: "h2", CheckedAt: time.Unix(2000, 0).UTC()})
		path := filepath.Join(t.TempDir(), fmt.Sprintf("corrupt-%d.jsonl", i))
		require.NoError(t, os.WriteFile(path, []byte(journal), 0o600))

		got, gotErr := store.LatestProbeByKey(path)
		want, wantErr := readAllReduce(path)
		require.Error(t, wantErr)
		require.Equal(t, wantErr.Error(), gotErr.Error())
		require.Nil(t, got)
		require.Nil(t, want)
	}
}

// TestLatestProbeByKeyLineLimitEquivalence pins the 1 MiB scanner cap of
// ReadProbeResults: an over-limit line must fail identically through both
// paths instead of being silently accepted or rejected differently.
func TestLatestProbeByKeyLineLimitEquivalence(t *testing.T) {
	oversized := `{"key":"` + strings.Repeat("x", 1<<20) + `"}`
	path := filepath.Join(t.TempDir(), "oversized.jsonl")
	require.NoError(t, os.WriteFile(path, []byte(oversized+"\n"), 0o600))

	got, gotErr := store.LatestProbeByKey(path)
	want, wantErr := readAllReduce(path)
	require.Error(t, wantErr)
	require.Error(t, gotErr)
	require.Equal(t, wantErr.Error(), gotErr.Error())
	require.Nil(t, got)
	require.Nil(t, want)
}
