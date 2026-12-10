package geo

// Streaming-activation seam pins (design §2): the ReportSink fires after the
// report is visible to Flush and OUTSIDE the classifier mutex, a late battery
// completion still fires it, and the exported BuildRecord reproduces the old
// mergeGeoRecords body byte-for-byte.

import (
	"sync"
	"testing"
	"time"

	"assay/internal/model"
	"assay/internal/store"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testNode(key, host string) *model.Node {
	return &model.Node{Key: key, Source: "s", Scheme: "vless", Host: host, Port: 443}
}

// TestReportSinkFiresAfterRecord pins design §2.2: the sink sees exactly the
// report Flush will see, and it is invoked with the classifier mutex released
// (a sink that takes c.mu must not deadlock).
func TestReportSinkFiresAfterRecord(t *testing.T) {
	clf := NewClassifier(ClassifyInput{})
	n := testNode("sink-key", "sink.example.com")
	rep := NodeReport{
		Key:   n.Key,
		Geo:   &Response{Query: "203.0.113.9", Status: "success", CountryCode: "DE", Country: "Germany"},
		Class: ClassSelfReport,
	}

	var (
		mu        sync.Mutex
		gotNode   *model.Node
		gotReport NodeReport
		visible   bool
	)
	clf.SetReportSink(func(node *model.Node, r NodeReport) {
		// If record() held c.mu across the sink call, this lock never returns.
		clf.mu.Lock()
		stored, ok := clf.reports[n.Key]
		clf.mu.Unlock()
		mu.Lock()
		gotNode, gotReport = node, r
		visible = ok && stored.Key == r.Key && stored.Class == r.Class
		mu.Unlock()
	})

	clf.record(n, rep)

	mu.Lock()
	defer mu.Unlock()
	require.NotNil(t, gotNode)
	assert.Same(t, n, gotNode, "the sink receives the node pointer that was recorded")
	assert.Equal(t, rep.Key, gotReport.Key)
	assert.Equal(t, rep.Class, gotReport.Class)
	assert.True(t, visible, "the sink must observe the report already stored for Flush")

	// Flush folds the very same report into the written record.
	clf.readGeo = func(string) ([]*model.GeoRecord, error) { return nil, nil }
	var written []*model.GeoRecord
	clf.writeGeo = func(_ string, recs []*model.GeoRecord) error {
		written = recs
		return nil
	}
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	probeByKey := map[string]store.ProbeResult{
		n.Key: {Key: n.Key, Host: n.Host, Alive: true, ExitIP: "203.0.113.9", CheckedAt: now},
	}
	_, _, err := clf.Flush(nil, []*model.Node{n}, probeByKey, 1, now)
	require.NoError(t, err)
	require.Len(t, written, 1)
	assert.Equal(t, "de", written[0].Country, "Flush sees the report the sink announced")
}

// TestReportSinkLateCompletion covers the 20-minute budget path: ClassifyNode
// returns while the battery goroutine keeps running; when the battery finally
// records, the sink still fires (from that goroutine, after the caller is
// gone). The coordinator may drop such a report; the seam must announce it.
func TestReportSinkLateCompletion(t *testing.T) {
	clf := NewClassifier(ClassifyInput{})
	n := testNode("late-key", "late.example.com")

	fired := make(chan NodeReport, 1)
	clf.SetReportSink(func(_ *model.Node, r NodeReport) { fired <- r })

	callerReturned := make(chan struct{})
	go func() {
		<-callerReturned
		clf.record(n, NodeReport{Key: n.Key, Class: ClassUnknown, Detail: "battery finished late"})
	}()
	close(callerReturned) // ClassifyNode's budget returned without waiting

	select {
	case r := <-fired:
		assert.Equal(t, n.Key, r.Key)
		assert.Equal(t, ClassUnknown, r.Class)
	case <-time.After(5 * time.Second):
		t.Fatal("a late battery completion must still fire the report sink")
	}
}

// mergeRecordOracle is the PRE-EXTRACTION mergeGeoRecords loop body, copied
// verbatim. BuildRecord must reproduce it exactly (design §2.2: Flush calls
// the same function, so the two can never drift).
func mergeRecordOracle(
	prev *model.GeoRecord, n *model.Node, pr store.ProbeResult,
	report *NodeReport, now time.Time, waveSeq uint64,
) *model.GeoRecord {
	rec := &model.GeoRecord{
		Source: n.Source, Scheme: n.Scheme, Host: n.Host, Port: n.Port,
		FirstSeen: now.Format(time.RFC3339), LastSeen: now.Format(time.RFC3339),
		RiskScore: -1, ScamalyticsScore: -1, AbuseScore: -1,
	}
	if prev != nil {
		rec = prev
		rec.LastSeen = now.Format(time.RFC3339)
	}
	rec.ApplyProbe(pr.Alive, pr.RTTMs, pr.SpeedBPS, pr.CheckedAt)
	applyReport(rec, report, pr.ExitIP)
	if pr.Alive {
		rec.AliveStreak++
		if waveSeq > 0 {
			rec.AliveWaveSeq = int(waveSeq) //nolint:gosec // wave seq fits in int
		} else {
			rec.AliveWaveSeq++
		}
		rec.LastAliveAt = now.Format(time.RFC3339)
	} else {
		rec.AliveStreak = 0
	}
	return rec
}

func TestBuildRecordMatchesMerge(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 30, 0, 0, time.UTC)
	probedAt := now.Add(-2 * time.Second)
	n := testNode("build-key", "build.example.com")

	selfReport := &NodeReport{
		Key: n.Key,
		Geo: &Response{
			Query: "198.51.100.7", CountryCode: "NL", Country: "Netherlands",
			City: "Amsterdam", AS: "AS64500 Example", ISP: "Example ISP",
		},
		Class: ClassSelfReport,
	}
	hijack := &NodeReport{
		Key:     n.Key,
		Class:   ClassSelfReportHTTPS,
		HTTPS:   &InfoResponse{IP: "198.51.100.8", City: "Delft", Country: "NL", Org: "AS64501 Example"},
		Unlocks: &model.MediaUnlockStatus{Hijack: true, CheckedAt: probedAt.Format(time.RFC3339)},
	}
	unknown := &NodeReport{Key: n.Key, Class: ClassUnknown, Detail: "all rungs failed"}

	seed := func() *model.GeoRecord {
		return &model.GeoRecord{
			Tag: "pool-nl-01", Source: "s", Scheme: "vless", Host: n.Host, Port: 443,
			IP: "198.51.100.1", Country: "NL", City: "Rotterdam", ASN: "AS64500",
			GeoSource: "self-report", FirstSeen: "2026-01-01T00:00:00Z",
			LastSeen: "2026-11-01T00:00:00Z", LastProbe: "2026-11-01T00:00:00Z",
			Alive: true, AliveStreak: 4, AliveWaveSeq: 11, LastAliveAt: "2026-11-01T00:00:00Z",
			RiskScore: 12, ScamalyticsScore: -1, AbuseScore: -1, IPType: model.IPTypeResidential,
			MediaUnlocks: model.MediaUnlockStatus{Netflix: model.UnlockNetflixFull},
		}
	}

	cases := []struct {
		name    string
		prev    func() *model.GeoRecord
		pr      store.ProbeResult
		report  *NodeReport
		waveSeq uint64
	}{
		{
			name: "new identity alive with self-report",
			pr: store.ProbeResult{
				Key: n.Key, Host: n.Host, Alive: true, RTTMs: 88, SpeedBPS: 4200,
				ExitIP: "198.51.100.7", CheckedAt: probedAt,
			},
			report:  selfReport,
			waveSeq: 42,
		},
		{
			name: "existing identity folds onto prev",
			prev: seed,
			pr: store.ProbeResult{
				Key: n.Key, Host: n.Host, Alive: true, RTTMs: 51, SpeedBPS: 9000,
				ExitIP: "198.51.100.8", CheckedAt: probedAt,
			},
			report:  hijack,
			waveSeq: 43,
		},
		{
			name: "dead probe resets the streak",
			prev: seed,
			pr: store.ProbeResult{
				Key: n.Key, Host: n.Host, Alive: false, Reason: "dial-fail", CheckedAt: probedAt,
			},
			waveSeq: 43,
		},
		{
			name: "nil report keeps probe-only semantics",
			prev: seed,
			pr: store.ProbeResult{
				Key: n.Key, Host: n.Host, Alive: true, RTTMs: 33, CheckedAt: probedAt,
			},
			waveSeq: 44,
		},
		{
			name: "unknown class preserves prior geo",
			prev: seed,
			pr: store.ProbeResult{
				Key: n.Key, Host: n.Host, Alive: true, RTTMs: 70, ExitIP: "198.51.100.9",
				CheckedAt: probedAt,
			},
			report:  unknown,
			waveSeq: 45,
		},
		{
			name: "zero wave seq falls back to increment",
			pr: store.ProbeResult{
				Key: n.Key, Host: n.Host, Alive: true, RTTMs: 40, CheckedAt: probedAt,
			},
			waveSeq: 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var wantPrev, gotPrev *model.GeoRecord
			if tc.prev != nil {
				wantPrev, gotPrev = tc.prev(), tc.prev()
			}
			want := mergeRecordOracle(wantPrev, n, tc.pr, tc.report, now, tc.waveSeq)
			got := BuildRecord(gotPrev, n, tc.pr, tc.report, now, tc.waveSeq)
			require.Equal(t, want, got, "BuildRecord must reproduce the old merge loop body exactly")
		})
	}
}
