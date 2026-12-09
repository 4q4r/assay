package probe

// Pre-filter verdict (owner ruling «А», 2026-11-30): the cheap TCP
// pre-filter dial IS a check. A candidate whose endpoint fails the dial in
// a wave gets a REAL failed verdict in that wave — its own failure kind,
// the drop reason in Reason, one record per link sharing the endpoint — and
// follows the same store path as any probe failure. Unchanged non-verdicts:
// a dial interrupted by wave teardown is not a verdict (the link passes
// through unchecked), UDP transports bypass the pre-filter, and the skip
// sets are resolved BEFORE the pre-filter (a skipped node is not dialled
// and gets no record).

import (
	"context"
	"errors"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"assay/internal/model"
	"assay/internal/store"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pvWave is one pre-filter wave's output: the verdicts, the wave report,
// the keys that reached the batch factory, and the wave log.
type pvWave struct {
	results  []store.ProbeResult
	report   WaveReport
	arrivals []string
	log      string
}

// prefilterWave runs one wave with the pre-filter ON over the given nodes
// and dial seam, with a batch factory that records its arrivals and hands
// out the given socks address.
func prefilterWave(
	t *testing.T,
	nodes []*model.Node,
	dial dialFunc,
	resultsPath string,
) pvWave {
	t.Helper()
	site := healthySite(t)
	socks := newSocksServer(t, site.Listener.Addr().String())
	var arrivals []string
	factory := func(_ context.Context, batch []*model.Node) (BatchSocksInstance, error) {
		for _, n := range batch {
			arrivals = append(arrivals, n.Key)
		}
		addrs := make([]string, len(batch))
		for i := range addrs {
			addrs[i] = socks.Addr()
		}
		return &fakeBatchInstance{addrs: addrs}, nil
	}
	opts := baseOpts(site.URL, exitIPEcho(t, "9.9.9.9"))
	opts.Threads = 1
	opts.BatchSize = 1
	opts.Attempts = 1
	opts.ExitProbe = falsePtr()
	opts.TCPPrefilter = nil // absent = ON
	opts.TCPPrefilterWorkers = 4
	opts.TCPPrefilterTimeout = time.Second
	opts.dialer = dial
	fixed := time.Date(2026, 11, 30, 19, 26, 0, 0, time.UTC)
	opts.Now = func() time.Time { return fixed }
	var log strings.Builder
	opts.Progress = &log
	var report WaveReport
	opts.Report = &report

	results, err := RunWithBatchFactory(context.Background(), nodes, nil, factory, opts, resultsPath)
	require.NoError(t, err)
	return pvWave{results: results, report: report, arrivals: arrivals, log: log.String()}
}

func liveEndpoint(t *testing.T, site *httptest.Server) (string, int) {
	t.Helper()
	host, portStr, err := net.SplitHostPort(site.Listener.Addr().String())
	require.NoError(t, err)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)
	return host, port
}

// TestPrefilterDeadWritesFailedVerdict: the record shape, the per-link
// fan-out, the fixed wave timestamp, and the fact that a dead endpoint
// never reaches a batch.
func TestPrefilterDeadWritesFailedVerdict(t *testing.T) {
	site := healthySite(t)
	liveHost, livePort := liveEndpoint(t, site)
	deadHost, deadPort := refusedEndpoint(t)
	deadA := tcpNode("pv-a", deadHost, deadPort)
	deadB := tcpNode("pv-b", deadHost, deadPort) // a second link on the same endpoint
	alive := tcpNode("pv-alive", liveHost, livePort)
	nodes := []*model.Node{deadA, alive, deadB}

	seam := &countingDialer{} // real dials: the refused endpoint refuses
	wave := prefilterWave(t, nodes, seam.dial, "")
	results, report, arrivals, log := wave.results, wave.report, wave.arrivals, wave.log

	require.Len(t, results, 3, "every node ends the wave with a verdict, in input order")
	assert.Equal(t, []string{deadA.Key, alive.Key, deadB.Key},
		[]string{results[0].Key, results[1].Key, results[2].Key})
	for i := range 2 {
		dead := results[0]
		if i == 1 {
			dead = results[2]
		}
		assert.Equal(t, store.ProbeResult{
			Key: dead.Key, Host: "127.0.0.1", Alive: false, Status: "failed",
			Reason:      "tcp pre-filter: refused (endpoint closed to a plain TCP dial; never probed)",
			FailureKind: FailureKindPrefilter,
			CheckedAt:   time.Date(2026, 11, 30, 19, 26, 0, 0, time.UTC),
		}, dead, "the pre-filter verdict is a real failed record with its own kind")
	}
	assert.True(t, results[1].Alive, "the live endpoint is really probed")
	assert.NotEqual(t, FailureKindPrefilter, results[1].FailureKind)

	assert.Equal(t, []string{alive.Key}, arrivals, "a dead endpoint never reaches a batch")
	assert.Len(t, seam.calls(), 2, "one dial per unique endpoint")
	assert.Equal(t, WaveReport{
		Candidates:       3,
		PrefilterDropped: 2,
		PrefilterReasons: map[string]int{dialClassRefused: 2},
		Probed:           1,
		ProbedAlive:      1,
		CarryClasses:     map[string]int{},
	}, report, "the drop is a verdict row, never a carry-over row")
	assert.Equal(t, 1, strings.Count(log, "probe pre-filter:"),
		"the pre-filter keeps its own per-reason line")
	requireCarry(t, log, nil)
}

// TestPrefilterVerdictEveryDialReasonCountsTheSame: ruling (a) — timeout,
// refused, dns, unreachable, reset and any other class all write the same
// failed verdict, each with its drop reason; no exception, no mitigation.
func TestPrefilterVerdictEveryDialReasonCountsTheSame(t *testing.T) {
	tests := []struct {
		class string
		err   error
	}{
		{"refused", &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}},
		{"timeout", &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}},
		{"dns", &net.DNSError{Err: "no such host", Name: "blocked.example", IsNotFound: true}},
		{"unreachable", os.NewSyscallError("connect", syscall.EHOSTUNREACH)},
		{"reset", os.NewSyscallError("connect", syscall.ECONNRESET)},
		{"other", errors.New("weird failure")},
	}
	for _, tt := range tests {
		t.Run(tt.class, func(t *testing.T) {
			site := healthySite(t)
			liveHost, livePort := liveEndpoint(t, site)
			n := tcpNode("pv-"+tt.class, liveHost, livePort)
			wave := prefilterWave(t, []*model.Node{n}, (&countingDialer{err: tt.err}).dial, "")
			results, report, arrivals, log := wave.results, wave.report, wave.arrivals, wave.log

			require.Len(t, results, 1, "one failed verdict")
			r := results[0]
			assert.False(t, r.Alive)
			assert.Equal(t, "failed", r.Status)
			assert.Equal(t, FailureKindPrefilter, r.FailureKind)
			assert.Contains(t, r.Reason, "tcp pre-filter: "+tt.class,
				"the drop reason travels in Reason")
			assert.Equal(t, 1, report.PrefilterDropped)
			assert.Equal(t, map[string]int{tt.class: 1}, report.PrefilterReasons,
				"every dial reason counts the same way in the per-reason split")
			assert.Zero(t, report.Probed, "the node never reached a probe")
			assert.Empty(t, arrivals, "never batched")
			requireCarry(t, log, nil)
		})
	}
}

// TestPrefilterVerdictSkipSetsAreResolvedFirst: ruling (c) — the skip sets
// run before the pre-filter and stay as they are: a skipped node is not
// dialled, even on a dead endpoint, and gets no record.
func TestPrefilterVerdictSkipSetsAreResolvedFirst(t *testing.T) {
	site := healthySite(t)
	kaHost, kaPort := refusedEndpoint(t)
	freshHost, freshPort := refusedEndpoint(t)
	plainHost, plainPort := refusedEndpoint(t)
	now := time.Now().UTC()
	known := tcpNode("pv-ka", kaHost, kaPort)
	fresh := tcpNode("pv-fresh", freshHost, freshPort)
	plain := tcpNode("pv-plain", plainHost, plainPort)
	nodes := []*model.Node{known, fresh, plain}

	seam := &countingDialer{} // real dials: every fixture endpoint refuses
	run := func(t *testing.T) []store.ProbeResult {
		t.Helper()
		opts := baseOpts(site.URL, exitIPEcho(t, "9.9.9.9"))
		opts.Threads = 1
		opts.BatchSize = 10
		opts.Attempts = 1
		opts.ExitProbe = falsePtr()
		opts.TCPPrefilter = nil
		opts.TCPPrefilterWorkers = 4
		opts.dialer = seam.dial
		opts.SkipFreshWithin = time.Hour
		opts.Latest = map[string]store.ProbeResult{
			fresh.Key: {Key: fresh.Key, Alive: true, Status: "passed", CheckedAt: now.Add(-time.Minute)},
		}
		opts.KnownAliveTTL = time.Hour
		opts.KnownAlive = map[string]store.KnownAliveRecord{
			known.Key: {Key: known.Key, LastSeen: now.Add(-time.Minute), LastStatus: "passed"},
		}
		var log strings.Builder
		opts.Progress = &log
		var report WaveReport
		opts.Report = &report
		results, err := RunWithBatchFactory(context.Background(), nodes,
			tunnelFactory(newSocksServer(t, site.Listener.Addr().String()).Addr()), nil, opts, "")
		require.NoError(t, err)
		assert.Equal(t, 1, report.PrefilterDropped)
		assert.Equal(t, 1, report.SkippedFresh)
		assert.Equal(t, 1, report.SkippedKnownAlive)
		return results
	}
	results := run(t)

	require.Len(t, results, 1, "only the unskipped node gets a record")
	assert.Equal(t, plain.Key, results[0].Key)
	assert.Equal(t, FailureKindPrefilter, results[0].FailureKind)
	calls := strings.Join(seam.calls(), " ")
	assert.Contains(t, calls, net.JoinHostPort(plainHost, strconv.Itoa(plainPort)))
	assert.NotContains(t, calls, net.JoinHostPort(kaHost, strconv.Itoa(kaPort)),
		"a known-alive node is not dialled")
	assert.NotContains(t, calls, net.JoinHostPort(freshHost, strconv.Itoa(freshPort)),
		"a fresh-passed node is not dialled")
}

// TestPrefilterVerdictReplacesOlderPassInJournal: the verdict is the
// latest-per-key record — an older PASS is superseded on disk exactly like
// a real probe failure supersedes it.
func TestPrefilterVerdictReplacesOlderPassInJournal(t *testing.T) {
	deadHost, deadPort := refusedEndpoint(t)
	n := tcpNode("pv-journal", deadHost, deadPort)
	path := filepath.Join(t.TempDir(), "probe-results.jsonl")
	// Older than the wave's fixed clock (prefilterWave pins Now): the
	// journal keeps the newest CheckedAt per key, as in production.
	t0 := time.Date(2026, 11, 30, 17, 26, 0, 0, time.UTC)
	old := store.ProbeResult{Key: n.Key, Host: n.Host, Alive: true, Status: "passed", Checks: 2, TotalChecks: 2, RTTMs: 100, CheckedAt: t0}
	require.NoError(t, store.AppendProbeResults(path, []store.ProbeResult{old}))

	results := prefilterWave(t, []*model.Node{n}, (&countingDialer{}).dial, path).results
	require.Len(t, results, 1)

	latest, err := store.LatestProbeByKey(path)
	require.NoError(t, err)
	require.Contains(t, latest, n.Key)
	assert.Equal(t, results[0], latest[n.Key], "the journal holds exactly the wave's verdict")
	assert.False(t, latest[n.Key].Alive, "the old PASS is superseded")
	stored, err := store.ReadProbeResults(path)
	require.NoError(t, err)
	assert.Len(t, stored, 1, "latest-per-key: one line, no history growth")
}

// TestPrefilterVerdictNeverPollutesCalibration: ruling (e) — the node never
// reached a probe, so it must not count as a probe timeout (even when the
// DROP REASON is a timeout) and must not contribute a sample.
func TestPrefilterVerdictNeverPollutesCalibration(t *testing.T) {
	site := healthySite(t)
	liveHost, livePort := liveEndpoint(t, site)
	timeoutDrop := tcpNode("pv-cal-timeout", liveHost, livePort)
	dnsDrop := tcpNode("pv-cal-dns", liveHost, livePort)
	results := prefilterWave(t, []*model.Node{timeoutDrop, dnsDrop},
		(&countingDialer{err: &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}}).dial, "").results
	require.Len(t, results, 2)
	for _, r := range results {
		assert.Contains(t, r.Reason, "tcp pre-filter: timeout")
	}

	agg := Aggregate(results)
	assert.Zero(t, agg.TimedOutCount, "a pre-filter timeout is NOT a probe timeout")
	assert.Empty(t, agg.ObservedRTTMs, "a pre-filter verdict carries no RTT sample")
}

// TestPrefilterCanceledDialWritesNoVerdict: ruling (b) — a dial interrupted
// by wave teardown is not a verdict: the link passes through unchecked, and
// with the wave dead it is carried over (wave-ended), never failed.
func TestPrefilterCanceledDialWritesNoVerdict(t *testing.T) {
	deadHost, deadPort := refusedEndpoint(t)
	n := tcpNode("pv-cancel", deadHost, deadPort)
	seam := &countingDialer{block: true}

	probeSite := healthySite(t)
	opts := baseOpts(probeSite.URL, exitIPEcho(t, "9.9.9.9"))
	opts.Threads = 1
	opts.BatchSize = 10
	opts.Attempts = 1
	opts.ExitProbe = falsePtr()
	opts.TCPPrefilter = nil
	opts.TCPPrefilterWorkers = 1
	opts.dialer = seam.dial
	var log strings.Builder
	opts.Progress = &log
	var report WaveReport
	opts.Report = &report

	socks := newSocksServer(t, probeSite.Listener.Addr().String())
	bf := BatchFactory(func(_ context.Context, batch []*model.Node) (BatchSocksInstance, error) {
		addrs := make([]string, len(batch))
		for i := range addrs {
			addrs[i] = socks.Addr()
		}
		return &fakeBatchInstance{addrs: addrs}, nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	results, err := RunWithBatchFactory(ctx, []*model.Node{n}, nil, bf, opts, "")
	require.NoError(t, err)
	assert.Empty(t, results, "no verdict from a torn-down wave")
	assert.Zero(t, report.PrefilterDropped, "a cancelled dial is not a pre-filter verdict")
	assert.Equal(t, 1, report.CarriedOver)
	assert.Equal(t, map[string]int{carryWaveEnded: 1}, report.CarryClasses)
	assert.Contains(t, log.String(), "unchecked 1", "the pre-filter line still names the unchecked dial")
}

// TestPrefilterVerdictUDPBypassReachesRealProbe: ruling (b) — a UDP
// transport is never TCP-dialed; it reaches the real probe even when its
// TCP port is closed (pinned at the wave level by the record's kind).
func TestPrefilterVerdictUDPBypassReachesRealProbe(t *testing.T) {
	deadHost, deadPort := refusedEndpoint(t)
	hy := model.NewNode("pf", "hysteria2", "uuid-pv-hy", deadHost, deadPort, map[string]string{"security": "tls"})

	wave := prefilterWave(t, []*model.Node{hy}, (&countingDialer{}).dial, "")
	results, report, arrivals := wave.results, wave.report, wave.arrivals
	require.Len(t, results, 1)
	assert.NotEqual(t, FailureKindPrefilter, results[0].FailureKind,
		"a UDP transport gets a real probe outcome, never a pre-filter verdict")
	assert.Equal(t, []string{hy.Key}, arrivals)
	assert.Zero(t, report.PrefilterDropped)
	assert.Equal(t, 1, report.Probed)
}

// TestPrefilterDropReasonsRenderForTheSummaryLine: the per-reason split of
// the cheap-dial drop renders on ONE line in the fixed class order, zero
// counts omitted, a class outside the order appended (never lost), and an
// all-refused wave reading at a glance.
func TestPrefilterDropReasonsRenderForTheSummaryLine(t *testing.T) {
	r := WaveReport{PrefilterReasons: map[string]int{
		dialClassTimeout: 19, dialClassRefused: 38483, dialClassDNS: 0,
	}}
	assert.Equal(t, "refused 38483, timeout 19", r.PrefilterDropReasons(),
		"fixed order regardless of map iteration; zero classes omitted")

	mixed := WaveReport{PrefilterReasons: map[string]int{
		dialClassOther: 1, dialClassReset: 2, dialClassUnreachable: 3, dialClassDNS: 4,
		dialClassTimeout: 5, dialClassRefused: 6,
	}}
	assert.Equal(t, "refused 6, timeout 5, dns 4, unreachable 3, reset 2, other 1", mixed.PrefilterDropReasons())

	future := WaveReport{PrefilterReasons: map[string]int{dialClassRefused: 1, "quantum": 7}}
	assert.Equal(t, "refused 1, quantum 7", future.PrefilterDropReasons(),
		"a class outside the fixed order is appended, never dropped")

	assert.Equal(t, "none", (&WaveReport{}).PrefilterDropReasons(), "nothing dropped → explicit none")
}

// TestSummaryLineShowsCheapDialMassRefusal: a wave where the cheap dial
// refused most endpoints and timed out on the rest is visible from the
// report alone: dropped == candidates, refused and timeout split, zero
// probed (controller, 2026-12-02: such a wave must read at a glance).
func TestSummaryLineShowsCheapDialMassRefusal(t *testing.T) {
	nodes := halvingNodes(t, "mass", 6)
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	timedOut := &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}
	seam := &countingDialer{next: func(_ context.Context, _, address string) (net.Conn, error) {
		if strings.HasSuffix(address, ":444") {
			return nil, timedOut
		}
		return nil, refused
	}}
	// halvingNodes builds unique hosts on one port; shift two of them to the
	// timeout port so both reasons appear.
	for i, n := range nodes {
		if i%3 == 0 {
			n.Port = 444
		}
	}
	wave := prefilterWave(t, nodes, seam.dial, "")
	assert.Equal(t, 6, wave.report.PrefilterDropped)
	assert.Equal(t, 4, wave.report.PrefilterReasons[dialClassRefused])
	assert.Equal(t, 2, wave.report.PrefilterReasons[dialClassTimeout])
	assert.Zero(t, wave.report.Probed)
	assert.Equal(t, "refused 4, timeout 2", wave.report.PrefilterDropReasons())
}
