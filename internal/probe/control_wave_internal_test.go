package probe

// Wave integration of the control-dial guard: a pre-filter REFUSAL inside a
// LAN-band control-refusal window is not written as a verdict (carried over
// without a verdict, no settle event); outside such windows behavior is
// byte-identical to owner ruling «А». Non-refused drops (timeout, dns, …)
// are never degraded. Deterministic: fake clock + real sampler/record or a
// fake guard; loopback endpoints only.

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"assay/internal/model"
	"assay/internal/store"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type controlWaveResult struct {
	results  []store.ProbeResult
	report   WaveReport
	arrivals []string
	settled  []string
	log      string
}

// liveEndpointNode returns the healthy-site endpoint and a node dialing it.
func liveEndpointNode(t *testing.T) (*model.Node, string, string) {
	t.Helper()
	site := healthySite(t)
	host, portStr, err := net.SplitHostPort(site.Listener.Addr().String())
	require.NoError(t, err)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)
	socks := newSocksServer(t, site.Listener.Addr().String())
	return tcpNode("ctl-live", host, port), site.URL, socks.Addr()
}

// runControlWave runs one pre-filtered wave through the production batch
// factory; dial=nil means the real loopback dialer.
func runControlWave(
	t *testing.T,
	nodes []*model.Node,
	siteURL, socksAddr string,
	guard ControlDialGuard,
	now func() time.Time,
	dial dialFunc,
) controlWaveResult {
	t.Helper()
	var arrivals []string
	factory := func(_ context.Context, batch []*model.Node) (BatchSocksInstance, error) {
		for _, n := range batch {
			arrivals = append(arrivals, n.Key)
		}
		addrs := make([]string, len(batch))
		for i := range addrs {
			addrs[i] = socksAddr
		}
		return &fakeBatchInstance{addrs: addrs}, nil
	}
	opts := baseOpts(siteURL, exitIPEcho(t, "9.9.9.9"))
	opts.Threads = 1
	opts.BatchSize = 1
	opts.Attempts = 1
	opts.ExitProbe = falsePtr()
	opts.TCPPrefilter = nil // absent = ON
	opts.TCPPrefilterWorkers = 4
	opts.TCPPrefilterTimeout = time.Second
	opts.ControlGuard = guard
	opts.Now = now
	opts.dialer = dial
	var settled []string
	opts.Settle = func(n *model.Node, _ store.ProbeResult) { settled = append(settled, n.Key) }
	var log strings.Builder
	opts.Progress = &log
	var report WaveReport
	opts.Report = &report

	results, err := RunWithBatchFactory(context.Background(), nodes, nil, factory, opts, "")
	require.NoError(t, err)
	return controlWaveResult{results: results, report: report, arrivals: arrivals, settled: settled, log: log.String()}
}

func controlTestSampler(refusalAt time.Time) *ControlSampler {
	sampler := NewControlSampler(ControlOptions{
		Endpoints:  []string{"ctl.example:443"},
		Interval:   2 * time.Second,
		LANCeiling: 10 * time.Millisecond,
	})
	if !refusalAt.IsZero() {
		sampler.record(ControlSample{
			Endpoint: "ctl.example:443",
			At:       refusalAt,
			Outcome:  ControlOutcomeRefused,
			Latency:  2 * time.Millisecond,
			LANBand:  true,
		})
	}
	return sampler
}

// TestControlGuardedWaveInWindowDegradesRefusals: refusals inside the
// control-refusal window produce NO verdicts: the two dead links are carried
// over as control-degraded, the alive node is still probed, no pre-filter
// verdict record is written, and the summary names N and M (M = 1 because
// both links share the single matched control sample).
func TestControlGuardedWaveInWindowDegradesRefusals(t *testing.T) {
	t0 := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	deadHost, deadPort := refusedEndpoint(t)
	deadA := tcpNode("ctl-a", deadHost, deadPort)
	deadB := tcpNode("ctl-b", deadHost, deadPort)
	live, siteURL, socksAddr := liveEndpointNode(t)
	sampler := controlTestSampler(t0)

	wave := runControlWave(t, []*model.Node{deadA, live, deadB}, siteURL, socksAddr,
		sampler, func() time.Time { return t0 }, nil)

	require.Len(t, wave.results, 1, "only the alive node yields a record — no verdict for degraded refusals")
	assert.Equal(t, live.Key, wave.results[0].Key)
	assert.True(t, wave.results[0].Alive)
	assert.Equal(t, []string{live.Key}, wave.arrivals, "degraded jobs never reach a batch")
	assert.Equal(t, []string{live.Key}, wave.settled, "degraded jobs emit no settle event")
	assert.Equal(t, WaveReport{
		Candidates:        3,
		PrefilterDegraded: 2,
		ControlRefused:    1,
		Probed:            1,
		ProbedAlive:       1,
		CarriedOver:       2,
		CarryClasses:      map[string]int{carryControlDegraded: 2},
		PrefilterReasons:  map[string]int{},
	}, wave.report)
	assert.Contains(t, wave.log, "probe pre-filter:")
	assert.Contains(t, wave.log, "filtered-dead 0")
	assert.Contains(t, wave.log, "passed-through 1")
	assert.Contains(t, wave.log, "unchecked 0, degraded 2; drops map[]")
	assert.Contains(t, wave.log,
		"probe carry-over: 2 nodes carried over without a verdict "+
			"(no real probe outcome this wave; stored state unchanged): "+
			"no-port 0, instance-boot 0, wave-ended 0, control-degraded 2")
}

// TestControlGuardedWaveOutOfWindowMatchesRulingA: with a control refusal
// outside the window (or no guard at all) the wave is byte-identical to
// plain ruling «А» — every refusal is a failed pre-filter verdict.
func TestControlGuardedWaveOutOfWindowMatchesRulingA(t *testing.T) {
	t0 := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	deadHost, deadPort := refusedEndpoint(t)
	deadA := tcpNode("ctl-a", deadHost, deadPort)
	deadB := tcpNode("ctl-b", deadHost, deadPort)
	live, siteURL, socksAddr := liveEndpointNode(t)
	nodes := []*model.Node{deadA, live, deadB}
	now := func() time.Time { return t0 }

	baseline := runControlWave(t, nodes, siteURL, socksAddr, nil, now, nil)
	outside := controlTestSampler(t0.Add(10 * time.Second)) // 10s away, interval 2s → outside [t-2s, t+2s]
	guarded := runControlWave(t, nodes, siteURL, socksAddr, outside, now, nil)

	require.Len(t, baseline.results, 3)
	require.Len(t, guarded.results, 3)
	// The dead-node verdicts are byte-identical (the live node's record holds
	// a real measured RTT/check timing, so it is compared semantically).
	assert.Equal(t, baseline.results[0], guarded.results[0], "outside the window the verdicts are identical to today")
	assert.Equal(t, baseline.results[2], guarded.results[2], "outside the window the verdicts are identical to today")
	assert.Equal(t, baseline.results[1].Key, guarded.results[1].Key)
	assert.True(t, guarded.results[1].Alive)
	assert.Equal(t, baseline.report, guarded.report)
	assert.Equal(t, baseline.arrivals, guarded.arrivals)
	assert.Equal(t, baseline.settled, guarded.settled)
	assert.Equal(t, baseline.log, guarded.log, "stage and carry lines are byte-identical")

	assert.Equal(t, 2, guarded.report.PrefilterDropped)
	assert.Equal(t, map[string]int{dialClassRefused: 2}, guarded.report.PrefilterReasons)
	assert.Zero(t, guarded.report.PrefilterDegraded)
	assert.Zero(t, guarded.report.ControlRefused)
	assert.Equal(t, FailureKindPrefilter, guarded.results[0].FailureKind)
	assert.Equal(t, FailureKindPrefilter, guarded.results[2].FailureKind)
	assert.NotContains(t, guarded.log, "degraded")
	assert.Contains(t, guarded.log,
		"probe carry-over: 0 nodes carried over without a verdict "+
			"(no real probe outcome this wave; stored state unchanged): "+
			"no-port 0, instance-boot 0, wave-ended 0")
}

// uniqueRefGuard returns a distinct ControlRefusal identity on every query
// (deterministic M-dedup test seam).
type uniqueRefGuard struct {
	mu sync.Mutex
	n  int
}

func (g *uniqueRefGuard) ControlRefusal(t time.Time) (ControlRefusal, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.n++
	return ControlRefusal{Endpoint: fmt.Sprintf("ctl-%d.example:443", g.n), At: t}, true
}

// TestControlGuardedWaveCountsDistinctControlRefusals: two refused endpoints
// matching two different control samples report M=2 in the summary.
func TestControlGuardedWaveCountsDistinctControlRefusals(t *testing.T) {
	t0 := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	hostA, portA := refusedEndpoint(t)
	hostB, portB := refusedEndpoint(t)
	require.NotEqual(t, net.JoinHostPort(hostA, strconv.Itoa(portA)), net.JoinHostPort(hostB, strconv.Itoa(portB)),
		"the two refused endpoints must differ for the dedup test")
	deadA := tcpNode("ctl-da", hostA, portA)
	deadB := tcpNode("ctl-db", hostB, portB)
	_, siteURL, socksAddr := liveEndpointNode(t)

	wave := runControlWave(t, []*model.Node{deadA, deadB}, siteURL, socksAddr,
		&uniqueRefGuard{}, func() time.Time { return t0 }, nil)

	assert.Empty(t, wave.results, "both refusals degraded — zero verdicts")
	assert.Empty(t, wave.arrivals)
	assert.Empty(t, wave.settled)
	assert.Equal(t, 2, wave.report.PrefilterDegraded)
	assert.Equal(t, 2, wave.report.ControlRefused)
	assert.Zero(t, wave.report.PrefilterDropped)
	assert.Equal(t, 2, wave.report.CarriedOver)
	assert.Equal(t, map[string]int{carryControlDegraded: 2}, wave.report.CarryClasses)
	assert.Contains(t, wave.log, "control-degraded 2")
}

// alwaysRefusalGuard claims a LAN-band refusal for every query.
type alwaysRefusalGuard struct{}

func (alwaysRefusalGuard) ControlRefusal(time.Time) (ControlRefusal, bool) {
	return ControlRefusal{Endpoint: "ctl.example:443", At: time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)}, true
}

// TestControlGuardNeverDegradesNonRefusedDrops: the guard applies ONLY to
// REFUSED dials — a timeout (or any other class) stays a pre-filter verdict
// even while a control refusal is matched.
func TestControlGuardNeverDegradesNonRefusedDrops(t *testing.T) {
	t0 := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	deadHost, deadPort := refusedEndpoint(t)
	node := tcpNode("ctl-timeout", deadHost, deadPort)
	_, siteURL, socksAddr := liveEndpointNode(t)
	timeoutDial := func(context.Context, string, string) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}
	}

	wave := runControlWave(t, []*model.Node{node}, siteURL, socksAddr,
		alwaysRefusalGuard{}, func() time.Time { return t0 }, timeoutDial)

	require.Len(t, wave.results, 1, "timeout is not a refusal — it stays a verdict")
	assert.Equal(t, FailureKindPrefilter, wave.results[0].FailureKind)
	assert.Contains(t, wave.results[0].Reason, "tcp pre-filter: timeout")
	assert.Equal(t, 1, wave.report.PrefilterDropped)
	assert.Zero(t, wave.report.PrefilterDegraded)
	assert.Zero(t, wave.report.ControlRefused)
	assert.Equal(t, map[string]int{dialClassTimeout: 1}, wave.report.PrefilterReasons)
}
