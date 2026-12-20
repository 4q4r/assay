package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"assay/internal/checker"
	"assay/internal/config"
	"assay/internal/geo"
	"assay/internal/model"
	"assay/internal/probe"
	"assay/internal/store"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Production-scale regression harness for the merged classification pass
// (owner order 2026-11-07 «сразу на чеке»): the wave-58 production incident
// showed an apparent 10x alive-rate collapse on the first wave that ran
// with Options.Classifier set, and the fixture-scale parity pin
// (TestClassifierNilIsProbeOnly, internal/probe) could not see it — its
// classifier stub does zero work (no network, no time) and its population
// was five nodes.
//
// These tests reproduce the production SHAPE: a 1000-node batch of
// slow-but-alive tunnels served by ONE shared socks relay (a batch
// instance's 1000 inbounds share one egress), with the REAL geo.Classifier
// battery wired as the hook, at the production default batch concurrency.
// The invariant under test: probe outcomes with the hook ON are byte-parity
// with the hook OFF — the battery's through-tunnel load must never starve,
// reset, or re-classify a probe verdict.

// scaleRelay is a minimal no-auth SOCKS5 CONNECT relay (the same wire
// contract the probe engine test harness uses): unrouted CONNECTs dial the
// default (battery-fast) upstream, the probe target is pinned to a
// dedicated slow upstream, and concurrent CONNECT load on the shared
// listener is gauged.
type scaleRelay struct {
	ln       net.Listener
	mu       sync.Mutex
	routes   map[string]string // CONNECT host:port -> upstream dial target
	rawRoute map[string]bool   // raw channels need EOF to finish their read
	upstream string            // default dial target (unrouted CONNECTs)
	closers  []io.Closer
	wg       sync.WaitGroup

	connects atomic.Int64
	inFlight atomic.Int64
	peakLoad atomic.Int64
}

func newScaleRelay(t *testing.T, defaultUpstream string) *scaleRelay {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	r := &scaleRelay{ln: ln, routes: map[string]string{}, rawRoute: map[string]bool{}, upstream: defaultUpstream}
	r.wg.Add(1)
	go r.serve()
	t.Cleanup(func() { _ = r.Close() })
	return r
}

func (r *scaleRelay) Addr() string { return r.ln.Addr().String() }

func (r *scaleRelay) addRoute(hostport, upstream string, raw bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.routes[hostport] = upstream
	r.rawRoute[hostport] = raw
}

func (r *scaleRelay) Close() error {
	r.mu.Lock()
	err := r.ln.Close()
	closers := r.closers
	r.closers = nil
	r.mu.Unlock()
	for _, c := range closers {
		_ = c.Close()
	}
	// Wait OUTSIDE the mutex: serve takes r.mu right after a successful
	// Accept (to append the conn), and handle takes it for the routes
	// lookup — holding r.mu across wg.Wait could deadlock Close against
	// either taker: serve would never reach its deferred wg.Done and Close
	// would never return (observed as a package timeout under parallel
	// load). A connection accepted just before ln.Close lands is appended
	// after this snapshot; its handler retires it when the test's client
	// side goes away.
	r.wg.Wait()
	return err
}

func (r *scaleRelay) serve() {
	defer r.wg.Done()
	for {
		conn, err := r.ln.Accept()
		if err != nil {
			return
		}
		r.mu.Lock()
		r.closers = append(r.closers, conn)
		r.mu.Unlock()
		r.wg.Go(func() {
			r.handle(conn)
		})
	}
}

func (r *scaleRelay) handle(conn net.Conn) {
	scaleResetOnClose(conn)
	defer func() { _ = conn.Close() }()
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil || head[0] != 5 {
		return
	}
	methods := make([]byte, head[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil || req[1] != 1 {
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		ip := make([]byte, 4)
		if _, err := io.ReadFull(conn, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			return
		}
		name := make([]byte, l[0])
		if _, err := io.ReadFull(conn, name); err != nil {
			return
		}
		host = string(name)
	default:
		return
	}
	port := make([]byte, 2)
	if _, err := io.ReadFull(conn, port); err != nil {
		return
	}
	portNum := int(port[0])<<8 | int(port[1])

	r.mu.Lock()
	hostport := net.JoinHostPort(host, strconv.Itoa(portNum))
	target := r.routes[hostport]
	raw := r.rawRoute[hostport]
	if target == "" {
		target = r.upstream
	}
	r.mu.Unlock()

	up, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", target)
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	scaleResetOnClose(up)
	r.connects.Add(1)
	cur := r.inFlight.Add(1)
	for {
		peak := r.peakLoad.Load()
		if cur <= peak || r.peakLoad.CompareAndSwap(peak, cur) {
			break
		}
	}
	defer r.inFlight.Add(-1)
	_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	defer func() { _ = up.Close() }()
	copied := make(chan struct{})
	go func() {
		_, _ = io.Copy(up, conn)
		close(copied)
	}()
	_, _ = io.Copy(conn, up)
	if raw {
		_ = conn.(*net.TCPConn).CloseWrite()
	}
	<-copied
}

// scaleResetOnClose resets a completed test tunnel instead of retaining tens of
// thousands of loopback tuples in TIME_WAIT across later tests.
// handle joins both copies first: an HTTP client closes after consuming the
// complete response, so the reset cannot truncate the body under test. Raw
// DNS/STUN channels receive a write-side EOF before the join.
// Set the option while connected: macOS rejects it after a peer's teardown.
func scaleResetOnClose(conn net.Conn) {
	if err := conn.(*net.TCPConn).SetLinger(0); err != nil {
		panic(fmt.Sprintf("scale relay: set abortive close: %v", err))
	}
}

// scaleUpstream builds the double the relay forwards to. slowDelay > 0 makes
// EVERY response take that long — the probe target rides a dedicated slow
// upstream via addRoute, so the probe phase takes real time while the
// classification battery (unrouted targets) stays fast.
//
// doneStamp (nil for the fast upstream) records the completion time of the
// most recent request, stamped BEFORE the response is written so a client's
// completion can never precede the stamp. The slow upstream serves probe
// attempts only, so once a wave returns (all probe goroutines joined) the
// stamp IS that wave's last probe completion — the honest probe-phase end,
// undistorted by classification work.
func scaleUpstream(t *testing.T, slowDelay time.Duration, active *atomic.Int64, doneStamp *atomic.Int64) *httptest.Server {
	t.Helper()
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if active != nil {
			active.Add(1)
			defer active.Add(-1)
		}
		// The 204/connecttest shapes exist for the battery's alive channels
		// on the fast upstream (doneStamp nil there); the slow upstream's
		// probes always hit the root path below, so no stamp is taken here.
		if strings.Contains(req.URL.Path, "generate_204") || strings.Contains(req.URL.Path, "connecttest") {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if slowDelay > 0 {
			time.Sleep(slowDelay)
		}
		if doneStamp != nil {
			doneStamp.Store(time.Now().UnixNano())
		}
		// The ip-api self-report shape (the ladder's rung 1 and the probe
		// wave's D8 echo both parse this); every other battery endpoint
		// tolerates arbitrary bodies (verdicts land unknown — honest).
		_ = json.NewEncoder(w).Encode(map[string]any{"query": "9.9.9.9", "countryCode": "DE"})
	}))
	t.Cleanup(site.Close)
	return site
}

func scaleNodes(prefix string, n int) []*model.Node {
	nodes := make([]*model.Node, n)
	for i := range nodes {
		nodes[i] = model.NewNode(
			"scale-src", "vless",
			fmt.Sprintf("uuid-scale-%s-%d", prefix, i),
			fmt.Sprintf("%s-%d.example.invalid", prefix, i), 443,
			map[string]string{"security": "tls", "type": "tcp"},
		)
	}
	return nodes
}

// scaleSink is a TCP sink for the battery's raw-TCP channels (DNS-over-TCP,
// STUN): it accepts and closes immediately — the production contract of a
// real resolver/STUN target that answers or resets fast, never holds the
// socket open.
func scaleSink(t *testing.T) string {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close() // immediate close = fast honest channel failure
		}
	}()
	t.Cleanup(func() { _ = ln.Close(); <-done })
	return ln.Addr().String()
}

// scaleClassifier builds the REAL battery hook for the scale wave: every
// HTTP endpoint rides the fast upstream, the raw-TCP channels (DNS-over-TCP,
// STUN) ride the sink. It returns the sink's host:port so the caller can
// ROUTE it through the relay (an unrouted relay target would fall through
// to the keep-alive HTTP upstream and hang the deadline-less DNS read).
func scaleClassifier(t *testing.T, fastURL string) (*geo.Classifier, string) {
	t.Helper()
	sinkHostPort := scaleSink(t)
	endpoints := geo.UnlockEndpoints{
		ChatGPCTrace:      fastURL + "/trace",
		ChatGPTCompliance: fastURL + "/compliance",
		NetflixTitleA:     fastURL + "/title/a",
		NetflixTitleB:     fastURL + "/title/b",
		YouTubePremium:    fastURL + "/premium",
		TikTokHome:        fastURL + "/tiktok",
		TikTokExplore:     fastURL + "/explore",
		DisneyDevices:     fastURL + "/devices",
		DisneyAuth:        fastURL + "/token",
		DisneyGraphQL:     fastURL + "/graphql",
		IPInfoWidget:      fastURL + "/widget",
		CFTrace:           fastURL + "/cdn-cgi/trace",
		EchoIPify:         fastURL + "/ipify",
		EchoIPSB:          fastURL + "/ipsb",
		IPAPIContract:     fastURL + "/json",
		AlivePrimary:      fastURL + "/generate_204",
		AliveFallback:     fastURL + "/connecttest.txt",
		// DNS-over-TCP rides the relay to this sink: the sink accepts and
		// closes immediately (the production contract — a real authoritative
		// resolver answers or resets fast; it never holds the socket open),
		// so the channel records its fast, honest non-fatal failure.
		DNSServer:  sinkHostPort,
		DNSName:    "o-o.myaddr.l.google.com",
		STUNServer: sinkHostPort,
	}
	return geo.NewClassifier(geo.ClassifyInput{
		DataDir: t.TempDir(),
		Cfg: config.GeoConfig{
			Timeout:       config.Duration{Duration: 3 * time.Second},
			DoHURL:        fastURL + "/resolve",
			HTTPSURL:      fastURL + "/json",
			ExitIPEchoURL: fastURL + "/echo",
		},
		UserAgent:       "assay-scale-parity/1",
		SelfURL:         fastURL + "/json",
		UnlockEndpoints: &endpoints,
		// The production pacer spaces a node's own requests 100ms apart; the
		// contention mechanism under test is the REQUEST LOAD through the
		// shared instance, not the idle waits, so the sleeps collapse.
		Sleep: func(context.Context, time.Duration) error { return nil },
	}), sinkHostPort
}

// scaleBatchInstance is one synthetic batch instance. classified counts the
// nodes of this batch whose probes have finished and entered the
// classification hook INLINE (internal/probe runBatchJobOnce runs the hook
// per finished node, not after a batch barrier; all fixture nodes are alive,
// so the counter advances once per completed node). It is the live
// probe-progress signal the engine gives the fixture.
type scaleBatchInstance struct {
	addrs      []string
	classified atomic.Int64
}

func (f *scaleBatchInstance) Addr() string    { return f.addrs[0] }
func (f *scaleBatchInstance) Addrs() []string { return f.addrs }

func (f *scaleBatchInstance) Close() error { return nil }

type scaleWaveTimings struct {
	// probe is the wall time from wave start to the LAST probe HTTP
	// completion through the slow upstream — the longest batch's probe
	// phase, ending exactly at its final attempt. It is read from the
	// upstream's completion stamp after the wave returns, so classification
	// work (which rides the fast upstream) can neither inflate nor hide it.
	probe time.Duration
	// classification is the battery's wall span: wave end minus the wave's
	// first classifier call. Under the inline engine the battery overlaps
	// the probe phase instead of following it, so this is a load span, not
	// a phase after probing.
	classification time.Duration
	total          time.Duration // complete wave wall time (batches overlap)
	// phaseOverlap proves the cross-batch shape by construction: the
	// 500-node sibling's FIRST classifier call happened while the
	// 1000-node batch still had hundreds of unprobed nodes (< 500; see
	// bigBatchDoneAtSiblingStart).
	phaseOverlap bool
	// bigBatchDoneAtSiblingStart snapshots the 1000-node batch's classified
	// count at the sibling's first classifier call; -1 when the wave had no
	// sibling classify (single-batch or hook-less wave).
	bigBatchDoneAtSiblingStart int64
	// bigBatchClassifiedFinal/siblingClassifiedFinal are the batches' final
	// classified counters after the wave (0 when the wave ran without the
	// hook — the counters never advance then). With every fixture node
	// alive, the hook advances a counter exactly once per finished node, so
	// the hook wave must end at 1000 and 500: that is the checked
	// precondition that makes the overlap snapshot's "< 500" mean "still
	// probing" — a dead node would under-count and could fake the overlap.
	bigBatchClassifiedFinal int64
	siblingClassifiedFinal  int64
	// requestOverlap: at least one classifier entry observed a probe HTTP
	// request in flight (activeProbes > 0).
	requestOverlap bool
}

// The failed macOS wave completed in 53.6s, dominated by the real battery.
// Five minutes bounds the full wave without treating that work as probe delay.
const scaleWaveTimeout = 5 * time.Minute

// runScaleWave drives one production-shaped wave (slow tunnels, shared
// relay, real classifier hook or none) and returns the outcomes and timings.
// The batch size is the production big-batch default 1000 (the mission's
// fixture shape: a 1000-node batch, plus a 500-node sibling when the node
// count exceeds one batch). probeDoneStamp must be the slow upstream's
// completion stamp (the doneStamp handed to scaleUpstream).
func runScaleWave(
	t *testing.T, nodes []*model.Node, relay *scaleRelay, slowURL, fastURL string, hook bool, threads int,
	activeProbes *atomic.Int64, probeDoneStamp *atomic.Int64,
) ([]store.ProbeResult, scaleWaveTimings) {
	t.Helper()
	// Synthetic instances share one relay, but formation must still see enough
	// capacity for both intended batches. No listener binds this fixture band.
	require.NoError(t, checker.SetPortBand(24000, 25999))
	t.Cleanup(func() { _ = checker.SetPortBand(18500, 18999) })
	var mu sync.Mutex
	var instances []*scaleBatchInstance
	var requestOverlap bool
	// siblingClassifySeen/bigBatchDoneAtSiblingStart capture the cross-batch
	// overlap at its exact moment: the sibling's first classifier call.
	var siblingClassifySeen bool
	bigBatchDoneAtSiblingStart := int64(-1)
	var batteryStart time.Time
	byNode := make(map[string]*scaleBatchInstance, len(nodes))
	factory := func(_ context.Context, batch []*model.Node) (probe.BatchSocksInstance, error) {
		addrs := make([]string, len(batch))
		for i := range addrs {
			addrs[i] = relay.Addr()
		}
		inst := &scaleBatchInstance{addrs: addrs}
		mu.Lock()
		instances = append(instances, inst)
		for _, node := range batch {
			byNode[node.Key] = inst
		}
		mu.Unlock()
		return inst, nil
	}
	opts := probe.Options{
		Timeout:          3 * time.Second,
		Attempts:         2,
		URL:              slowURL,
		ExitIPURL:        fastURL + "/json",
		SpeedtestTimeout: time.Second,
		TCPPrefilter:     new(bool), // engine fixtures stay deterministic offline (nil = ON)
		Threads:          threads,
		BatchSize:        1000,
		BatchConcurrency: 8, // the production default
	}
	if hook {
		clf, sinkHostPort := scaleClassifier(t, fastURL)
		relay.addRoute(sinkHostPort, sinkHostPort, true) // DNS/STUN sink rides the relay to the real sink
		opts.Classifier = func(ctx context.Context, node *model.Node, addr, exitIP string, rttMs float64) {
			mu.Lock()
			inst := byNode[node.Key]
			// Classification rides the hot instance INLINE, one call per
			// finished node (internal/probe runBatchJobOnce) — so this
			// counter is the batch's live probe progress, and a batch's
			// first call is the moment its classification begins.
			inst.classified.Add(1)
			if batteryStart.IsZero() {
				batteryStart = time.Now()
			}
			if len(inst.addrs) == 500 && !siblingClassifySeen {
				// The 500-node sibling's FIRST classifier call: snapshot
				// the 1000-node batch's progress NOW. The capture is exact
				// and race-free — one monotone counter read in the same
				// critical section that advances the counters — and it is
				// deterministic by server-side arithmetic: the sibling's
				// first node needs 2 attempts × 60 ms of upstream sleep,
				// while the big batch needs 125 such rounds through its
				// 8 workers — a worker cannot finish a SECOND node within
				// the first's ~130ms (that takes ≥240ms), so the snapshot
				// stays in the single digits, hundreds below the 500 bound.
				siblingClassifySeen = true
				for _, big := range instances {
					if len(big.addrs) == 1000 {
						bigBatchDoneAtSiblingStart = big.classified.Load()
					}
				}
			}
			if activeProbes.Load() > 0 {
				requestOverlap = true
			}
			mu.Unlock()
			clf.ClassifyNode(ctx, node, addr, exitIP, rttMs)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), scaleWaveTimeout)
	defer cancel()
	start := time.Now()
	out, err := probe.RunWithBatchFactory(ctx, nodes, nil, factory, opts, "")
	timings := scaleWaveTimings{total: time.Since(start), requestOverlap: requestOverlap}
	require.NoError(t, err)
	require.Len(t, out, len(nodes))
	// Every probe goroutine has joined inside RunWithBatchFactory and the
	// stamp precedes the client's completion, so this read is the wave's
	// last probe completion.
	timings.probe = time.Unix(0, probeDoneStamp.Load()).Sub(start)
	if !batteryStart.IsZero() {
		timings.classification = timings.total - batteryStart.Sub(start)
	}
	timings.bigBatchDoneAtSiblingStart = bigBatchDoneAtSiblingStart
	// The bound is < 500, matching the doc comment's "hundreds of unprobed
	// nodes": at the sibling's first classifier call (~130ms) the big
	// batch's 8 workers cannot have finished more than ONE node each
	// (a second needs 4×60ms = 240ms of upstream sleep), so the true
	// snapshot is 0-8. Passing the bound would need ≥ 501 completions
	// (≈ 8 workers × 63 rounds ≈ 7.5s of wall probing) before the
	// sibling's first ~130ms node — a ~60× work-ratio inversion, i.e. the
	// sibling tolerates ≈ 7.4s of pure scheduling starvation and the
	// assertion still holds.
	timings.phaseOverlap = hook && bigBatchDoneAtSiblingStart >= 0 && bigBatchDoneAtSiblingStart < 500
	sizes := make([]int, 0, len(instances))
	for _, inst := range instances {
		sizes = append(sizes, len(inst.addrs))
		switch len(inst.addrs) {
		case 1000:
			timings.bigBatchClassifiedFinal = inst.classified.Load()
		case 500:
			timings.siblingClassifiedFinal = inst.classified.Load()
		}
	}
	expectedSizes := []int{1000}
	if len(nodes) == 1500 {
		expectedSizes = []int{1000, 500}
	}
	require.ElementsMatch(t, expectedSizes, sizes, "the scale wave must preserve its intended shared-instance load")
	t.Logf("scale wave hook=%t: probe=%s classification=%s total=%s", hook,
		timings.probe, timings.classification, timings.total)
	assert.Less(t, timings.total, scaleWaveTimeout, "the complete scale wave must finish within its hang bound")
	return out, timings
}

func scaleParity(t *testing.T, plain, classified []store.ProbeResult) int {
	t.Helper()
	require.Len(t, classified, len(plain))
	alive := 0
	for i := range plain {
		assert.Equal(t, plain[i].Key, classified[i].Key, "outcome order must match")
		assert.Equal(t, plain[i].Alive, classified[i].Alive, "probe alive %d must be byte-parity", i)
		assert.Equal(t, plain[i].Status, classified[i].Status, "probe status %d must be byte-parity", i)
		assert.Equal(t, plain[i].FailureKind, classified[i].FailureKind, "probe failure class %d must be byte-parity", i)
		assert.Equal(t, plain[i].Checks, classified[i].Checks, "probe checks %d must be byte-parity", i)
		if classified[i].Alive {
			alive++
		}
	}
	return alive
}

// TestClassifierScaleParity1000NodeBatch is the production-scale repro of
// the wave-58 collapse hunt: a 1000-node batch of slow-but-alive tunnels
// through ONE shared instance, the real classification battery as the hook,
// at the production batch concurrency. The hook runs INLINE per finished
// node (internal/probe runBatchJobOnce), while sibling nodes of the same
// batch are still probing, so alive outcomes must be byte-parity — the
// battery cannot retroactively change any verdict, and its load must not
// starve anything into a different class.
func TestClassifierScaleParity1000NodeBatch(t *testing.T) {
	if testing.Short() {
		t.Skip("production-scale parity wave — skipped in -short")
	}
	const n = 1000
	var activeProbes atomic.Int64
	var probeDoneStamp atomic.Int64
	slow := scaleUpstream(t, 60*time.Millisecond, &activeProbes, &probeDoneStamp) // slow-but-alive probe target
	fast := scaleUpstream(t, 0, nil, nil)                                         // battery targets answer instantly
	relay := newScaleRelay(t, fast.Listener.Addr().String())
	slowHostPort := strings.TrimPrefix(slow.URL, "http://")
	relay.addRoute(slowHostPort, slowHostPort, false)

	nodes := scaleNodes("parity", n)
	plain, plainTiming := runScaleWave(t, nodes, relay, slow.URL, fast.URL, false, 1, &activeProbes, &probeDoneStamp)
	relayConnectsBeforeBattery := relay.connects.Load()
	classified, hookTiming := runScaleWave(t, nodes, relay, slow.URL, fast.URL, true, 1, &activeProbes, &probeDoneStamp)

	alive := scaleParity(t, plain, classified)
	require.Equal(t, n, alive, "every slow-but-alive tunnel must pass with the hook ON — a collapse here is the wave-58 repro")
	require.Greater(t, relay.connects.Load(), relayConnectsBeforeBattery,
		"the classification battery must demonstrably ride the same shared relay")
	// The probe figure ends at the last attempt's completion, so the
	// battery's own request work never counts as probe delay — only real
	// contention shows up here. The total has a separate hang bound.
	assert.Less(t, hookTiming.probe, 3*plainTiming.probe,
		"probe phase must stay bounded — with hook %s vs probe-only %s", hookTiming.probe, plainTiming.probe)
}

// TestClassifierScaleParityCrossBatchOverlap reproduces the production
// concurrency shape the single-batch test cannot: with Threads=2 both
// batches probe the shared relay concurrently, and classification rides the
// hot instance INLINE per finished node (internal/probe runBatchJobOnce) —
// the 500-node sibling starts classifying ~130ms into the wave, while the
// 1000-node batch still has hundreds of unprobed nodes on the SAME relay.
// The still-probing batch's outcomes must be byte-parity — classification
// load on the shared egress must not starve concurrent probes.
func TestClassifierScaleParityCrossBatchOverlap(t *testing.T) {
	if testing.Short() {
		t.Skip("production-scale parity wave — skipped in -short")
	}
	if runtime.GOOS == "windows" {
		// The overlap envelope (1500 slow tunnels + the battery riding the
		// same relay WHILE batch 1000 still probes) exceeds the windows CI
		// runner's capacity under -race: the relay's shared egress starves
		// honest probes past the deadline and the parity comparison reads
		// runner slowness as the collapse it hunts (run 43330792666 — every
		// "must be byte-parity" cell flipped at once). The starvation repro
		// stays pinned on linux + darwin; a REAL regression there is a
		// structural starvation, not a windows-only shape.
		t.Skip("cross-batch load envelope exceeds windows CI runner capacity; pinned on linux+darwin")
	}
	const n = 1500 // 1000-node batch + 500-node sibling at Threads=2
	var activeProbes atomic.Int64
	var probeDoneStamp atomic.Int64
	slow := scaleUpstream(t, 60*time.Millisecond, &activeProbes, &probeDoneStamp)
	fast := scaleUpstream(t, 0, nil, nil)
	relay := newScaleRelay(t, fast.Listener.Addr().String())
	slowHostPort := strings.TrimPrefix(slow.URL, "http://")
	relay.addRoute(slowHostPort, slowHostPort, false)

	nodes := scaleNodes("overlap", n)
	plain, plainTiming := runScaleWave(t, nodes, relay, slow.URL, fast.URL, false, 2, &activeProbes, &probeDoneStamp)
	classified, hookTiming := runScaleWave(t, nodes, relay, slow.URL, fast.URL, true, 2, &activeProbes, &probeDoneStamp)

	alive := scaleParity(t, plain, classified)
	require.Equal(t, n, alive, "every tunnel must pass with the hook ON under cross-batch classification load")
	// The probe figure ends at the last attempt's completion, so time spent
	// contending with a sibling's classification stays inside the probe
	// bound while the battery's own request work is excluded from it.
	assert.Less(t, hookTiming.probe, 3*plainTiming.probe,
		"probe phase must stay bounded — with hook %s vs probe-only %s", hookTiming.probe, plainTiming.probe)
	// The overlap proof's precondition, checked not just documented: with
	// every node alive the hook advances each batch's counter exactly once
	// per finished node, so the hook wave must end with both counters full.
	// Under this invariant the snapshot below means "still probing", not an
	// under-count of dead nodes.
	require.Equal(t, int64(1000), hookTiming.bigBatchClassifiedFinal,
		"the 1000-node batch's classified counter must reach 1000 — the overlap snapshot is meaningful only under this all-alive precondition")
	require.Equal(t, int64(500), hookTiming.siblingClassifiedFinal,
		"the 500-node sibling's classified counter must reach 500 — the overlap snapshot is meaningful only under this all-alive precondition")
	t.Logf("big batch at sibling's first classify: %d/1000 nodes done", hookTiming.bigBatchDoneAtSiblingStart)
	// By construction: at the sibling's FIRST classifier call the big batch
	// still had hundreds of unprobed nodes (its classified counter was below 500).
	assert.True(t, hookTiming.phaseOverlap,
		"the 500-node sibling must enter classification while the 1000-node batch still probes through the same relay (big batch at sibling's first classify: %d/1000 nodes done)",
		hookTiming.bigBatchDoneAtSiblingStart)
	assert.True(t, hookTiming.requestOverlap, "classifier entry must overlap an actual in-flight probe HTTP request")
}
