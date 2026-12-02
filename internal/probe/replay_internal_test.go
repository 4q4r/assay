package probe

// Hermetic replay of the production wave shape (owner ruling 2026-11-30):
//
// Mix of candidates matching the production corpus structure:
//   - fresh / known-alive skipped nodes (untouched, no record);
//   - TCP pre-filter drops across refused/timeout/dns/unreachable (failed
//     verdict with FailureKindPrefilter, never batched);
//   - UDP transports bypassing the pre-filter;
//   - pre-filter survivors formed into band-aware chunks (500-port band / 20
//     threads / batch_concurrency 10 → 20-node chunks) and probed through a
//     loopback SOCKS fixture where a realistic minority passes and the rest
//     fail handshake.
//
// Invariant pinned: failed-without-probe (a failed verdict carrying
// instance-boot or no-port or zero attempts outside FailureKindPrefilter) MUST
// BE ZERO, and every pre-filter survivor is really probed.

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"assay/internal/model"
	"assay/internal/store"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHermeticProductionShapeReplay(t *testing.T) {
	site := healthySite(t)
	aliveSocks := newSocksServer(t, site.Listener.Addr().String())
	deadSocks := newSocksServer(t, "127.0.0.1:1")

	const (
		totalNodes     = 1200
		skippedFresh   = 60
		skippedKnown   = 60
		udpNodes       = 40
		prefilterDead  = 540 // 45% of total (refused/timeout/dns mix)
		wantRealProbed = totalNodes - skippedFresh - skippedKnown - prefilterDead
	)

	now := time.Date(2026, 12, 2, 14, 0, 0, 0, time.UTC)
	nodes := make([]*model.Node, 0, totalNodes)
	latest := make(map[string]store.ProbeResult, skippedFresh)
	knownAlive := make(map[string]store.KnownAliveRecord, skippedKnown)
	deadHosts := make(map[string]error, prefilterDead)

	refusedErr := &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	timeoutErr := &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}
	dnsErr := &net.DNSError{Err: "no such host", Name: "dead.example", IsNotFound: true}

	for i := range totalNodes {
		host := fmt.Sprintf("replay-%04d.example.com", i)
		scheme := "vless"
		params := map[string]string{"type": "tcp", "security": "tls"}
		if i >= skippedFresh+skippedKnown && i < skippedFresh+skippedKnown+udpNodes {
			scheme = "hysteria2"
			params = map[string]string{"sni": host}
		}
		n := model.NewNode("replay", scheme, fmt.Sprintf("uuid-%04d", i), host, 443, params)
		nodes = append(nodes, n)

		switch {
		case i < skippedFresh:
			latest[n.Key] = store.ProbeResult{
				Key: n.Key, Host: n.Host, Alive: true, Status: "passed",
				Checks: 2, TotalChecks: 2, CheckedAt: now.Add(-10 * time.Minute),
			}
		case i < skippedFresh+skippedKnown:
			knownAlive[n.Key] = store.KnownAliveRecord{
				Key: n.Key, Host: n.Host, LastSeen: now.Add(-20 * time.Minute), LastStatus: "passed",
			}
		case i >= skippedFresh+skippedKnown+udpNodes && i < skippedFresh+skippedKnown+udpNodes+prefilterDead:
			switch i % 3 {
			case 0:
				deadHosts[host+":443"] = refusedErr
			case 1:
				deadHosts[host+":443"] = timeoutErr
			default:
				deadHosts[host+":443"] = dnsErr
			}
		}
	}

	dial := func(_ context.Context, _, addr string) (net.Conn, error) {
		if err, isDead := deadHosts[addr]; isDead {
			return nil, err
		}
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}

	var (
		livePorts atomic.Int64
		peakPorts atomic.Int64
		maxBatch  atomic.Int64
	)
	bf := func(_ context.Context, batch []*model.Node) (BatchSocksInstance, error) {
		n := int64(len(batch))
		for {
			prev := maxBatch.Load()
			if n <= prev || maxBatch.CompareAndSwap(prev, n) {
				break
			}
		}
		cur := livePorts.Add(n)
		for {
			prev := peakPorts.Load()
			if cur <= prev || peakPorts.CompareAndSwap(prev, cur) {
				break
			}
		}
		addrs := make([]string, len(batch))
		for i := range batch {
			// ~15% of really-probed survivors are alive (production shape ~10-20%).
			if i%7 == 0 {
				addrs[i] = aliveSocks.Addr()
			} else {
				addrs[i] = deadSocks.Addr()
			}
		}
		return &countingBatchInstance{addrs: addrs, onClose: func() { livePorts.Add(-n) }}, nil
	}

	var (
		report WaveReport
		log    syncBuffer
	)
	opts := Options{
		Timeout:          2 * time.Second,
		Threads:          20,
		BatchSize:        1000,
		BatchConcurrency: 10,
		URL:              site.URL,
		Attempts:         1,
		ExitProbe:        falsePtr(),
		SkipFreshWithin:  time.Hour,
		Latest:           latest,
		KnownAlive:       knownAlive,
		KnownAliveTTL:    2 * time.Hour,
		Now:              func() time.Time { return now },
		Progress:         &log,
		Report:           &report,
		dialer:           dial,
		portBandSize:     func() int { return 500 },
	}

	results, err := RunWithBatchFactory(context.Background(), nodes, nil, bf, opts, "")
	require.NoError(t, err)

	// Zero failed-without-probe verdicts (every failed verdict is either a real
	// probe with TotalChecks >= 1, or a pre-filter check with FailureKindPrefilter).
	failedWithoutProbe := 0
	for _, r := range results {
		if !r.Alive && r.FailureKind != FailureKindPrefilter && r.TotalChecks == 0 {
			failedWithoutProbe++
		}
		assert.NotEqual(t, "instance-boot", r.FailureKind, "no unprobed instance-boot failure verdict")
	}
	assert.Zero(t, failedWithoutProbe, "failed-without-probe MUST be zero")
	assert.Equal(t, totalNodes, report.Candidates)
	assert.Equal(t, skippedFresh, report.SkippedFresh)
	assert.Equal(t, skippedKnown, report.SkippedKnownAlive)
	assert.Equal(t, prefilterDead, report.PrefilterDropped)
	assert.Equal(t, wantRealProbed, report.Probed, "100%% of pre-filter survivors are really probed")
	assert.Zero(t, report.CarriedOver)
	assert.Positive(t, report.ProbedAlive)
	assert.LessOrEqual(t, maxBatch.Load(), int64(20), "production band 500 / 20 threads → <= 20 per chunk")
	assert.LessOrEqual(t, peakPorts.Load(), int64(400), "20 workers × 20 ports <= 400 (100 ports headroom)")
	assert.Zero(t, livePorts.Load())
	assert.NotContains(t, log.String(), "adaptive halving")
	assert.NotContains(t, log.String(), "halving floor")
}

// TestHermeticThroughputSweep measures the REAL probe engine's throughput
// (nodes/min) across knob combinations (band, threads, batch_concurrency)
// using 100x time-scaled hermetic delays matching production probe +
// classification timings (zero live network traffic). Opt-in via
// ASSAY_THROUGHPUT_SWEEP=1 so normal CI runs stay fast.
func TestHermeticThroughputSweep(t *testing.T) {
	if os.Getenv("ASSAY_THROUGHPUT_SWEEP") == "" {
		t.Skip("set ASSAY_THROUGHPUT_SWEEP=1 to run the hermetic throughput model sweep")
	}
	const (
		scale           = 100 // 10ms synthetic == 1.0s simulated real wall time
		nodeCount       = 2000
		bootDelay       = 350 * time.Microsecond // 35ms real xray boot (measured)
		aliveProbeDelay = 6 * time.Millisecond   // 0.6s real alive probe (1 attempt)
		deadProbeDelay  = 15 * time.Millisecond  // 1.5s real dead probe (handshake/timeout avg)
		classifyDelay   = 180 * time.Millisecond // 18s real classification battery per alive node
		aliveEvery      = 12                     // ~8.3% alive rate among pre-filter survivors
	)
	nodes := halvingNodes(t, "tp", nodeCount)

	configs := []struct {
		name      string
		band      int
		threads   int
		batchConc int
	}{
		{"prod-default (band=500, threads=20, bc=10)", 500, 20, 10},
		{"config-only  (band=500, threads=20, bc=5)", 500, 20, 5},
		{"config-only  (band=500, threads=20, bc=2)", 500, 20, 2},
		{"wider-band   (band=1000, threads=20, bc=10)", 1000, 20, 10},
		{"lower-threads(band=500, threads=10, bc=10)", 500, 10, 10},
	}

	for _, c := range configs {
		t.Run(c.name, func(t *testing.T) {
			var (
				idxCounter atomic.Int64
				livePorts  atomic.Int64
				peakPorts  atomic.Int64
				liveInsts  atomic.Int64
				peakInsts  atomic.Int64
			)
			delayedSite := delayedProbeServer(t, aliveProbeDelay)
			delayedAlive := newSocksServer(t, delayedSite.Listener.Addr().String())
			delayedDead := delayedRefuseSocks(t, deadProbeDelay)
			bfDelayed := func(_ context.Context, batch []*model.Node) (BatchSocksInstance, error) {
				time.Sleep(bootDelay)
				n := int64(len(batch))
				curP := livePorts.Add(n)
				for {
					prev := peakPorts.Load()
					if curP <= prev || peakPorts.CompareAndSwap(prev, curP) {
						break
					}
				}
				curI := liveInsts.Add(1)
				for {
					prev := peakInsts.Load()
					if curI <= prev || peakInsts.CompareAndSwap(prev, curI) {
						break
					}
				}
				addrs := make([]string, len(batch))
				for i := range batch {
					k := idxCounter.Add(1)
					if k%aliveEvery == 0 {
						addrs[i] = delayedAlive.Addr()
					} else {
						addrs[i] = delayedDead
					}
				}
				return &countingBatchInstance{
					addrs: addrs,
					onClose: func() {
						livePorts.Add(-n)
						liveInsts.Add(-1)
					},
				}, nil
			}

			var rep WaveReport
			opts := Options{
				Timeout:          5 * time.Second,
				Threads:          c.threads,
				BatchSize:        1000,
				BatchConcurrency: c.batchConc,
				URL:              delayedSite.URL,
				Attempts:         1,
				ExitProbe:        falsePtr(),
				TCPPrefilter:     prefilterOff(),
				Report:           &rep,
				portBandSize:     func() int { return c.band },
				Classifier: func(_ context.Context, _ *model.Node, _, _ string, _ float64) {
					time.Sleep(classifyDelay)
				},
			}
			eff, _, _, _ := effectiveBatchSize(opts, 1000)
			start := time.Now()
			_, err := RunWithBatchFactory(context.Background(), nodes, nil, bfDelayed, opts, "")
			require.NoError(t, err)
			elapsed := time.Since(start)
			simWall := elapsed * scale
			nodesPerMin := float64(rep.Probed) / simWall.Minutes()
			wave34kMin := 34000.0 / nodesPerMin
			t.Logf("%-44s eff=%-2d peak_inst=%-2d peak_ports=%-4d probed=%d alive=%d sim_wall=%-6s rate=%.0f nodes/min proj_34k=%.1f min",
				c.name, eff, peakInsts.Load(), peakPorts.Load(), rep.Probed, rep.ProbedAlive,
				simWall.Round(time.Second), nodesPerMin, wave34kMin)
		})
	}
}

func delayedProbeServer(t *testing.T, delay time.Duration) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(delay)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(s.Close)
	return s
}

// delayedRefuseSocks serves SOCKS5 and sleeps `delay` before returning 0x05
// (connection refused) to simulate a dead-upstream handshake/timeout latency.
func delayedRefuseSocks(t *testing.T, delay time.Duration) string {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				head := make([]byte, 2)
				if _, err := io.ReadFull(conn, head); err != nil {
					return
				}
				if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
					return
				}
				req := make([]byte, 4)
				if _, err := io.ReadFull(conn, req); err != nil {
					return
				}
				switch req[3] {
				case 0x01:
					_, _ = io.ReadFull(conn, make([]byte, 6))
				case 0x04:
					_, _ = io.ReadFull(conn, make([]byte, 18))
				case 0x03:
					l := make([]byte, 1)
					if _, err := io.ReadFull(conn, l); err != nil {
						return
					}
					_, _ = io.ReadFull(conn, make([]byte, int(l[0])+2))
				}
				time.Sleep(delay)
				_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			}(c)
		}
	}()
	return ln.Addr().String()
}
