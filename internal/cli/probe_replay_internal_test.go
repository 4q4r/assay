package cli

// Hermetic replay of the production wave shape (owner ruling 2026-11-30):
// exercises the real filter (with render.ValidateOutbound) -> real probe
// (with port-aware batch formation and a loopback SOCKS fixture) pipeline
// end to end without live probing or printing any node credentials.
//
// In CI this runs over a deterministic 300-node synthetic corpus. Setting
// ASSAY_REPLAY_CORPUS to a read-only copy of production nodes.jsonl runs the
// same hermetic harness over the full production-sized corpus (zero live
// dials, zero credentials logged).

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"assay/internal/checker"
	"assay/internal/config"
	"assay/internal/filter"
	"assay/internal/model"
	"assay/internal/probe"
	"assay/internal/render"
	"assay/internal/store"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func replaySyntheticCorpus(n int) []*model.Node {
	const pbk = "Q0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0M"
	nodes := make([]*model.Node, 0, n)
	for i := range n {
		host := fmt.Sprintf("rep-%04d.example.com", i)
		switch i % 10 {
		case 0:
			// Poison link: reality on ws (must be dropped by Item 2 at filter).
			nodes = append(nodes, model.NewNode("src", "vless", fmt.Sprintf("u-%d", i), host, 443,
				map[string]string{"type": "ws", "security": "reality", "sni": host, "pbk": pbk}))
		case 1:
			// Poison link: reality without pbk.
			nodes = append(nodes, model.NewNode("src", "vless", fmt.Sprintf("u-%d", i), host, 443,
				map[string]string{"type": "tcp", "security": "reality", "sni": host}))
		default:
			nodes = append(nodes, model.NewNode("src", "vless", fmt.Sprintf("u-%d", i), host, 443,
				map[string]string{"type": "tcp", "security": "tls", "sni": host}))
		}
	}
	return nodes
}

// replaySocksServer starts a minimal loopback SOCKS5 server forwarding every
// CONNECT to targetAddr (hermetic: never leaves 127.0.0.1).
func replaySocksServer(t *testing.T, targetAddr string) (string, func()) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveReplaySocks(c, targetAddr)
		}
	})
	return ln.Addr().String(), func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func serveReplaySocks(conn net.Conn, targetAddr string) {
	defer func() { _ = conn.Close() }()
	buf := make([]byte, 258)
	if _, err := conn.Read(buf[:2]); err != nil || buf[0] != 0x05 {
		return
	}
	nMethods := int(buf[1])
	if nMethods > 0 {
		if _, err := conn.Read(buf[:nMethods]); err != nil {
			return
		}
	}
	_, _ = conn.Write([]byte{0x05, 0x00})
	if _, err := conn.Read(buf[:4]); err != nil {
		return
	}
	switch buf[3] {
	case 0x01:
		_, _ = conn.Read(buf[:6])
	case 0x04:
		_, _ = conn.Read(buf[:18])
	case 0x03:
		if _, err := conn.Read(buf[:1]); err != nil {
			return
		}
		_, _ = conn.Read(buf[:int(buf[0])+2])
	}
	if targetAddr == "" {
		_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	up, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(context.Background(), "tcp", targetAddr)
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer func() { _ = up.Close() }()
	_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		b := make([]byte, 4096)
		for {
			n, rerr := src.Read(b)
			if n > 0 {
				if _, werr := dst.Write(b[:n]); werr != nil {
					break
				}
			}
			if rerr != nil {
				break
			}
		}
		done <- struct{}{}
	}
	go cp(up, conn)
	go cp(conn, up)
	<-done
}

type replayBatchInstance struct {
	addrs   []string
	onClose func()
}

func (r *replayBatchInstance) Addr() string {
	if len(r.addrs) == 0 {
		return ""
	}
	return r.addrs[0]
}
func (r *replayBatchInstance) Addrs() []string { return r.addrs }
func (r *replayBatchInstance) Close() error {
	if r.onClose != nil {
		r.onClose()
	}
	return nil
}

// TestHermeticProductionShapeReplayCLI replays filter (with Item 2 render
// validation) -> probe (with Item 1 verdicts & Item 3 band-aware formation)
// end to end. Zero live probing; zero credentials logged.
func TestHermeticProductionShapeReplayCLI(t *testing.T) {
	dir := t.TempDir()
	emptyCfg := filepath.Join(dir, "replay.toml")
	require.NoError(t, os.WriteFile(emptyCfg, fmt.Appendf(nil, "data_dir = %q\n", dir), 0o600))
	cfg, err := config.Load(emptyCfg)
	require.NoError(t, err)
	knobs := probeRenderKnobs(cfg)

	var nodes []*model.Node
	corpusPath := os.Getenv("ASSAY_REPLAY_CORPUS")
	if corpusPath != "" {
		var err error
		nodes, err = store.ReadNodes(corpusPath)
		require.NoError(t, err)
		require.NotEmpty(t, nodes)
	} else {
		nodes = replaySyntheticCorpus(300)
	}

	filterStart := time.Now()
	kept, dropped := filter.Run(nodes,
		filter.WithProtocols(cfg.Filter.Protocols),
		filter.WithAllowInsecure(cfg.Filter.AllowInsecure),
		filter.WithRenderCheck(func(n *model.Node) error {
			return render.ValidateOutbound(n, knobs)
		}),
	)
	filterDur := time.Since(filterStart)

	dropClasses := map[string]int{}
	unrenderableReasons := map[string]int{}
	for _, d := range dropped {
		cls := d.Class
		if cls == "" {
			cls = classifyDrop(d.Reason)
		}
		dropClasses[cls]++
		if cls == filter.ClassUnrenderable {
			unrenderableReasons[d.Detail]++
		}
	}
	t.Logf("filter replay: input=%d kept=%d dropped=%d classes=%v unrenderable=%v elapsed=%s",
		len(nodes), len(kept), len(dropped), dropClasses, unrenderableReasons, filterDur.Round(time.Millisecond))

	// Every kept node MUST render cleanly (Item 2 invariant).
	for _, n := range kept {
		require.NoError(t, render.ValidateOutbound(n, knobs), "kept node must pass ValidateOutbound")
	}

	// Hermetic loopback probe wave over the filtered candidates.
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer site.Close()
	aliveAddr, stopAlive := replaySocksServer(t, site.Listener.Addr().String())
	defer stopAlive()
	deadAddr, stopDead := replaySocksServer(t, "")
	defer stopDead()

	// Pre-filter disabled here so every filtered candidate is exercised through
	// batching in CI (and on the full corpus, we slice to 35,000 candidates —
	// the production pre-filter-passed wave size — when ASSAY_REPLAY_CORPUS is set).
	waveNodes := kept
	if corpusPath != "" && len(waveNodes) > 35000 {
		waveNodes = waveNodes[:35000]
	}

	// Keep the checker band disjoint from production (use 27500-27999 = 500 ports).
	require.NoError(t, checker.SetPortBand(27500, 27999))
	t.Cleanup(func() { _ = checker.SetPortBand(18500, 18999) })

	var (
		livePorts atomic.Int64
		peakPorts atomic.Int64
		batches   atomic.Int64
		refused   atomic.Int64
	)
	bf := func(_ context.Context, batch []*model.Node) (probe.BatchSocksInstance, error) {
		// Verify real batch outbound rendering succeeds for every chunk (zero Item 2 refusals).
		for i, n := range batch {
			if _, _, err := render.BuildOutbound(n, "p-"+strconv.Itoa(i), knobs); err != nil {
				refused.Add(1)
				return nil, err
			}
		}
		batches.Add(1)
		n := int64(len(batch))
		cur := livePorts.Add(n)
		for {
			prev := peakPorts.Load()
			if cur <= prev || peakPorts.CompareAndSwap(prev, cur) {
				break
			}
		}
		addrs := make([]string, len(batch))
		for i := range batch {
			if i%10 == 0 {
				addrs[i] = aliveAddr
			} else {
				addrs[i] = deadAddr
			}
		}
		return &replayBatchInstance{addrs: addrs, onClose: func() { livePorts.Add(-n) }}, nil
	}

	off := false
	var (
		rep probe.WaveReport
		log syncBuffer
	)
	opts := probe.Options{
		Timeout:          2 * time.Second,
		Threads:          20,
		BatchSize:        1000,
		BatchConcurrency: 10,
		URL:              site.URL,
		Attempts:         1,
		ExitProbe:        &off,
		TCPPrefilter:     &off,
		Progress:         &log,
		Report:           &rep,
	}

	probeStart := time.Now()
	results, err := probe.RunWithBatchFactory(context.Background(), waveNodes, nil, bf, opts, "")
	require.NoError(t, err)
	probeDur := time.Since(probeStart)

	failedWithoutProbe := 0
	for _, r := range results {
		if !r.Alive && r.FailureKind != probe.FailureKindPrefilter && r.TotalChecks == 0 {
			failedWithoutProbe++
		}
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	t.Logf("probe replay: candidates=%d really_probed=%d alive=%d carried=%d failed_without_probe=%d "+
		"render_refusals=%d batches=%d peak_ports=%d elapsed=%s heap_alloc_mb=%.1f",
		rep.Candidates, rep.Probed, rep.ProbedAlive, rep.CarriedOver, failedWithoutProbe,
		refused.Load(), batches.Load(), peakPorts.Load(), probeDur.Round(time.Millisecond),
		float64(ms.HeapAlloc)/(1024*1024))

	assert.Zero(t, refused.Load(), "zero render refusals reach batching")
	assert.Zero(t, failedWithoutProbe, "failed-without-probe MUST be zero")
	assert.Equal(t, len(waveNodes), rep.Probed, "100%% of filtered candidates really probed")
	assert.Zero(t, rep.CarriedOver)
	assert.LessOrEqual(t, peakPorts.Load(), int64(400), "20 workers × 20 ports <= 400")
	assert.Zero(t, livePorts.Load())
	assert.NotContains(t, log.String(), "adaptive halving")
	assert.NotContains(t, log.String(), "halving floor")
}
