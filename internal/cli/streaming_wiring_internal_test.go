package cli

// Streaming-activation CLI wiring pins (design §4.7, §8.5, T5).
//
// These tests are hermetic by construction: every HOME/XDG path is redirected
// into a per-test temp dir, the probe engine and the stream coordinator are
// replaced through the two package seams (probeRunStage, streamOpen), and no
// unit file, core process, temp instance or production port (18500-18999) is
// touched. The real stream.Open is exercised only in the core-down case, where
// it fails before any mutation.

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"assay/internal/checker"
	"assay/internal/config"
	"assay/internal/geo"
	"assay/internal/model"
	"assay/internal/probe"
	"assay/internal/store"
	"assay/internal/stream"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeStreamingSession is the stream coordinator double: it records the two
// event seams and the Close call (idempotent, like the real session).
type fakeStreamingSession struct {
	mu        sync.Mutex
	settles   []store.ProbeResult
	reports   []geo.NodeReport
	closes    int
	onClose   func()
	closeOnce sync.Once
}

func (f *fakeStreamingSession) OnSettle(_ *model.Node, r store.ProbeResult) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.settles = append(f.settles, r)
}

func (f *fakeStreamingSession) OnReport(_ *model.Node, r geo.NodeReport) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reports = append(f.reports, r)
}

func (f *fakeStreamingSession) Close() {
	// The real session's Close is idempotent; the wiring calls it explicitly
	// and again from the safety-net defer.
	f.closeOnce.Do(func() {
		f.mu.Lock()
		f.closes++
		hook := f.onClose
		f.mu.Unlock()
		if hook != nil {
			hook()
		}
	})
}

// streamingWiringFixture seeds one filtered node in a fully isolated data dir
// and returns the config plus derived paths (the private probe port band is
// internal to the fixture and never 18500-18999).
func streamingWiringFixture(t *testing.T) (*config.Config, paths, *model.Node) {
	t.Helper()
	base := t.TempDir()
	t.Setenv("HOME", filepath.Join(base, "home"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(base, "xdg-config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(base, "xdg-data"))
	// os.TempDir() reads TMPDIR on Unix but TMP/TEMP on Windows; redirect all
	// three so runProbeWith's work-dir cleanup can never touch the real one.
	tmpDir := filepath.Join(base, "tmp")
	t.Setenv("TMPDIR", tmpDir)
	t.Setenv("TMP", tmpDir)
	t.Setenv("TEMP", tmpDir)
	band := [2]int{nextCoreTestPort(), nextCoreTestPort()}
	dataDir := filepath.Join(base, "state")
	require.NoError(t, os.MkdirAll(dataDir, 0o750))
	cfg := &config.Config{DataDir: dataDir}
	// A path that cannot execute: the streaming core-down case must fail at
	// Reachable, and no other test may ever resolve the real ~/.local/bin.
	cfg.Core.XrayBin = filepath.Join(base, "no-such-core")
	cfg.Probe.InstancePortBand = fmt.Sprintf("%d-%d", band[0], band[1])
	p := newPaths(cfg)
	node := model.NewNode("plug-a", "vless", "uuid-stream", "127.0.0.1", band[0],
		map[string]string{"security": "tls", "type": "tcp"})
	require.NoError(t, store.WriteNodes(p.filtered, []*model.Node{node}))
	// F5 R1/R8: streaming requires verified live-config provenance.
	livePath := ownLivePath(p)
	require.NoError(t, os.MkdirAll(filepath.Dir(livePath), 0o750))
	liveRaw := []byte(`{"observatory":{"probeInterval":"60s"},"api":{"services":["HandlerService"]},"outbounds":[],"routing":{"rules":[]}}`)
	require.NoError(t, os.WriteFile(livePath, liveRaw, 0o600))
	sel := &model.Selection{Nodes: []model.SelectedNode{{Key: node.Key, Tag: "pool-de-01", Country: "de", City: "Berlin"}}}
	require.NoError(t, store.WriteLiveProvenance(ownLiveProvenancePath(p), &model.LiveProvenance{
		Schema:     model.LiveProvenanceSchema,
		LiveSHA256: store.LiveProvenanceDigest(liveRaw),
		Source:     model.LiveProvenanceSourceActivation,
		WrittenAt:  time.Now().UTC(),
		Selection:  *sel,
	}))
	t.Cleanup(func() { _ = checker.SetPortBand(18500, 18999) })
	return cfg, p, node
}

// swapStreamingSeams installs the test doubles for one test and restores the
// production seams at cleanup. Non-parallel by design: the seams are
// package-level and every wiring test runs sequentially.
func swapStreamingSeams(
	t *testing.T,
	open func(stream.Config) (streamingSession, error),
	run func(context.Context, []*model.Node, probe.Factory, probe.BatchFactory, probe.Options, string) ([]store.ProbeResult, error),
) {
	t.Helper()
	prevOpen, prevRun := streamOpen, probeRunStage
	streamOpen = open
	probeRunStage = run
	t.Cleanup(func() {
		streamOpen = prevOpen
		probeRunStage = prevRun
	})
}

// fakeProbeResults returns one alive record per node and invokes the settle
// seam exactly like the real engine does for a final verdict.
func fakeProbeResults(opts *probe.Options, settleSeen *bool, nodes []*model.Node) []store.ProbeResult {
	if opts.Settle != nil {
		*settleSeen = true
	}
	out := make([]store.ProbeResult, 0, len(nodes))
	stamp := time.Now().UTC()
	for _, n := range nodes {
		r := store.ProbeResult{
			Key: n.Key, Host: n.Host, Alive: true, Status: "passed",
			Checks: 2, TotalChecks: 2, RTTMs: 100, CheckedAt: stamp,
		}
		if opts.Settle != nil {
			opts.Settle(n, r)
		}
		out = append(out, r)
	}
	return out
}

// TestStreamingWiring pins the maintain-stage call site and the exact
// stream.Config/Close ordering of design §4.7.
func TestStreamingWiring(t *testing.T) {
	cfg, p, node := streamingWiringFixture(t)

	var (
		gotCfg    stream.Config
		openCalls int
		settlePtr *bool
		sess      = &fakeStreamingSession{}
	)
	settleSeen := false
	settlePtr = &settleSeen
	knownAliveAtClose := true
	knownAlivePath := p.knownAlive
	sess.onClose = func() {
		_, err := os.Stat(knownAlivePath)
		knownAliveAtClose = err == nil
	}
	swapStreamingSeams(t,
		func(c stream.Config) (streamingSession, error) {
			openCalls++
			gotCfg = c
			return sess, nil
		},
		func(_ context.Context, nodes []*model.Node, _ probe.Factory, _ probe.BatchFactory, opts probe.Options, _ string) ([]store.ProbeResult, error) {
			return fakeProbeResults(&opts, settlePtr, nodes), nil
		},
	)

	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	stages := defaultMaintainStages(maintainOptions{}, nil)
	require.NoError(t, stages.probe(cmd, cfg))
	text := out.String()

	require.Equal(t, 1, openCalls, "streaming=true must open exactly one session")
	// The session receives the plain-path surface the design names.
	assert.Same(t, cfg, gotCfg.Cfg)
	assert.Equal(t, ownLivePath(p), gotCfg.LivePath)
	assert.Equal(t, p.selection, gotCfg.SelectionPath)
	assert.Equal(t, p.geoBase, gotCfg.GeoBasePath)
	assert.Equal(t, p.workDir, gotCfg.WorkDir)
	require.Len(t, gotCfg.Nodes, 1)
	assert.Equal(t, node.Key, gotCfg.Nodes[0].Key)
	assert.NotNil(t, gotCfg.Latest)
	assert.NotNil(t, gotCfg.KnownAlive)
	assert.NotNil(t, gotCfg.Client, "the hotapply client is always wired")
	assert.NotNil(t, gotCfg.Out)
	wantRender, renderErr := ownRenderKnobs(cfg)
	require.NoError(t, renderErr)
	assert.Equal(t, wantRender, gotCfg.Render)
	assert.Empty(t, gotCfg.Routes, "no pool routes configured")
	assert.Equal(t, uint64(1), gotCfg.WaveSeq,
		"the fresh wave-state read is shared with flushClassifier (increment = 1)")

	// Behavioural call-site pin (no source-text scan): the production
	// stream.Config carries the verified-provenance rotation apply hook (F5 S4).
	require.NotNil(t, gotCfg.OnApply, "stream.Config must wire the rotation apply hook")
	require.NotNil(t, gotCfg.Prior)
	engine := &fakeRotationEngine{}
	pathsCfg := newPaths(cfg)
	state := &rotationState{engine: engine, paths: pathsCfg, live: func(context.Context) ([]string, error) { return []string{"pool-de-01"}, nil }, out: nil}
	installRotationState(state)
	t.Cleanup(uninstallRotationState)
	liveRaw, readErr := os.ReadFile(ownLivePath(p))
	require.NoError(t, readErr)
	_ = state
	gotCfg.OnApply(&model.Selection{Nodes: []model.SelectedNode{{Key: node.Key, Tag: "pool-de-01"}}}, map[string]*model.GeoRecord{node.Key: {Country: "de", City: "Berlin"}}, map[string]bool{"pool-de-01": true}, store.LiveProvenanceDigest(liveRaw))
	updates := engine.recorded()
	require.Len(t, updates, 1)

	// The settle seam is wired to the session and fires from the probe stage.
	assert.True(t, settleSeen, "opts.Settle must be the session's OnSettle")
	require.Len(t, sess.settles, 1)
	assert.Equal(t, node.Key, sess.settles[0].Key)

	// Close runs exactly once (the explicit call; the defer is idempotent) and
	// it runs BEFORE the durable known-alive write.
	assert.Equal(t, 1, sess.closes)
	assert.False(t, knownAliveAtClose,
		"streamed files must land before updateKnownAliveSet/WriteKnownAlive")
	_, err := os.Stat(p.knownAlive)
	require.NoError(t, err, "the durable known-alive write still runs after Close")
	assert.Contains(t, text, "probe complete:")
	assert.NotContains(t, text, "streaming: disabled")

	// Call-site pins: the maintain and watch closures pass !opts.noActivate,
	// while the standalone probe command stays on the non-streaming runProbe.
	maintainSrc, err := os.ReadFile("pipeline.go")
	require.NoError(t, err)
	watchSrc, err := os.ReadFile("watch_cmd.go")
	require.NoError(t, err)
	norm := func(b []byte) string { return strings.Join(strings.Fields(string(b)), " ") }
	assert.Contains(t, norm(maintainSrc),
		"runProbeWith(c, cfg, 0, opts.speedtest, nil, cache, !opts.noActivate, nil)")
	assert.Contains(t, norm(watchSrc),
		"runProbeWith(c, cc, 0, opts.speedtest, beat, stages.cache, !opts.noActivate, controlGuard)")
	assert.Contains(t, norm(maintainSrc),
		"runProbe(cmd, res.Config, limit, speedtest, nil, nil)",
		"standalone `assay probe` stays non-streaming by construction")
}

// TestStreamingDisabledNoActivate pins the --no-activate promise: the probe
// stage runs normally but never opens a streaming session (live config
// untouched), so opts.Settle stays nil.
func TestStreamingDisabledNoActivate(t *testing.T) {
	cfg, _, _ := streamingWiringFixture(t)

	openCalls := 0
	settleSeen := false
	swapStreamingSeams(t,
		func(stream.Config) (streamingSession, error) {
			openCalls++
			return &fakeStreamingSession{}, nil
		},
		func(_ context.Context, nodes []*model.Node, _ probe.Factory, _ probe.BatchFactory, opts probe.Options, _ string) ([]store.ProbeResult, error) {
			return fakeProbeResults(&opts, &settleSeen, nodes), nil
		},
	)

	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	stages := defaultMaintainStages(maintainOptions{noActivate: true}, nil)
	require.NoError(t, stages.probe(cmd, cfg))

	assert.Equal(t, 0, openCalls, "--no-activate must suppress streaming")
	assert.False(t, settleSeen, "opts.Settle must stay nil without a session")
	assert.NotContains(t, out.String(), "streaming:")
	assert.Contains(t, out.String(), "probe complete:", "the probe stage itself still runs")
}

// TestStreamingDisabledCoreDown pins the loud one-line fallback: a real
// stream.Open fails at the core gate, the wave continues, and nothing is
// applied (nil session is not an error path).
func TestStreamingDisabledCoreDown(t *testing.T) {
	cfg, p, _ := streamingWiringFixture(t)
	// A syntactically valid running config with the two gates the session
	// checks before Reachable; the core binary itself does not exist, so the
	// API round trip fails.
	livePath := ownLivePath(p)
	require.NoError(t, os.MkdirAll(filepath.Dir(livePath), 0o750))
	require.NoError(t, os.WriteFile(livePath,
		[]byte(`{"observatory":{"probeInterval":"60s"},"api":{"services":["HandlerService"]}}`), 0o600))

	settleSeen := false
	realOpen := streamOpen // capture before the seam swap: the closure must not self-recurse
	swapStreamingSeams(t,
		func(c stream.Config) (streamingSession, error) { return realOpen(c) },
		func(_ context.Context, nodes []*model.Node, _ probe.Factory, _ probe.BatchFactory, opts probe.Options, _ string) ([]store.ProbeResult, error) {
			return fakeProbeResults(&opts, &settleSeen, nodes), nil
		},
	)

	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	stages := defaultMaintainStages(maintainOptions{}, nil)
	require.NoError(t, stages.probe(cmd, cfg))
	text := out.String()

	assert.Equal(t, 1, strings.Count(text, "streaming: disabled —"),
		"exactly one loud fallback line")
	assert.Contains(t, text, "nodes go live at the wave tail")
	assert.Contains(t, text, "probe complete:", "the wave continues without streaming")
	assert.False(t, settleSeen, "a disabled stream must not wire opts.Settle")
}
