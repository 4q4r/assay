package probe

// Carry-over contract (owner ruling 2026-11-30, item 1: unprobed is not
// failed): a node that ends the wave without a REAL probe outcome for an
// INFRASTRUCTURE reason — the port band could not host its instance, the
// instance failed to boot, the wave context ended first — gets NO verdict:
// its store records stay exactly as they were, the wave prints ONE summary
// line naming how many nodes carried over and why, and nothing downstream
// (select, prune, the next wave's skips) sees a change. A real probe
// failure still writes its verdict. NOT a carry-over: a node whose endpoint
// fails the cheap TCP pre-filter dial — that is a real failed verdict
// (owner ruling «А»; prefilter_verdict_internal_test.go). Every test drives
// the production RunWithBatchFactory seam with fixture factories.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"assay/internal/checker"
	"assay/internal/model"
	"assay/internal/store"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// carrySummary is the parsed per-wave carry-over line.
type carrySummary struct {
	total   int
	classes map[string]int
}

// parseCarryLine extracts THE carry-over summary from a wave log and fails
// unless exactly one such line exists (the S7 journal-flood contract: one
// bounded line per wave).
func parseCarryLine(t *testing.T, log string) carrySummary {
	t.Helper()
	line, seen := "", 0
	for l := range strings.SplitSeq(log, "\n") {
		if strings.HasPrefix(l, "probe carry-over: ") {
			line = l
			seen++
		}
	}
	require.Equal(t, 1, seen, "exactly one carry-over summary line per wave; log:\n%s", log)
	rest, ok := strings.CutPrefix(line, "probe carry-over: ")
	require.True(t, ok)
	totalStr, rest, ok := strings.Cut(rest, " nodes carried over without a verdict "+
		"(no real probe outcome this wave; stored state unchanged): ")
	require.True(t, ok, "carry-over line shape: %s", line)
	total, err := strconv.Atoi(totalStr)
	require.NoError(t, err)
	classes := map[string]int{}
	sum := 0
	for part := range strings.SplitSeq(rest, ", ") {
		name, n, ok := strings.Cut(part, " ")
		require.True(t, ok, "class part %q in %q", part, line)
		count, err := strconv.Atoi(n)
		require.NoError(t, err, "class part %q in %q", part, line)
		_, dup := classes[name]
		require.False(t, dup, "class %s printed twice", name)
		classes[name] = count
		sum += count
	}
	require.Equal(t, total, sum, "the total is the sum of the classes: %s", line)
	return carrySummary{total: total, classes: classes}
}

// requireCarry pins the full summary: every infrastructure class present in
// the fixed order with the expected count (classes absent from want must be
// zero). A pre-filter class can never appear.
func requireCarry(t *testing.T, log string, want map[string]int) {
	t.Helper()
	got := parseCarryLine(t, log)
	wantTotal := 0
	expect := make([]string, 0, len(carryClassOrder))
	for _, class := range carryClassOrder {
		n := want[class]
		wantTotal += n
		expect = append(expect, fmt.Sprintf("%s %d", class, n))
		assert.Equal(t, n, got.classes[class], "class %s", class)
	}
	for class := range want {
		require.True(t, slices.Contains(carryClassOrder, class), "test bug: unknown carry class %s", class)
	}
	for class := range got.classes {
		require.True(t, slices.Contains(carryClassOrder, class) || class == carryUnclassified,
			"unexpected class %s in the carry-over line", class)
	}
	assert.Equal(t, strings.Join(expect, ", "), classPart(t, log),
		"the classes print in the fixed order, every class present")
	assert.Equal(t, wantTotal, got.total, "carried-over total")
}

// classPart returns the class list of THE carry-over line (after the
// "stored state unchanged): " marker).
func classPart(t *testing.T, log string) string {
	t.Helper()
	line := ""
	for l := range strings.SplitSeq(log, "\n") {
		if strings.HasPrefix(l, "probe carry-over: ") {
			line = l
		}
	}
	_, rest, ok := strings.Cut(line, "stored state unchanged): ")
	require.True(t, ok, "carry-over line shape: %s", line)
	return rest
}

// TestWaveReportAccountsEveryNode: one wave carrying every no-fresh-result
// cause at once. The accounting invariant is the pin: each input node ends
// the wave in exactly ONE WaveReport row, the journal carries one carry-over
// line with no node key (per-node detail is debug-only), and the pre-filter
// drop is a verdict row, never a carry-over row.
func TestWaveReportAccountsEveryNode(t *testing.T) {
	site := healthySite(t)
	siteHost, sitePortStr, err := net.SplitHostPort(site.Listener.Addr().String())
	require.NoError(t, err)
	sitePort, err := strconv.Atoi(sitePortStr)
	require.NoError(t, err)
	socks := newSocksServer(t, site.Listener.Addr().String())
	deadHost, deadPort := refusedEndpoint(t)
	now := time.Now().UTC()

	fresh := tcpNode("carry-fresh", siteHost, sitePort)
	known := tcpNode("carry-known", siteHost, sitePort)
	preDead := tcpNode("carry-predead", deadHost, deadPort)
	probed := tcpNode("carry-probed", siteHost, sitePort)
	bootA := tcpNode("carry-boot-a", siteHost, sitePort)
	bootB := tcpNode("carry-boot-b", siteHost, sitePort)
	nodes := []*model.Node{fresh, known, preDead, probed, bootA, bootB}

	// The batch factory boots every single-node batch except the two
	// boot-failure fixtures (keyed on the node credential).
	factory := func(_ context.Context, batch []*model.Node) (BatchSocksInstance, error) {
		for _, n := range batch {
			if strings.Contains(n.UUID, "-boot-") {
				return nil, errors.New("xray exited during startup: boom")
			}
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
	opts.TCPPrefilter = nil // default ON: the refused endpoint gets a pre-filter verdict
	opts.SkipFreshWithin = time.Hour
	opts.Latest = map[string]store.ProbeResult{
		fresh.Key: {Key: fresh.Key, Alive: true, Status: "passed", CheckedAt: now.Add(-time.Minute)},
	}
	opts.KnownAliveTTL = time.Hour
	opts.KnownAlive = map[string]store.KnownAliveRecord{
		known.Key: {Key: known.Key, LastSeen: now.Add(-time.Minute), LastStatus: "passed"},
	}
	var log, debug strings.Builder
	opts.Progress = &log
	opts.DebugProgress = &debug
	var report WaveReport
	opts.Report = &report

	results, err := RunWithBatchFactory(context.Background(), nodes, nil, factory, opts, "")
	require.NoError(t, err)

	// Verdicts, in input order: the pre-filter verdict and the real probe.
	require.Len(t, results, 2, "one verdict for the pre-filter drop, one for the real probe")
	assert.Equal(t, preDead.Key, results[0].Key)
	assert.Equal(t, FailureKindPrefilter, results[0].FailureKind, "the pre-filter drop is a verdict")
	assert.Equal(t, probed.Key, results[1].Key)
	assert.True(t, results[1].Alive)

	// The rows sum to the candidate count: every node is accounted once.
	assert.Equal(t, WaveReport{
		Candidates:        6,
		SkippedFresh:      1,
		SkippedKnownAlive: 1,
		PrefilterDropped:  1,
		PrefilterReasons:  map[string]int{dialClassRefused: 1},
		Probed:            1,
		ProbedAlive:       1,
		CarriedOver:       2,
		CarryClasses:      map[string]int{carryInstanceBoot: 2},
	}, report)
	assert.Equal(t, report.Candidates,
		report.SkippedFresh+report.SkippedKnownAlive+report.PrefilterDropped+report.Probed+report.CarriedOver,
		"the WaveReport rows sum to the candidate count")

	requireCarry(t, log.String(), map[string]int{carryInstanceBoot: 2})
	for _, n := range nodes {
		assert.NotContains(t, log.String(), n.Key, "no node key in the bounded journal lines")
	}
	assert.Equal(t, 1, strings.Count(log.String(), "probe pre-filter:"),
		"the pre-filter keeps its own summary line")
	// Per-node carry detail is debug-only for the infrastructure classes.
	assert.Equal(t, 1, strings.Count(debug.String(), bootA.Key))
	assert.Equal(t, 1, strings.Count(debug.String(), bootB.Key))
	assert.Contains(t, debug.String(), "instance-boot")
	assert.NotContains(t, debug.String(), probed.Key, "a probed node is not a carry-over")
}

// TestCarryOverFloorWritesNoVerdict: a factory that always fails drives the
// ladder to the floor; the carried nodes get NO store record and the
// journal names the cause once.
func TestCarryOverFloorWritesNoVerdict(t *testing.T) {
	site := healthySite(t)
	rec := &batchBootRecorder{
		alwaysFail: true,
		bootErr:    errors.New("boom: temp xray instance failed to start"),
		socksAddr:  newSocksServer(t, site.Listener.Addr().String()).Addr(),
	}
	nodes := halvingNodes(t, "floor-carry", 40)

	opts := baseOpts(site.URL, exitIPEcho(t, "9.9.9.9"))
	opts.Threads = 1
	opts.BatchSize = 40
	opts.ExitProbe = falsePtr()
	opts.Attempts = 1
	var log, debug strings.Builder
	opts.Progress = &log
	opts.DebugProgress = &debug
	var report WaveReport
	opts.Report = &report

	results, err := RunWithBatchFactory(context.Background(), nodes, nil, rec.factory(), opts, "")
	require.NoError(t, err, "a carried-over node is never a wave error")
	assert.Empty(t, results, "no verdict for a node that was never probed")
	assert.Equal(t, []int{40, 20, 20}, rec.bootSizes(), "the ladder itself is unchanged")
	requireCarry(t, log.String(), map[string]int{carryInstanceBoot: 40})
	assert.Contains(t, log.String(), "halving floor 20 reached")
	assert.Contains(t, log.String(), "carried over without a verdict")
	assert.Equal(t, 40, report.CarriedOver)
	assert.Zero(t, report.Probed, "nothing was really probed")
	for _, n := range nodes {
		assert.Equal(t, 1, strings.Count(debug.String(), n.Key),
			"per-node carry detail is debug-only: %s", n.Key)
	}
	assert.NotContains(t, log.String(), "unprobed nodes failed", "nothing is reported failed")
	// The batch-level cause is loud — once per failed BOOT (the ladder
	// above has three), never once per node (journal-flood discipline).
	assert.Equal(t, len(rec.bootSizes()), strings.Count(log.String(), "boom"),
		"the boot error is named once per failed boot, not per node")
}

// TestCarryOverPortShortageClass: a factory failing with the band sentinel
// is classed no-port, never instance-boot, and the remedy line stays.
func TestCarryOverPortShortageClass(t *testing.T) {
	site := healthySite(t)
	rec := &batchBootRecorder{
		alwaysFail: true,
		bootErr:    fmt.Errorf("checker: %w", checker.ErrPortBandExhausted),
		socksAddr:  newSocksServer(t, site.Listener.Addr().String()).Addr(),
	}
	nodes := halvingNodes(t, "noport", 40)

	opts := baseOpts(site.URL, exitIPEcho(t, "9.9.9.9"))
	opts.Threads = 1
	opts.BatchSize = 40
	opts.ExitProbe = falsePtr()
	opts.Attempts = 1
	var log strings.Builder
	opts.Progress = &log

	results, err := RunWithBatchFactory(context.Background(), nodes, nil, rec.factory(), opts, "")
	require.NoError(t, err)
	assert.Empty(t, results, "a port shortage never produces a verdict")
	requireCarry(t, log.String(), map[string]int{carryNoPort: 40})
	assert.Contains(t, log.String(), "[probe].instance_port_band", "the remedy is named")
}

// TestCarryOverWaveContextEnded: a wave whose context ends before the
// batches start (limiter acquire fails) writes no verdict; the class is
// wave-ended.
func TestCarryOverWaveContextEnded(t *testing.T) {
	site := healthySite(t)
	socks := newSocksServer(t, site.Listener.Addr().String())
	rec := &batchBootRecorder{socksAddr: socks.Addr()}
	nodes := halvingNodes(t, "ctxend", 3)
	opts := baseOpts(site.URL, exitIPEcho(t, "9.9.9.9"))
	opts.Threads = 1
	opts.BatchSize = 3
	opts.Attempts = 1
	opts.ExitProbe = falsePtr()
	// A one-slot limiter whose single slot is already taken: the wave's
	// acquire must wait, see the dead context, and give up — the batches
	// never start (the engine's "never started" path).
	limiter := NewAdaptiveLimiter(DefaultAdaptiveLimiterConfig(1))
	require.NoError(t, limiter.Acquire(context.Background()))
	t.Cleanup(limiter.Release)
	opts.Limiter = limiter
	var log strings.Builder
	opts.Progress = &log

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	results, err := RunWithBatchFactory(ctx, nodes, nil, rec.factory(), opts, "")
	require.NoError(t, err)
	assert.Empty(t, results, "a wave that ended writes no verdict")
	assert.Empty(t, rec.bootSizes(), "no boot against a dead context")
	requireCarry(t, log.String(), map[string]int{carryWaveEnded: 3})
}

// TestCarryOverSinglePathBootFailure: the single-node path boots nothing for
// a node whose instance cannot start — no verdict, class instance-boot.
func TestCarryOverSinglePathBootFailure(t *testing.T) {
	n := node(t, "carry-single")
	var log, debug strings.Builder
	opts := Options{Attempts: 3, TCPPrefilter: prefilterOff(), Progress: &log, DebugProgress: &debug}
	out, err := Run(context.Background(), []*model.Node{n},
		bootFailFactory(errors.New("xray exited during startup: boom")), opts, "")
	require.NoError(t, err)
	assert.Empty(t, out, "no verdict for a node whose instance never booted")
	requireCarry(t, log.String(), map[string]int{carryInstanceBoot: 1})
	assert.Contains(t, debug.String(), "boom", "the boot error reaches the debug sink")
	assert.NotContains(t, log.String(), "boom", "the journal stays bounded: class counts only")
}

// TestCarryOverKeepsStoreRecordsByteIdentical: the on-disk truth. A node
// that carried over (its instance never booted) keeps its journal line
// BYTE for BYTE, a really probed dead node gets its death, and a node
// outside the wave is untouched.
func TestCarryOverKeepsStoreRecordsByteIdentical(t *testing.T) {
	site := healthySite(t)
	// The socks relay points at a refused upstream: a real probe failure.
	socks := newSocksServer(t, "127.0.0.1:1")
	carried, dead := node(t, "store-carried"), node(t, "store-dead")
	outside := node(t, "store-outside")
	path := filepath.Join(t.TempDir(), "probe-results.jsonl")
	t0 := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)
	seed := []store.ProbeResult{
		{Key: carried.Key, Host: carried.Host, Alive: true, Status: "passed", Checks: 2, TotalChecks: 2, RTTMs: 120, CheckedAt: t0},
		{Key: dead.Key, Host: dead.Host, Alive: true, Status: "passed", Checks: 2, TotalChecks: 2, RTTMs: 140, CheckedAt: t0},
		{Key: outside.Key, Host: outside.Host, Alive: false, Status: "failed", FailureKind: "dial-fail", CheckedAt: t0},
	}
	require.NoError(t, store.AppendProbeResults(path, seed))
	before, err := os.ReadFile(path)
	require.NoError(t, err)

	// Batch size 1 + one worker: every node is its own batch, so the
	// carried node's boot failure cannot touch its neighbour.
	factory := func(_ context.Context, batch []*model.Node) (BatchSocksInstance, error) {
		if batch[0].Key == carried.Key {
			return nil, errors.New("xray exited during startup: poison")
		}
		return &fakeBatchInstance{addrs: []string{socks.Addr()}}, nil
	}
	opts := baseOpts(site.URL, exitIPEcho(t, "9.9.9.9"))
	opts.Threads = 1
	opts.BatchSize = 1
	opts.Attempts = 1
	opts.ExitProbe = falsePtr()
	var log strings.Builder
	opts.Progress = &log

	start := time.Now().UTC()
	results, err := RunWithBatchFactory(context.Background(), []*model.Node{carried, dead}, nil, factory, opts, path)
	require.NoError(t, err)

	require.Len(t, results, 1, "one verdict: the really probed node")
	assert.Equal(t, dead.Key, results[0].Key)
	assert.False(t, results[0].Alive, "a real probe failure still writes its verdict")
	assert.Equal(t, "dial-fail", results[0].FailureKind)
	requireCarry(t, log.String(), map[string]int{carryInstanceBoot: 1})

	after, err := os.ReadFile(path)
	require.NoError(t, err)
	linesBefore := linesByKey(t, before)
	linesAfter := linesByKey(t, after)
	require.Len(t, linesAfter, 3, "no record added, none lost")
	assert.Equal(t, linesBefore[carried.Key], linesAfter[carried.Key],
		"the carried-over node's record is byte-identical")
	assert.Equal(t, linesBefore[outside.Key], linesAfter[outside.Key],
		"a node outside the wave is untouched")
	assert.NotEqual(t, linesBefore[dead.Key], linesAfter[dead.Key], "the dead node's record is rewritten")
	var deadRec store.ProbeResult
	require.NoError(t, json.Unmarshal([]byte(linesAfter[dead.Key]), &deadRec))
	assert.False(t, deadRec.Alive)
	assert.Equal(t, "dial-fail", deadRec.FailureKind)
	assert.False(t, deadRec.CheckedAt.Before(start), "the death carries this wave's timestamp")
}

// linesByKey splits a probe journal into raw lines keyed by node key.
func linesByKey(t *testing.T, raw []byte) map[string]string {
	t.Helper()
	out := map[string]string{}
	for line := range strings.SplitSeq(string(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var r store.ProbeResult
		require.NoError(t, json.Unmarshal([]byte(line), &r))
		out[r.Key] = line
	}
	return out
}

// TestCarryOverDeadNodeIsReprobedNextWave: a node whose stored record is a
// DEATH and that carried over is not skipped by the next wave — it is
// probed again and gets a real verdict. An alive carried-over node keeps its
// old PASS and is skipped as fresh (the skip_fresh_within contract).
func TestCarryOverDeadNodeIsReprobedNextWave(t *testing.T) {
	site := healthySite(t)
	socks := newSocksServer(t, site.Listener.Addr().String())
	path := filepath.Join(t.TempDir(), "probe-results.jsonl")
	deadNode, aliveNode := node(t, "reprobe-dead"), node(t, "reprobe-alive")
	t0 := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Second)
	require.NoError(t, store.AppendProbeResults(path, []store.ProbeResult{
		{Key: deadNode.Key, Host: deadNode.Host, Alive: false, Status: "failed", FailureKind: "dial-fail", CheckedAt: t0},
		{Key: aliveNode.Key, Host: aliveNode.Host, Alive: true, Status: "passed", CheckedAt: t0},
	}))
	nodes := []*model.Node{deadNode, aliveNode}

	failing := &batchBootRecorder{
		alwaysFail: true,
		bootErr:    errors.New("boom: temp xray instance failed to start"),
		socksAddr:  socks.Addr(),
	}
	opts := baseOpts(site.URL, exitIPEcho(t, "9.9.9.9"))
	opts.Threads = 1
	opts.BatchSize = 10
	opts.Attempts = 1
	opts.ExitProbe = falsePtr()
	opts.SkipFreshWithin = time.Hour
	var log strings.Builder
	opts.Progress = &log

	// Wave 1: nothing boots; both nodes carry over, the journal is intact.
	latest, err := store.LatestProbeByKey(path)
	require.NoError(t, err)
	opts.Latest = latest
	before, err := os.ReadFile(path)
	require.NoError(t, err)
	out, err := RunWithBatchFactory(context.Background(), nodes, nil, failing.factory(), opts, path)
	require.NoError(t, err)
	assert.Empty(t, out, "wave 1 writes no verdict")
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, before, after, "wave 1 leaves the journal byte-identical")

	// Wave 2: the instances boot. The dead node is NOT skipped (its record
	// is not `passed`) and is probed again; the alive node is skipped as
	// fresh — it keeps its old PASS, untouched.
	latest, err = store.LatestProbeByKey(path)
	require.NoError(t, err)
	opts.Latest = latest
	working := &batchBootRecorder{socksAddr: socks.Addr()}
	log.Reset()
	var report WaveReport
	opts.Report = &report
	out, err = RunWithBatchFactory(context.Background(), nodes, nil, working.factory(), opts, path)
	require.NoError(t, err)
	require.Len(t, out, 1, "wave 2 probes the dead node again")
	assert.Equal(t, deadNode.Key, out[0].Key)
	assert.True(t, out[0].Alive, "the dead node's real outcome this wave is a PASS")
	assert.Equal(t, []int{1}, working.bootSizes(), "the fresh-skipped node never enters a batch")
	requireCarry(t, log.String(), nil)
	assert.Equal(t, 1, report.SkippedFresh, "the skip set is its own row, never a carry-over")
	assert.Equal(t, 1, report.Probed)
	latest, err = store.LatestProbeByKey(path)
	require.NoError(t, err)
	assert.True(t, latest[aliveNode.Key].Alive)
	assert.Equal(t, t0, latest[aliveNode.Key].CheckedAt, "the alive node's old PASS is untouched")
	assert.True(t, latest[deadNode.Key].Alive, "the store now carries the dead node's new verdict")
}

// TestVerdictWithoutFreshResultWritesNothing: the single decision point
// returns "write nothing" for every infrastructure carry-over class today.
// A staleness policy for these classes is a change INSIDE this function.
func TestVerdictWithoutFreshResultWritesNothing(t *testing.T) {
	for _, class := range carryClassOrder {
		rec, write := verdictWithoutFreshResult(NoFreshResult{
			Key: "k", Host: "h.example.com", Class: class, Reason: "because",
		})
		assert.False(t, write, "class %s writes no verdict today", class)
		assert.Equal(t, store.ProbeResult{}, rec, "class %s returns no record", class)
	}
	assert.NotContains(t, carryClassOrder, "pre-filter-dead",
		"the pre-filter drop is a real verdict (owner ruling A), never a carry-over class")
}
