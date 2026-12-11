package cli

// Profiling harness added by the 2026-12-09 whole-project profiling pass.
// Test-only: seeds a production-shaped store (N filtered nodes, matching geo
// and probe records, the raw node store, a selection manifest, and a plugin
// stats table) and measures the wave tail (enrich -> stats -> prune ->
// select -> render) plus the individual store readers. No production logic
// is touched.
//
// File naming: the harness is not named after one source file because no
// single source owns what it measures — "wave" spans the pipeline tail
// stages (internal/cli/pipeline.go) plus the status collector
// (internal/cli/status_intel.go), so a source-derived _bench_test.go name
// would misattribute it.
//
// Benchmarks here use b.N rather than b.Loop(). b.N keeps the timer stopped at
// the iteration boundary; the same measurement is expressible with b.Loop by
// restarting the timer before the measured section (b.Loop already excludes
// pre-loop setup, testing/benchmark.go:434) as long as the timer is running
// at the loop condition — a stopped timer there is fatal
// (testing/benchmark.go:417). b.N was retained for explicit end-of-iteration
// control. b.N loops remain valid Go benchmark shape.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"assay/internal/config"
	"assay/internal/fetch"
	"assay/internal/model"
	"assay/internal/plugins"
	"assay/internal/store"

	"github.com/spf13/cobra"
)

const benchPBK = "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE"

func benchConfig(tb testing.TB, dir string) *config.Config {
	tb.Helper()
	tomlPath := filepath.Join(dir, "config.toml")
	content := `
data_dir = '` + dir + `'

[geo]
ttl = "876000h"

[maintain]
prune_dead_after = "720h"

[select]
soft_cap = 500
`
	if err := os.WriteFile(tomlPath, []byte(content), 0o644); err != nil {
		tb.Fatalf("write bench config: %v", err)
	}
	cfg, err := config.Load(tomlPath)
	if err != nil {
		tb.Fatalf("load bench config: %v", err)
	}
	return cfg
}

// benchPluginCount is the number of seed sources, matching the plug-%02d
// source ids benchSeed assigns to the nodes.
const benchPluginCount = 17

// benchSeed writes a deterministic production-shaped store: n filtered nodes
// spread over n/4 distinct hosts, each with a matching alive or dead geo record
// and a passed or timed-out probe record. Every node still has a DISTINCT
// identity key because uuid is part of model.identityKey, so this is n distinct
// keys over n/4 repeated hosts — not duplicate identities. One percent of the
// records are dead with an old LastProbe so the prune path has real work.
func benchSeed(tb testing.TB, cfg *config.Config, n int) {
	tb.Helper()
	p := newPaths(cfg)
	fixed := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	old := fixed.Add(-1000 * time.Hour)
	nodes := make([]*model.Node, 0, n)
	recs := make([]*model.GeoRecord, 0, n)
	probes := make([]store.ProbeResult, 0, n)
	for i := range n {
		host := fmt.Sprintf("h%05d.example.com", i%(n/4))
		nd := model.NewNode(fmt.Sprintf("plug-%02d", i%benchPluginCount), "vless",
			fmt.Sprintf("uuid-%06d", i), host, 443,
			map[string]string{"security": "reality", "type": "tcp", "pbk": benchPBK, "sid": "AA"})
		nd.FirstSeen = fixed
		nd.LastSeen = fixed
		nodes = append(nodes, nd)

		alive := i%100 != 0
		lastProbe := fixed
		if !alive {
			lastProbe = old
		}
		recs = append(recs, &model.GeoRecord{
			Tag:       nd.Key,
			Source:    nd.Source,
			Scheme:    nd.Scheme,
			Host:      nd.Host,
			Port:      nd.Port,
			Country:   fmt.Sprintf("C%02d", i%50),
			City:      fmt.Sprintf("City%02d", i%200),
			ASN:       fmt.Sprintf("AS%05d", i%300),
			ISP:       fmt.Sprintf("ISP%02d", i%40),
			Alive:     alive,
			RTTMs:     float64(50 + i%500),
			LastProbe: lastProbe.Format(time.RFC3339),
			LastSeen:  lastProbe.Format(time.RFC3339),
			FirstSeen: fixed.Format(time.RFC3339),
		})
		probes = append(probes, store.ProbeResult{
			Key: nd.Key, Host: nd.Host, Alive: alive,
			Status:      map[bool]string{true: "passed", false: "timeout"}[alive],
			RTTMs:       float64(50 + i%500),
			Checks:      3,
			TotalChecks: 3,
			CheckedAt:   lastProbe,
		})
	}
	if err := store.WriteNodes(p.filtered, nodes); err != nil {
		tb.Fatalf("seed filtered: %v", err)
	}
	// Raw parse store: collectStatusIntel's node pre-scan counts this file, and
	// a missing file is a silent zero (countLines error discarded), which would
	// understate the status pass.
	if err := store.WriteNodes(p.nodes, nodes); err != nil {
		tb.Fatalf("seed raw nodes: %v", err)
	}
	if err := store.WriteGeo(p.geoBase, recs); err != nil {
		tb.Fatalf("seed geo: %v", err)
	}
	if err := store.AppendProbeResults(p.probeResults, probes); err != nil {
		tb.Fatalf("seed probe: %v", err)
	}
	if err := store.WriteKnownAlive(p.knownAlive, map[string]store.KnownAliveRecord{}); err != nil {
		tb.Fatalf("seed known-alive: %v", err)
	}
	// Selection manifest: collectStatusIntel counts the selected set and the
	// unknown-geo share from it. Written through the production writer so the
	// benchmark decodes exactly the reader's contract.
	if err := store.WriteSelection(p.selection, benchSeedSelection(nodes, recs, cfg.Select.SoftCap)); err != nil {
		tb.Fatalf("seed selection: %v", err)
	}
	// Manifest with a full plugin-stats table: an empty plugin_stats list makes
	// runPluginStatsEnrichment return immediately (len == 0) and leaves the
	// stats stage a classified skip, so neither stage would be measured.
	manifest := benchSeedManifest(fixed, nodes)
	//nolint:musttag // fetchManifest has JSON tags; musttag false positive
	b, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		tb.Fatalf("marshal seed manifest: %v", err)
	}
	if err := store.WriteManifest(p.manifest, b); err != nil {
		tb.Fatalf("seed manifest: %v", err)
	}
	// Fail loudly if the seeding drifts: several readers treat absence as an
	// empty cold start (runPluginStatsEnrichment returns nil when the manifest
	// is missing), which would silently shrink the measured pass. Assert every
	// artifact benchSeed writes.
	for _, path := range []string{p.nodes, p.filtered, p.geoBase, p.probeResults, p.knownAlive, p.selection, p.manifest} {
		if _, err := os.Stat(path); err != nil {
			tb.Fatalf("seed check %s: %v", path, err)
		}
	}
}

// benchSeedSelection builds the selection manifest an unbounded/capped select
// pass would write for the seeded alive records: pool tags per country, the
// applied cap, and the distinct city count.
func benchSeedSelection(nodes []*model.Node, recs []*model.GeoRecord, softCap int) *model.Selection {
	byKey := make(map[string]*model.GeoRecord, len(recs))
	for _, r := range recs {
		byKey[r.Tag] = r
	}
	alive := make([]*model.Node, 0, len(nodes))
	for _, nd := range nodes {
		if r := byKey[nd.Key]; r != nil && r.Alive {
			alive = append(alive, nd)
		}
	}
	limit := len(alive)
	if softCap > 0 && softCap < limit {
		limit = softCap
	}
	seq := map[string]int{}
	cities := map[string]struct{}{}
	sel := &model.Selection{
		GeneratedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		CapApplied:  limit,
		Nodes:       make([]model.SelectedNode, 0, limit),
	}
	for _, nd := range alive[:limit] {
		r := byKey[nd.Key]
		seq[r.Country]++
		cities[r.Country+"|"+r.City] = struct{}{}
		sel.Nodes = append(sel.Nodes, model.SelectedNode{
			Tag:     model.PoolTag(r.Country, seq[r.Country]),
			Key:     nd.Key,
			Country: r.Country,
			City:    r.City,
			RTTMs:   r.RTTMs,
			Checks:  3,
			Total:   3,
		})
	}
	sel.CitiesAlive = len(cities)
	return sel
}

// benchSeedManifest builds the fetch manifest the fetch stage would leave
// behind: one plugin_stats row per seeded source (fetch-layer fields only —
// the enrichment layer is what the tail under measurement fills in) plus the
// matching cached-file entry in sources.
func benchSeedManifest(fixed time.Time, nodes []*model.Node) fetchManifest {
	perSource := make(map[string]int, benchPluginCount)
	for _, nd := range nodes {
		perSource[nd.Source]++
	}
	ids := make([]string, 0, len(perSource))
	for id := range perSource {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	m := fetchManifest{
		FetchedAt:   fixed,
		Sources:     make(map[string][]fetch.FetchedFile, len(ids)),
		PluginStats: make([]plugins.PluginStats, 0, len(ids)),
	}
	for _, id := range ids {
		m.PluginStats = append(m.PluginStats, plugins.PluginStats{
			PluginID:   id,
			TotalNodes: perSource[id],
		})
		m.Sources[id] = []fetch.FetchedFile{{
			Source:    id,
			Path:      id + ".txt",
			URL:       "https://example.invalid/" + id + ".txt",
			Sha256:    strings.Repeat("ab", 32),
			Cached:    true,
			FetchedAt: fixed,
		}}
	}
	return m
}

// benchRunTail runs one tail wave. Enrichment has real work (the seed carries
// a full plugin_stats table); the stats stage is a classified INFO skip here —
// it runs before render, so the fresh per-iteration data dir has no
// rendered/live.json yet and the stage returns its documented skip before any
// core/API access. The benchmark exercises that skip path, not poll/fold.
func benchRunTail(tb testing.TB, cfg *config.Config) {
	tb.Helper()
	prevStats := recordStageStatFunc
	recordStageStatFunc = func(string, StageStat) error { return nil }
	defer func() { recordStageStatFunc = prevStats }()

	noop := func(*cobra.Command, *config.Config) error { return nil }
	cache := newWaveRecordCache() // production shape: one wave-scoped cache
	stages := &maintainStages{
		fetch:  noop,
		parse:  noop,
		filter: noop,
		probe:  noop,
		pluginStatsEnrich: func(c *cobra.Command, cc *config.Config) error {
			return runPluginStatsEnrichment(c, cc, nil, cache)
		},
		stats:   func(c *cobra.Command, cc *config.Config) error { return runStatsStage(c, cc, cache) },
		prune:   func(c *cobra.Command, cc *config.Config) error { return runPruneStage(c, cc, cache) },
		selectS: func(c *cobra.Command, cc *config.Config) error { return runSelect(c, cc, cache) },
		render:  func(c *cobra.Command, cc *config.Config) error { return runRender(c, cc, cache) },
	}
	if err := runMaintain(&bytes.Buffer{}, cfg, maintainOptions{skipProbe: true, noActivate: true}, stages); err != nil {
		tb.Fatalf("tail wave: %v", err)
	}
}

func benchCopyFile(tb testing.TB, src, dst string) {
	tb.Helper()
	raw, err := os.ReadFile(src)
	if err != nil {
		tb.Fatalf("copy read %s: %v", src, err)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		tb.Fatalf("copy mkdir %s: %v", filepath.Dir(dst), err)
	}
	if err := os.WriteFile(dst, raw, 0o600); err != nil {
		tb.Fatalf("copy write %s: %v", dst, err)
	}
}

// BenchmarkWaveTail20k measures one full tail wave over 20k filtered nodes.
// The timer must be stopped as the FIRST statement: the benchmark clock is
// already running when this function is invoked, so any setup executed before
// StopTimer still lands in b.duration and is divided by b.N — a
// StopTimer-after-setup does not exclude the setup segment. Each iteration
// then restarts the timer around only the tail wave and stops it after.
func BenchmarkWaveTail20k(b *testing.B) {
	b.StopTimer()
	master := b.TempDir()
	masterCfg := benchConfig(b, master)
	benchSeed(b, masterCfg, 20000)
	p := newPaths(masterCfg)
	files := []string{p.filtered, p.geoBase, p.probeResults, p.knownAlive, p.manifest}

	for range b.N {
		dir := b.TempDir()
		cfg := benchConfig(b, dir)
		np := newPaths(cfg)
		benchCopyFile(b, files[0], np.filtered)
		benchCopyFile(b, files[1], np.geoBase)
		benchCopyFile(b, files[2], np.probeResults)
		benchCopyFile(b, files[3], np.knownAlive)
		benchCopyFile(b, files[4], np.manifest)
		b.StartTimer()
		benchRunTail(b, cfg)
		b.StopTimer()
	}
}

// BenchmarkStatusIntel20k measures one `assay status` collection pass: the
// countLines pre-scans over the raw and filtered node stores, full probe/geo
// decodes, the selection read, and the single-pass funnel/provider folds
// over the already-decoded artifacts. The seed writes the five heavy
// artifacts the pass reads — nodes.jsonl, filtered.jsonl,
// probe-results.jsonl, geo-base.jsonl and selection.json — so none of those
// reads is a missing-file no-op.
func BenchmarkStatusIntel20k(b *testing.B) {
	dir := b.TempDir()
	cfg := benchConfig(b, dir)
	benchSeed(b, cfg, 20000)
	p := newPaths(cfg)

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := collectStatusIntel(p, "bench"); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkStoreWriters20k isolates the full-store rewrite cost: geo
// (WriteGeo, the prune/stats path) and node/probe writes.
func BenchmarkStoreWriters20k(b *testing.B) {
	dir := b.TempDir()
	cfg := benchConfig(b, dir)
	benchSeed(b, cfg, 20000)
	p := newPaths(cfg)
	recs, err := store.ReadGeo(p.geoBase)
	if err != nil {
		b.Fatal(err)
	}
	nodes, err := store.ReadNodes(p.filtered)
	if err != nil {
		b.Fatal(err)
	}
	probes, err := store.ReadProbeResults(p.probeResults)
	if err != nil {
		b.Fatal(err)
	}

	b.Run("WriteGeo", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			if err := store.WriteGeo(p.geoBase, recs); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("WriteNodes", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			if err := store.WriteNodes(p.filtered, nodes); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("AppendProbeResults", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			if err := store.AppendProbeResults(p.probeResults, probes[:1]); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// BenchmarkAppendProbeResults100k measures the per-wave probe commit at the
// documented 100k-line incident scale (read-dedupe-sort-rewrite of the whole
// journal).
func BenchmarkAppendProbeResults100k(b *testing.B) {
	dir := b.TempDir()
	cfg := benchConfig(b, dir)
	benchSeed(b, cfg, 100000)
	p := newPaths(cfg)
	probes, err := store.ReadProbeResults(p.probeResults)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if err := store.AppendProbeResults(p.probeResults, probes[:1]); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkLatestProbeByKey100k measures the reduce pass every consumer
// (status, select, probe freshness) runs over the journal.
func BenchmarkLatestProbeByKey100k(b *testing.B) {
	dir := b.TempDir()
	cfg := benchConfig(b, dir)
	benchSeed(b, cfg, 100000)
	p := newPaths(cfg)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := store.LatestProbeByKey(p.probeResults); err != nil {
			b.Fatal(err)
		}
	}
}

// readNodesSinglePass is a harness-only alternative reader: one sequential
// pass with a file-size-derived capacity hint, no countLines pre-pass. Used
// to quantify the double-scan cost of the production reader.
func readNodesSinglePass(path string) ([]*model.Node, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	out := make([]*model.Node, 0, int(st.Size()/256)+1)
	buf := make([]byte, 0, 1<<20)
	sc := bufio.NewScanner(f)
	sc.Buffer(buf, 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var n model.Node
		if err := json.Unmarshal([]byte(line), &n); err != nil {
			return nil, err
		}
		nn := n
		out = append(out, &nn)
	}
	return out, sc.Err()
}

// BenchmarkStoreReaders20k isolates the store reader cost (the double scan:
// countLines pre-pass + decode pass).
func BenchmarkStoreReaders20k(b *testing.B) {
	dir := b.TempDir()
	cfg := benchConfig(b, dir)
	benchSeed(b, cfg, 20000)
	p := newPaths(cfg)

	b.Run("ReadNodes", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			if _, err := store.ReadNodes(p.filtered); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("ReadNodesSinglePass", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			if _, err := readNodesSinglePass(p.filtered); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("ReadGeo", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			if _, err := store.ReadGeo(p.geoBase); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("ReadProbeResults", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			if _, err := store.ReadProbeResults(p.probeResults); err != nil {
				b.Fatal(err)
			}
		}
	})
}
