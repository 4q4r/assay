package cli

// Profiling harness added by the 2026-12-09 whole-project profiling pass.
// Test-only: seeds a production-shaped store (N filtered nodes, matching geo
// and probe records) and measures the wave tail (enrich -> stats -> prune ->
// select -> render) plus the individual store readers. No production logic
// is touched.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"assay/internal/config"
	"assay/internal/model"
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

// benchSeed writes a deterministic production-shaped store: n filtered nodes
// over n/4 identities (duplicate links), each with a matching alive geo
// record and a passed probe record. One percent of the records are dead with
// an old LastProbe so the prune path has real work.
func benchSeed(tb testing.TB, cfg *config.Config, n int) {
	tb.Helper()
	p := newPaths(cfg)
	fixed := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	old := fixed.Add(-1000 * time.Hour)
	nodes := make([]*model.Node, 0, n)
	recs := make([]*model.GeoRecord, 0, n)
	probes := make([]store.ProbeResult, 0, n)
	for i := 0; i < n; i++ {
		host := fmt.Sprintf("h%05d.example.com", i%(n/4))
		nd := model.NewNode(fmt.Sprintf("plug-%02d", i%17), "vless",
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
	if err := store.WriteGeo(p.geoBase, recs); err != nil {
		tb.Fatalf("seed geo: %v", err)
	}
	if err := store.AppendProbeResults(p.probeResults, probes); err != nil {
		tb.Fatalf("seed probe: %v", err)
	}
	if err := store.WriteKnownAlive(p.knownAlive, map[string]store.KnownAliveRecord{}); err != nil {
		tb.Fatalf("seed known-alive: %v", err)
	}
	manifest := `{"fetched_at":"2026-12-01T00:00:00Z","sources":{},"plugin_stats":[]}`
	if err := os.MkdirAll(filepath.Dir(p.manifest), 0o755); err != nil {
		tb.Fatalf("seed manifest dir: %v", err)
	}
	if err := os.WriteFile(p.manifest, []byte(manifest), 0o644); err != nil {
		tb.Fatalf("seed manifest: %v", err)
	}
}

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
// Setup (fixture generation + directory copy) is excluded from the timer.
func BenchmarkWaveTail20k(b *testing.B) {
	master := b.TempDir()
	masterCfg := benchConfig(b, master)
	benchSeed(b, masterCfg, 20000)
	p := newPaths(masterCfg)
	files := []string{p.filtered, p.geoBase, p.probeResults, p.knownAlive, p.manifest}

	for i := 0; i < b.N; i++ {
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
// countLines pre-scans, full probe/geo decodes, the selection read, and the
// filtered-nodes re-read inside collectProviderGeo.
func BenchmarkStatusIntel20k(b *testing.B) {
	dir := b.TempDir()
	cfg := benchConfig(b, dir)
	benchSeed(b, cfg, 20000)
	p := newPaths(cfg)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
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
		for i := 0; i < b.N; i++ {
			if err := store.WriteGeo(p.geoBase, recs); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("WriteNodes", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if err := store.WriteNodes(p.filtered, nodes); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("AppendProbeResults", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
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
	for i := 0; i < b.N; i++ {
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
	for i := 0; i < b.N; i++ {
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
		for i := 0; i < b.N; i++ {
			if _, err := store.ReadNodes(p.filtered); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("ReadNodesSinglePass", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if _, err := readNodesSinglePass(p.filtered); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("ReadGeo", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if _, err := store.ReadGeo(p.geoBase); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("ReadProbeResults", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if _, err := store.ReadProbeResults(p.probeResults); err != nil {
				b.Fatal(err)
			}
		}
	})
}
