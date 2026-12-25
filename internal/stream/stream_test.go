package stream

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"assay/internal/config"
	"assay/internal/geo"
	"assay/internal/hotapply"
	"assay/internal/model"
	"assay/internal/store"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeClient is the consumer-side seam double: it owns a tag->outbound map as
// the "running core", reads the real payload files the coordinator writes,
// and can fail any step independently. No process, no network.
type fakeClient struct {
	mu sync.Mutex

	running   map[string]map[string]any
	lastRules map[string]any

	reachErr   error
	listErr    error
	addErr     error
	removeErr  error
	routingErr error

	listCalls    int
	addCalls     int
	removeCalls  int
	routingCalls int
	removedTags  []string
}

func newFakeClient() *fakeClient {
	return &fakeClient{running: map[string]map[string]any{}}
}

func (f *fakeClient) Reachable(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reachErr
}

func (f *fakeClient) ListOutbounds(context.Context) ([]hotapply.OutboundEntry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listCalls++
	if f.listErr != nil {
		return nil, f.listErr
	}
	tags := make([]string, 0, len(f.running))
	for tag := range f.running {
		tags = append(tags, tag)
	}
	sort.Strings(tags)
	out := make([]hotapply.OutboundEntry, 0, len(tags))
	for _, tag := range tags {
		out = append(out, hotapply.OutboundEntry{Tag: tag})
	}
	return out, nil
}

func (f *fakeClient) AddOutbounds(_ context.Context, payloadPath string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.addCalls++
	if f.addErr != nil {
		return f.addErr
	}
	raw, err := os.ReadFile(payloadPath)
	if err != nil {
		return err
	}
	var payload struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return err
	}
	for _, ob := range payload.Outbounds {
		tag, _ := ob["tag"].(string)
		f.running[tag] = ob
	}
	return nil
}

func (f *fakeClient) RemoveOutbounds(_ context.Context, tags []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removeCalls++
	if f.removeErr != nil {
		return f.removeErr
	}
	f.removedTags = append(f.removedTags, tags...)
	for _, tag := range tags {
		delete(f.running, tag)
	}
	return nil
}

func (f *fakeClient) ReplaceRouting(_ context.Context, payloadPath string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.routingCalls++
	if f.routingErr != nil {
		return f.routingErr
	}
	raw, err := os.ReadFile(payloadPath)
	if err != nil {
		return err
	}
	var payload struct {
		Routing map[string]any `json:"routing"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return err
	}
	f.lastRules = payload.Routing
	return nil
}

func (f *fakeClient) hasTag(tag string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.running[tag]
	return ok
}

func (f *fakeClient) poolTags() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	tags := make([]string, 0, len(f.running))
	for tag := range f.running {
		if strings.HasPrefix(tag, poolOutboundPrefix) {
			tags = append(tags, tag)
		}
	}
	sort.Strings(tags)
	return tags
}

type clientCounts struct {
	list    int
	add     int
	remove  int
	routing int
}

func (f *fakeClient) counts() clientCounts {
	f.mu.Lock()
	defer f.mu.Unlock()
	return clientCounts{
		list:    f.listCalls,
		add:     f.addCalls,
		remove:  f.removeCalls,
		routing: f.routingCalls,
	}
}

type nodeOpts struct {
	alive   bool
	hosting bool
	hijack  bool
	rtt     float64
}

type fixture struct {
	dir           string
	livePath      string
	selectionPath string
	geoBasePath   string
	workDir       string
	out           *bytes.Buffer
	cfg           config.Config
	nodes         []*model.Node
	geo           []*model.GeoRecord
	latest        map[string]store.ProbeResult
	knownAlive    map[string]store.KnownAliveRecord
	prior         *model.Selection
	live          map[string]any
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	return &fixture{
		dir:           dir,
		livePath:      filepath.Join(dir, "rendered", "live.json"),
		selectionPath: filepath.Join(dir, "selection.json"),
		geoBasePath:   filepath.Join(dir, "geo-base.jsonl"),
		workDir:       filepath.Join(dir, "probe-work"),
		out:           &bytes.Buffer{},
		cfg: config.Config{Core: config.CoreConfig{
			SocksPort: 10810, HTTPPort: 10811, APIPort: 15491, Loglevel: "warning",
		}},
		latest:     map[string]store.ProbeResult{},
		knownAlive: map[string]store.KnownAliveRecord{},
		live:       liveFixture(),
	}
}

func liveFixture() map[string]any {
	return map[string]any{
		"log": map[string]any{"loglevel": "warning", "access": "none"},
		"inbounds": []any{
			map[string]any{"tag": "socks-in", "listen": "127.0.0.1", "port": 10810, "protocol": "socks"},
		},
		"outbounds": []any{
			map[string]any{"tag": "direct", "protocol": "freedom"},
			map[string]any{"tag": "block", "protocol": "blackhole"},
		},
		"routing": map[string]any{"rules": []any{}},
		"observatory": map[string]any{
			"subjectSelector": []any{"pool-"}, "probeInterval": "1m0s", "enableConcurrency": true,
		},
		"api": map[string]any{
			"tag": "api", "services": []any{"StatsService", "RoutingService", "HandlerService"},
		},
		"stats":  map[string]any{},
		"policy": map[string]any{"levels": map[string]any{"0": map[string]any{"statsUserUplink": true}}},
	}
}

func testNode(t *testing.T, host string) *model.Node {
	t.Helper()
	params := map[string]string{
		"type": "tcp", "security": "reality", "sni": "donor.example",
		"pbk": "Q0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0M", "sid": "b1",
	}
	return model.NewNode("s", "vless", "pool-uuid-1", host, 443, params)
}

func testGeo(n *model.Node, country, city string, rtt float64, opts nodeOpts) *model.GeoRecord {
	return &model.GeoRecord{
		Source: n.Source, Scheme: n.Scheme, Host: n.Host, Port: n.Port,
		Country: country, City: city, Alive: opts.alive, RTTMs: rtt, SpeedBPS: 1_000_000,
		FlagsVerified: true, HostingFlag: opts.hosting, ProxyFlag: false,
		LastProbe: time.Now().Add(-time.Minute).UTC().Format(time.RFC3339),
		RiskScore: -1, ScamalyticsScore: -1, AbuseScore: -1,
		MediaUnlocks: model.MediaUnlockStatus{Hijack: opts.hijack},
	}
}

func (f *fixture) addNode(t *testing.T, host, country, city string, opts nodeOpts) *model.Node {
	t.Helper()
	n := testNode(t, host)
	if opts.rtt == 0 {
		opts.rtt = 100
	}
	f.nodes = append(f.nodes, n)
	f.geo = append(f.geo, testGeo(n, country, city, opts.rtt, opts))
	return n
}

func (f *fixture) writeFiles(t *testing.T) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(f.livePath), 0o750))
	writeJSONFile(t, f.livePath, f.live)
	var geoBuf bytes.Buffer
	for _, rec := range f.geo {
		raw, err := json.Marshal(rec)
		require.NoError(t, err)
		geoBuf.Write(raw)
		geoBuf.WriteByte('\n')
	}
	require.NoError(t, os.WriteFile(f.geoBasePath, geoBuf.Bytes(), 0o600))
	if f.prior != nil {
		require.NoError(t, store.WriteSelection(f.selectionPath, f.prior))
	}
	require.NoError(t, os.MkdirAll(f.workDir, 0o750))
}

func (f *fixture) config(client *fakeClient) Config {
	prior := f.prior
	if prior == nil {
		prior = &model.Selection{}
	}
	return Config{
		Cfg: &f.cfg, Nodes: f.nodes, Latest: f.latest, KnownAlive: f.knownAlive,
		Prior:    prior,
		LivePath: f.livePath, SelectionPath: f.selectionPath, GeoBasePath: f.geoBasePath,
		WorkDir: f.workDir, WaveSeq: 9,
		Client: client, Out: f.out, Now: time.Now().UTC(),
	}
}

func (f *fixture) open(t *testing.T, client *fakeClient) *Session {
	t.Helper()
	f.writeFiles(t)
	sess, err := Open(f.config(client))
	require.NoError(t, err)
	require.NotNil(t, sess)
	t.Cleanup(sess.Close)
	return sess
}

func writeJSONFile(t *testing.T, path string, value any) {
	t.Helper()
	raw, err := json.MarshalIndent(value, "", "  ")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, raw, 0o600))
}

func aliveResult(n *model.Node, rtt float64) store.ProbeResult {
	return store.ProbeResult{
		Key: n.Key, Host: n.Host, Alive: true, RTTMs: rtt, SpeedBPS: 1_000_000,
		Checks: 3, TotalChecks: 3, CheckedAt: time.Now().UTC(),
	}
}

func failedResult(n *model.Node) store.ProbeResult {
	return store.ProbeResult{
		Key: n.Key, Host: n.Host, Alive: false, FailureKind: "prefilter-dead",
		Checks: 1, TotalChecks: 1, CheckedAt: time.Now().UTC(),
	}
}

func settleAlive(t *testing.T, sess *Session, n *model.Node, rtt float64) {
	t.Helper()
	sess.OnSettle(n, aliveResult(n, rtt))
	sess.OnReport(n, geo.NodeReport{Key: n.Key, Class: geo.ClassUnknown})
	sess.barrier()
}

func readLive(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var live map[string]any
	require.NoError(t, json.Unmarshal(raw, &live))
	return live
}

func readSelectionFile(t *testing.T, path string) *model.Selection {
	t.Helper()
	sel, err := store.ReadSelection(path)
	require.NoError(t, err)
	require.NotNil(t, sel)
	return sel
}

func livePoolEntry(t *testing.T, live map[string]any, tag string) map[string]any {
	t.Helper()
	raw, ok := live["outbounds"].([]any)
	require.True(t, ok)
	for _, item := range raw {
		entry, ok := item.(map[string]any)
		require.True(t, ok)
		if entry["tag"] == tag {
			return entry
		}
	}
	return nil
}

func selectionTags(sel *model.Selection) []string {
	tags := make([]string, 0, len(sel.Nodes))
	for _, sn := range sel.Nodes {
		tags = append(tags, sn.Tag)
	}
	sort.Strings(tags)
	return tags
}

func TestApplyAddsAndRemoves(t *testing.T) {
	f := newFixture(t)
	a := f.addNode(t, "a.example.com", "us", "NY", nodeOpts{alive: true})
	client := newFakeClient()
	sess := f.open(t, client)

	settleAlive(t, sess, a, 100)
	require.True(t, client.hasTag("pool-us-01"))
	live := readLive(t, f.livePath)
	require.NotNil(t, livePoolEntry(t, live, "pool-us-01"))
	sel := readSelectionFile(t, f.selectionPath)
	require.Equal(t, []string{"pool-us-01"}, selectionTags(sel))
	require.Positive(t, client.counts().routing, "the rendered routing section differs from the live fixture")

	sess.OnSettle(a, failedResult(a))
	sess.barrier()
	require.False(t, client.hasTag("pool-us-01"))
	live = readLive(t, f.livePath)
	require.Nil(t, livePoolEntry(t, live, "pool-us-01"))
	sel = readSelectionFile(t, f.selectionPath)
	require.Empty(t, sel.Nodes)

	sess.Close()
	assert.Contains(t, f.out.String(), "streaming: 1 added, 1 removed, 2 apply cycles")
}

func TestStableTags(t *testing.T) {
	t.Run("same key keeps its tag", func(t *testing.T) {
		f := newFixture(t)
		a := f.addNode(t, "a.example.com", "us", "NY", nodeOpts{alive: true})
		f.prior = &model.Selection{Nodes: []model.SelectedNode{{
			Tag: "pool-us-02", Key: a.Key, Country: "us", City: "NY", RTTMs: 100, Speed: 1_000_000,
		}}}
		sess := f.open(t, newFakeClient())
		settleAlive(t, sess, a, 100)
		sel := readSelectionFile(t, f.selectionPath)
		require.Equal(t, []string{"pool-us-02"}, selectionTags(sel))
	})

	t.Run("kept prior tag is reserved before new assignments", func(t *testing.T) {
		f := newFixture(t)
		a := f.addNode(t, "a.example.com", "us", "NY", nodeOpts{alive: true, rtt: 200})
		b := f.addNode(t, "b.example.com", "us", "LA", nodeOpts{alive: true, rtt: 10})
		f.prior = &model.Selection{Nodes: []model.SelectedNode{{
			Tag: "pool-us-01", Key: a.Key, Country: "us", City: "NY", RTTMs: 200, Speed: 1_000_000,
		}}}
		sess := f.open(t, newFakeClient())

		// One burst: rank order puts b first (better RTT), but a's kept
		// pool-us-01 must be reserved before b gets a fresh sequence.
		sess.OnSettle(a, aliveResult(a, 200))
		sess.OnReport(a, geo.NodeReport{Key: a.Key, Class: geo.ClassUnknown})
		sess.OnSettle(b, aliveResult(b, 10))
		sess.OnReport(b, geo.NodeReport{Key: b.Key, Class: geo.ClassUnknown})
		sess.barrier()

		sel := readSelectionFile(t, f.selectionPath)
		tags := make(map[string]string, len(sel.Nodes))
		for _, sn := range sel.Nodes {
			tags[sn.Key] = sn.Tag
		}
		require.Equal(t, "pool-us-01", tags[a.Key])
		require.Equal(t, "pool-us-02", tags[b.Key])
		assert.NotContains(t, f.out.String(), "ERROR: streaming:")
	})

	t.Run("country churn re-tags", func(t *testing.T) {
		f := newFixture(t)
		a := f.addNode(t, "a.example.com", "us", "NY", nodeOpts{alive: true})
		f.prior = &model.Selection{Nodes: []model.SelectedNode{{
			Tag: "pool-us-02", Key: a.Key, Country: "us", City: "NY", RTTMs: 100, Speed: 1_000_000,
		}}}
		sess := f.open(t, newFakeClient())
		sess.OnSettle(a, aliveResult(a, 100))
		sess.OnReport(a, geo.NodeReport{
			Key: a.Key, Class: geo.ClassSelfReport,
			Geo: &geo.Response{Status: "success", CountryCode: "de", City: "Berlin", Query: "1.2.3.4"},
		})
		sess.barrier()
		sel := readSelectionFile(t, f.selectionPath)
		require.Equal(t, []string{"pool-de-01"}, selectionTags(sel))
	})

	t.Run("never reuses a running tag", func(t *testing.T) {
		f := newFixture(t)
		a := f.addNode(t, "a.example.com", "us", "NY", nodeOpts{alive: true})
		client := newFakeClient()
		client.running["pool-us-01"] = map[string]any{"tag": "pool-us-01", "protocol": "freedom"}
		sess := f.open(t, client)
		settleAlive(t, sess, a, 100)
		sel := readSelectionFile(t, f.selectionPath)
		require.Equal(t, []string{"pool-us-02"}, selectionTags(sel))
		assert.False(t, client.hasTag("pool-us-01"), "the orphan running tag is swept")
		assert.True(t, client.hasTag("pool-us-02"))
	})
}

func TestCapEviction(t *testing.T) {
	f := newFixture(t)
	f.cfg.Select.SoftCap = 1
	a := f.addNode(t, "a.example.com", "us", "NY", nodeOpts{alive: true, rtt: 200})
	b := f.addNode(t, "b.example.com", "us", "LA", nodeOpts{alive: false, rtt: 10})
	client := newFakeClient()
	sess := f.open(t, client)

	settleAlive(t, sess, a, 200)
	require.True(t, client.hasTag("pool-us-01"))

	settleAlive(t, sess, b, 10)
	assert.False(t, client.hasTag("pool-us-01"), "the cap displaces the lower-ranked node")
	assert.True(t, client.hasTag("pool-us-02"), "the better node is admitted")
	sel := readSelectionFile(t, f.selectionPath)
	require.Len(t, sel.Nodes, 1)
	assert.Equal(t, b.Key, sel.Nodes[0].Key)
}

func TestOnlyCleanAndHijack(t *testing.T) {
	f := newFixture(t)
	onlyClean := true
	f.cfg.Select.OnlyClean = &onlyClean
	clean := f.addNode(t, "clean.example.com", "us", "NY", nodeOpts{alive: true})
	dirty := f.addNode(t, "dirty.example.com", "us", "LA", nodeOpts{alive: true, hosting: true})
	hijack := f.addNode(t, "hijack.example.com", "de", "Berlin", nodeOpts{alive: true, hijack: true})
	client := newFakeClient()
	sess := f.open(t, client)

	settleAlive(t, sess, clean, 100)
	settleAlive(t, sess, dirty, 90)
	settleAlive(t, sess, hijack, 80)

	assert.Equal(t, []string{"pool-us-01"}, client.poolTags(), "rank admission is not duplicated")
	sel := readSelectionFile(t, f.selectionPath)
	require.Len(t, sel.Nodes, 1)
	assert.Equal(t, clean.Key, sel.Nodes[0].Key)
	assert.Equal(t, 1, sel.HijackExcluded)
}

func TestPrefilterRemoval(t *testing.T) {
	f := newFixture(t)
	a := f.addNode(t, "a.example.com", "us", "NY", nodeOpts{alive: true})
	client := newFakeClient()
	sess := f.open(t, client)

	settleAlive(t, sess, a, 100)
	require.True(t, client.hasTag("pool-us-01"))

	sess.OnSettle(a, failedResult(a))
	sess.barrier()
	assert.False(t, client.hasTag("pool-us-01"))
	sel := readSelectionFile(t, f.selectionPath)
	assert.Empty(t, sel.Nodes)
}

func TestHoldPendingPriorSelection(t *testing.T) {
	f := newFixture(t)
	p := f.addNode(t, "p.example.com", "de", "Berlin", nodeOpts{alive: false})
	p2 := f.addNode(t, "p2.example.com", "de", "Munich", nodeOpts{alive: false})
	q := f.addNode(t, "q.example.com", "us", "NY", nodeOpts{alive: true})
	f.latest[q.Key] = aliveResult(q, 100)
	f.prior = &model.Selection{Nodes: []model.SelectedNode{
		{Tag: "pool-de-03", Key: p.Key, Country: "de", City: "Berlin", RTTMs: 100, Speed: 1_000_000},
		{Tag: "pool-de-04", Key: p2.Key, Country: "de", City: "Munich", RTTMs: 100, Speed: 1_000_000},
		{Tag: "pool-fr-01", Key: "gone-from-filtered", Country: "fr", City: "Paris"},
	}}
	client := newFakeClient()
	sess := f.open(t, client)

	settleAlive(t, sess, q, 100)
	assert.True(t, client.hasTag("pool-de-03"), "a pending prior selection is held")
	assert.True(t, client.hasTag("pool-de-04"), "a pending prior selection is held")
	assert.True(t, client.hasTag("pool-us-01"))
	assert.False(t, client.hasTag("pool-fr-01"), "a filtered-set absence is not held")

	// An alive verdict awaiting its report is still pending for the hold rule.
	sess.OnSettle(p2, aliveResult(p2, 100))
	sess.barrier()
	assert.True(t, client.hasTag("pool-de-04"))

	// A real failed verdict removes the held node.
	sess.OnSettle(p, failedResult(p))
	sess.barrier()
	assert.False(t, client.hasTag("pool-de-03"), "a failed verdict removes the held node")

	// The report joins p2, which is then a normal streamed admission.
	sess.OnReport(p2, geo.NodeReport{Key: p2.Key, Class: geo.ClassUnknown})
	sess.barrier()
	assert.True(t, client.hasTag("pool-de-04"))
}

func TestApplyFailureDegrades(t *testing.T) {
	f := newFixture(t)
	a := f.addNode(t, "a.example.com", "us", "NY", nodeOpts{alive: true})
	b := f.addNode(t, "b.example.com", "us", "LA", nodeOpts{alive: true})
	client := newFakeClient()
	client.addErr = errors.New("boom")
	sess := f.open(t, client)

	settleAlive(t, sess, a, 100)
	require.Contains(t, f.out.String(),
		"ERROR: streaming: ado: boom — streaming disabled for the rest of this wave; the wave tail keeps ownership")
	require.NotZero(t, client.counts().add)

	_, err := os.Stat(f.selectionPath)
	require.ErrorIs(t, err, os.ErrNotExist, "a failed core step writes no manifest")

	before := client.counts()
	settleAlive(t, sess, b, 90)
	after := client.counts()
	assert.Equal(t, before.list, after.list, "no further apply cycle runs after degradation")
	assert.Equal(t, before.add, after.add)

	sess.Close()
	assert.Contains(t, f.out.String(), "streaming: 0 added, 0 removed, 0 apply cycles")
}

func TestOrphanSweep(t *testing.T) {
	t.Run("orphan is removed", func(t *testing.T) {
		f := newFixture(t)
		a := f.addNode(t, "a.example.com", "us", "NY", nodeOpts{alive: true})
		client := newFakeClient()
		client.running["pool-us-99"] = map[string]any{"tag": "pool-us-99", "protocol": "freedom"}
		sess := f.open(t, client)

		settleAlive(t, sess, a, 100)
		assert.False(t, client.hasTag("pool-us-99"), "lso tag absent from live.json is swept")
		assert.True(t, client.hasTag("pool-us-01"))
	})

	t.Run("desired orphan is adopted", func(t *testing.T) {
		f := newFixture(t)
		a := f.addNode(t, "a.example.com", "us", "NY", nodeOpts{alive: true})
		f.prior = &model.Selection{Nodes: []model.SelectedNode{{
			Tag: "pool-us-05", Key: a.Key, Country: "us", City: "NY", RTTMs: 100, Speed: 1_000_000,
		}}}
		client := newFakeClient()
		client.running["pool-us-05"] = map[string]any{"tag": "pool-us-05", "protocol": "freedom"}
		sess := f.open(t, client)

		settleAlive(t, sess, a, 100)
		assert.True(t, client.hasTag("pool-us-05"), "a desired running orphan is adopted, not re-added")
		counts := client.counts()
		assert.Zero(t, counts.add)
		assert.Zero(t, counts.remove)
		live := readLive(t, f.livePath)
		assert.NotNil(t, livePoolEntry(t, live, "pool-us-05"))
	})
}

func TestLiveMergePreservesNonHotSections(t *testing.T) {
	f := newFixture(t)
	a := f.addNode(t, "a.example.com", "us", "NY", nodeOpts{alive: true})
	client := newFakeClient()
	sess := f.open(t, client)
	before := readLive(t, f.livePath)

	settleAlive(t, sess, a, 100)
	after := readLive(t, f.livePath)
	for _, key := range []string{"log", "inbounds", "observatory", "api", "stats", "policy"} {
		assert.Equal(t, before[key], after[key], "non-hot section %q must survive the stream render", key)
	}
	assert.NotNil(t, livePoolEntry(t, after, "pool-us-01"))
}

func TestSelectionAndLiveInOneTransaction(t *testing.T) {
	f := newFixture(t)
	a := f.addNode(t, "a.example.com", "us", "NY", nodeOpts{alive: true})
	client := newFakeClient()
	sess := f.open(t, client)

	// Crash injection between the two writes: live.json must land first, then
	// the selection write fails loud with the core already applied.
	require.NoError(t, os.Mkdir(f.selectionPath, 0o750))
	settleAlive(t, sess, a, 100)
	live := readLive(t, f.livePath)
	assert.NotNil(t, livePoolEntry(t, live, "pool-us-01"), "live.json is written before selection.json")
	assert.True(t, client.hasTag("pool-us-01"))
	assert.Contains(t, f.out.String(), "ERROR: streaming: selection:")
	assert.Contains(t, f.out.String(), "streaming disabled for the rest of this wave")
	info, err := os.Stat(f.selectionPath)
	require.NoError(t, err)
	assert.True(t, info.IsDir(), "the failed selection write did not replace the injected directory")
	require.NoError(t, os.RemoveAll(f.selectionPath))
}

func TestLateReportDropped(t *testing.T) {
	f := newFixture(t)
	a := f.addNode(t, "a.example.com", "us", "NY", nodeOpts{alive: true})
	sess := f.open(t, newFakeClient())
	sess.Close()

	sess.OnReport(a, geo.NodeReport{Key: a.Key, Class: geo.ClassUnknown})
	sess.OnReport(a, geo.NodeReport{Key: a.Key, Class: geo.ClassUnknown})
	sess.OnSettle(a, aliveResult(a, 100))

	assert.Equal(t, 1, strings.Count(f.out.String(),
		"streaming: late classification report(s) after close — the tail select or the next wave owns them"))
	_, err := os.Stat(f.selectionPath)
	assert.ErrorIs(t, err, os.ErrNotExist, "a late report is never applied")
}

func TestUnreachableDisables(t *testing.T) {
	f := newFixture(t)
	a := f.addNode(t, "a.example.com", "us", "NY", nodeOpts{alive: true})
	f.nodes = []*model.Node{a}
	client := newFakeClient()
	client.reachErr = errors.New("dial refused")

	f.writeFiles(t)
	sess, err := Open(Config{
		Cfg: &f.cfg, Nodes: f.nodes, Latest: f.latest, KnownAlive: f.knownAlive,
		LivePath: f.livePath, SelectionPath: f.selectionPath, GeoBasePath: f.geoBasePath,
		WorkDir: f.workDir, WaveSeq: 9, Client: client, Out: f.out,
	})
	require.Nil(t, sess)
	require.ErrorContains(t, err, "core API unreachable")
}

// testVariantNode builds a node whose key differs from another variant while
// sharing the GeoIdentity (scheme|host|port): the same server advertised with
// different credentials, the shape the per-key hijack veto exists for.
func testVariantNode(t *testing.T, host, uuid string) *model.Node {
	t.Helper()
	params := map[string]string{
		"type": "tcp", "security": "reality", "sni": "donor.example",
		"pbk": "Q0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0M", "sid": "b1",
	}
	return model.NewNode("s", "vless", uuid, host, 443, params)
}

func hijackReport(n *model.Node) geo.NodeReport {
	return geo.NodeReport{
		Key: n.Key, Class: geo.ClassUnknown,
		Unlocks: &model.MediaUnlockStatus{
			Hijack: true, CheckedAt: time.Now().UTC().Format(time.RFC3339),
		},
	}
}

// TestHijackVetoExcludesVariantBeforeCleanSibling is the F5 regression: a
// hijacked credential variant and a clean sibling share one identity record.
// The hijacked variant's positive evidence must veto that key even when the
// clean sibling's later report replaces the shared record — and the clean
// sibling must stay admissible.
func TestHijackVetoExcludesVariantBeforeCleanSibling(t *testing.T) {
	f := newFixture(t)
	hijacked := testVariantNode(t, "shared.example.com", "uuid-hijack")
	clean := testVariantNode(t, "shared.example.com", "uuid-clean")
	require.NotEqual(t, hijacked.Key, clean.Key)
	require.Equal(t,
		model.GeoIdentityOf(hijacked.Scheme, hijacked.Host, hijacked.Port),
		model.GeoIdentityOf(clean.Scheme, clean.Host, clean.Port))
	f.nodes = []*model.Node{hijacked, clean}
	f.geo = []*model.GeoRecord{testGeo(hijacked, "us", "NY", 100, nodeOpts{alive: true})}
	client := newFakeClient()
	sess := f.open(t, client)

	// The intercepted variant reports first. Without the per-key veto, its
	// Hijack=true record is replaced by the clean sibling below and both are
	// admitted (rank's record gate is identity-wide).
	sess.OnSettle(hijacked, aliveResult(hijacked, 50))
	sess.OnReport(hijacked, hijackReport(hijacked))
	sess.barrier()
	assert.Empty(t, client.poolTags(), "the hijacked variant is never admitted")

	sess.OnSettle(clean, aliveResult(clean, 40))
	sess.OnReport(clean, geo.NodeReport{Key: clean.Key, Class: geo.ClassUnknown})
	sess.barrier()

	sel := readSelectionFile(t, f.selectionPath)
	require.Len(t, sel.Nodes, 1)
	assert.Equal(t, clean.Key, sel.Nodes[0].Key, "the clean sibling stays eligible")
	assert.Len(t, client.poolTags(), 1)
	assert.Equal(t, 1, sel.HijackExcluded,
		"the per-key veto is auditable even when rank saw only the clean sibling")
}

// TestHijackVetoDropsHeldPriorSelection is the F5 hold-rule case: a pending
// prior selection would normally be held, but positive Hijack evidence for
// its key must remove it from the streamed selection immediately.
func TestHijackVetoDropsHeldPriorSelection(t *testing.T) {
	f := newFixture(t)
	n := f.addNode(t, "held.example.com", "us", "NY", nodeOpts{alive: true})
	f.prior = &model.Selection{Nodes: []model.SelectedNode{{
		Tag: "pool-us-01", Key: n.Key, Country: "us", City: "NY",
		RTTMs: 100, Speed: 1_000_000,
	}}}
	client := newFakeClient()
	client.running["pool-us-01"] = map[string]any{"tag": "pool-us-01", "protocol": "freedom"}
	sess := f.open(t, client)

	// No verdict this wave (the node is pending for the hold rule); only the
	// report carries the positive evidence.
	sess.OnReport(n, hijackReport(n))
	sess.barrier()

	assert.False(t, client.hasTag("pool-us-01"), "the veto removes the held prior selection")
	sel := readSelectionFile(t, f.selectionPath)
	assert.Empty(t, sel.Nodes)
}

// TestTagOwnershipSurvivesCapEvictionAndReentry is the F4 regression: a
// folded node evicted by the cap keeps a stale tag cache. A later key reuses
// the freed tag, and the evicted node re-enters alongside that key. Both must
// never resolve to the same pool tag.
func TestTagOwnershipSurvivesCapEvictionAndReentry(t *testing.T) {
	f := newFixture(t)
	f.cfg.Select.SoftCap = 2
	a := f.addNode(t, "a.example.com", "us", "NY", nodeOpts{alive: true, rtt: 500})
	b := f.addNode(t, "b.example.com", "us", "LA", nodeOpts{alive: true, rtt: 400})
	c := f.addNode(t, "c.example.com", "us", "SF", nodeOpts{alive: true, rtt: 100})
	d := f.addNode(t, "d.example.com", "us", "SD", nodeOpts{alive: true, rtt: 50})
	f.prior = &model.Selection{Nodes: []model.SelectedNode{{
		Tag: "pool-us-01", Key: a.Key, Country: "us", City: "NY",
		RTTMs: 500, Speed: 1_000_000,
	}}}
	client := newFakeClient()
	sess := f.open(t, client)

	settleAlive(t, sess, a, 500) // a keeps pool-us-01
	settleAlive(t, sess, b, 400) // a+b selected under the cap
	settleAlive(t, sess, c, 100) // c displaces a; c takes pool-us-03
	settleAlive(t, sess, d, 50)  // d displaces b and reuses the freed pool-us-01

	// b and c are gone; d and the re-entering a share the cap. a's cached
	// pool-us-01 is stale: d already owns it.
	sess.OnSettle(b, failedResult(b))
	sess.OnSettle(c, failedResult(c))
	sess.barrier()

	sel := readSelectionFile(t, f.selectionPath)
	require.Len(t, sel.Nodes, 2)
	tags := make(map[string]string, len(sel.Nodes))
	for _, sn := range sel.Nodes {
		_, dup := tags[sn.Key]
		require.False(t, dup, "a key appears twice")
		tags[sn.Key] = sn.Tag
	}
	assert.Equal(t, "pool-us-01", tags[d.Key])
	assert.NotEqual(t, "pool-us-01", tags[a.Key], "a stale cache must not duplicate d's tag")
	assert.Len(t, map[string]struct{}{tags[a.Key]: {}, tags[d.Key]: {}}, 2)
}

// TestApplyFailureLeavesUnpersistedMarker pins the crash-safety half of F6:
// a cycle that reached the core and failed before persistence leaves the
// marker behind for the activation stage.
func TestApplyFailureLeavesUnpersistedMarker(t *testing.T) {
	f := newFixture(t)
	a := f.addNode(t, "a.example.com", "us", "NY", nodeOpts{alive: true})
	client := newFakeClient()
	client.addErr = errors.New("simulated ado failure")
	sess := f.open(t, client)

	settleAlive(t, sess, a, 100)

	assert.True(t, CoreUnpersisted(f.livePath), "a failed mutating cycle must leave the marker")
	assert.Contains(t, f.out.String(), "streaming disabled for the rest of this wave")
}

// TestApplySuccessClearsUnpersistedMarker pins the other half: once the core
// mutation and both file writes succeed, the marker is gone.
func TestApplySuccessClearsUnpersistedMarker(t *testing.T) {
	f := newFixture(t)
	a := f.addNode(t, "a.example.com", "us", "NY", nodeOpts{alive: true})
	sess := f.open(t, newFakeClient())
	require.NoError(t, markCoreUnpersisted(f.livePath))

	settleAlive(t, sess, a, 100)

	assert.False(t, CoreUnpersisted(f.livePath), "a completed transaction clears the marker")
}

// TestOpenRefusesInheritedUnpersistedMarker is the R1 regression: a marker
// left by a previous wave's crashed cycle means the core is ahead of
// live.json. A new session must not start, diff routing against the stale
// file, and clear the marker with a partial cycle; it refuses until the
// activation stage reconciles, then streams again.
func TestOpenRefusesInheritedUnpersistedMarker(t *testing.T) {
	f := newFixture(t)
	f.addNode(t, "a.example.com", "us", "NY", nodeOpts{alive: true})
	f.writeFiles(t)
	require.NoError(t, markCoreUnpersisted(f.livePath))

	sess, err := Open(f.config(newFakeClient()))
	require.Nil(t, sess)
	require.ErrorContains(t, err, "core has unpersisted streaming changes")

	// Activation's full reconcile clears the marker; the next Open works.
	require.NoError(t, ClearUnpersistedMarker(f.livePath))
	sess, err = Open(f.config(newFakeClient()))
	require.NoError(t, err)
	require.NotNil(t, sess)
	sess.Close()
}

// TestHeldPriorKeepsLatestAssignmentAfterRetag is the R3 regression: an
// undecided prior key is retagged by an earlier cycle (its base country
// changed), then two US peers take the freed running tags, then a better node
// displaces it. heldPrior must restore the key's latest streamed tag, never
// the static prior tag another key now owns (RenderOwnConfig rejects the
// duplicate and stops streaming), and s.prior must follow the assignment.
func TestHeldPriorKeepsLatestAssignmentAfterRetag(t *testing.T) {
	f := newFixture(t)
	f.cfg.Select.SoftCap = 3
	a := f.addNode(t, "a.example.com", "de", "Berlin", nodeOpts{alive: true, rtt: 500})
	b := f.addNode(t, "b.example.com", "us", "NY", nodeOpts{alive: true, rtt: 300})
	c := f.addNode(t, "c.example.com", "us", "LA", nodeOpts{alive: true, rtt: 150})
	d := f.addNode(t, "d.example.com", "us", "SF", nodeOpts{alive: true, rtt: 1})
	f.latest[a.Key] = aliveResult(a, 500)
	f.latest[b.Key] = aliveResult(b, 300)
	f.prior = &model.Selection{Nodes: []model.SelectedNode{{
		Tag: "pool-us-01", Key: a.Key, Country: "us", City: "Berlin",
		RTTMs: 500, Speed: 1_000_000,
	}}}
	client := newFakeClient()
	sess := f.open(t, client)

	// c folds in while a and b are pending: a's base country (de) beats its
	// prior tag country (us), so the cycle moves it to pool-de-01 and the
	// freed pool-us-01/pool-us-02 go to the US peers.
	settleAlive(t, sess, c, 150)
	assert.Equal(t, []string{"pool-de-01", "pool-us-01", "pool-us-02"}, client.poolTags())

	// d displaces a (cap 3). a is still undecided (no verdict), so the hold
	// rule restores it — with its current tag, not the static prior one.
	settleAlive(t, sess, d, 1)

	assert.NotContains(t, f.out.String(), "ERROR: streaming:")
	sel := readSelectionFile(t, f.selectionPath)
	require.Len(t, sel.Nodes, 4)
	tags := make(map[string]string, len(sel.Nodes))
	for _, sn := range sel.Nodes {
		_, dup := tags[sn.Key]
		require.False(t, dup, "a key appears twice")
		tags[sn.Key] = sn.Tag
	}
	assert.Len(t, map[string]struct{}{
		tags[a.Key]: {}, tags[b.Key]: {}, tags[c.Key]: {}, tags[d.Key]: {},
	}, 4, "held and selected nodes never share a tag")
	assert.Equal(t, "pool-de-01", tags[a.Key], "the held entry keeps the streamed assignment")
	assert.Equal(t, "pool-us-03", tags[d.Key])
}
