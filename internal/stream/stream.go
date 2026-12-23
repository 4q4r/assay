// Package stream implements the wave-scoped streaming activation coordinator
// (design §3–§7, 2026-11-30). It consumes the probe stage's per-node verdicts
// and the geo classifier's per-node reports, re-runs the real rank.Select
// admission over an incrementally maintained eligible universe, applies the
// outbound/routing delta to the running core through the hotapply client, and
// persists live.json + selection.json in one serialized transaction (core
// verified first, then the two atomic file writes).
//
// The API the CLI wires in T5 is deliberately small:
//
//	sess, err := stream.Open(stream.Config{...})
//	if err == nil {
//	    clf.SetReportSink(sess.OnReport) // func(*model.Node, geo.NodeReport)
//	    opts.Settle = sess.OnSettle      // func(*model.Node, store.ProbeResult)
//	    defer sess.Close()               // idempotent
//	}
//
// OnSettle and OnReport are safe for concurrent use by the probe workers and
// the classification goroutines; they enqueue one FIFO event and return. One
// applier goroutine performs every apply cycle, so the running core is never
// written concurrently by this package. Close stops the producers, drains the
// queue, runs the final queued cycle, and prints the summary line.
//
// Config carries plain paths and values only (never internal/cli types). The
// package imports config, model, rank, render, store, hotapply, geo and
// platform; it does not import internal/cli or internal/probe, so the CLI can
// wire the two event seams without an import cycle.
package stream

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"assay/internal/config"
	"assay/internal/geo"
	"assay/internal/hotapply"
	"assay/internal/model"
	"assay/internal/render"
	"assay/internal/store"
)

// poolOutboundPrefix selects the single-node pool outbounds in lso/live.json
// (render.poolOutboundPrefix is unexported; the grammar is pinned by the
// renderer and D5). Balancer tags use pool_ and are deliberately excluded.
const poolOutboundPrefix = "pool-"

// OutboundClient is the consumer-side seam over the running core's API. The
// production implementation is *hotapply.Client; tests inject a fake. The
// interface is intentionally the five calls the coordinator needs — no core
// process and no network in tests.
type OutboundClient interface {
	// Reachable is the pre-mutation API check (the real client's plain
	// lsrules round trip).
	Reachable(ctx context.Context) error
	// ListOutbounds is the presence truth (`api lso`). It is re-read at the
	// start of every apply cycle and again for post-apply verification.
	ListOutbounds(ctx context.Context) ([]hotapply.OutboundEntry, error)
	// AddOutbounds applies one payload file (`api ado`); it is not
	// idempotent, so the coordinator never passes a tag lso reports.
	AddOutbounds(ctx context.Context, payloadPath string) error
	// RemoveOutbounds removes tags (`api rmo`); an empty list is a no-op.
	RemoveOutbounds(ctx context.Context, tags []string) error
	// ReplaceRouting replaces the whole routing section (`api adrules`).
	ReplaceRouting(ctx context.Context, payloadPath string) error
}

// Config is the plain-path/plain-value surface T5 fills from cli.paths and the
// owner config. LivePath is the fixed <data>/rendered/live.json; the per-cycle
// apply lock is derived as <data>/apply.lock (the S4 layout is fixed, so no
// extra knob is introduced).
type Config struct {
	// Cfg carries the owner knobs the tail uses: Select admission, Geo.TTL
	// freshness and Core for the render. Required.
	Cfg *config.Config
	// Nodes is the filtered working set (filtered.jsonl) read by runProbe.
	// Required for the hold rule's filtered-set membership check.
	Nodes []*model.Node
	// Latest is the probe journal snapshot (LatestProbeByKey), read once by
	// the caller. An empty map activates the rank "journal empty" universe
	// rule: every filtered node with a geo record is eligible.
	Latest map[string]store.ProbeResult
	// KnownAlive is the wave's known-alive map, read once and unchanged
	// during the probe stage.
	KnownAlive map[string]store.KnownAliveRecord
	// Prior is the verified selection the running live config was rendered
	// from. It seeds the stable-tag ledger (F5 R8/T3); nil is refused.
	Prior *model.Selection
	// LivePath is <data>/rendered/live.json — the running core's config.
	LivePath string
	// SelectionPath is <data>/selection.json.
	SelectionPath string
	// GeoBasePath is <data>/geo-base.jsonl, read once at Open.
	GeoBasePath string
	// WorkDir is the probe work dir (<os.TempDir()>/opencode/probe-work);
	// every hot-apply payload is written under it and removed after the call.
	WorkDir string
	// WaveSeq is the wave sequence store.ReadWaveState returned for this wave
	// (the same value flushClassifier uses), so BuildRecord's bookkeeping
	// matches the later Flush exactly.
	WaveSeq uint64
	// Render are the surviving [render] knobs (ownRenderKnobs).
	Render render.Config
	// Routes are the owner pool routes (toRenderRoutes).
	Routes []render.PoolRoute
	// Client is the running-core seam.
	Client OutboundClient
	// Out is the loud-line destination (cmd.OutOrStdout()); nil = discard.
	Out io.Writer
	// Now is the wave clock threaded into BuildRecord (the same value the
	// probe engine uses); zero = time.Now().UTC().
	Now time.Time
	// OnApply is the successful-apply hook (design §4.3): it receives the
	// selection rendered for the running core, a geo join keyed by selected
	// node key, the pool tag set the running core now holds, and the
	// live-config digest. A nil hook is inert.
	OnApply func(sel *model.Selection, geoByKey map[string]*model.GeoRecord, applied map[string]bool, liveSHA256 string)
	// AfterCoreApply runs after a successful core apply, before live.json and
	// selection.json are persisted. Errors are logged by the caller and do
	// not fail the cycle: the readiness gate keeps refusing and retrying the
	// re-apply until the pins are back (design §4.4).
	AfterCoreApply func(ctx context.Context) error
}

// eventKind is the applier queue vocabulary. evBarrier exists only for the
// package's own tests: it makes "all events queued so far were applied" a
// deterministic observation point without polling.
type eventKind uint8

const (
	evSettle eventKind = iota
	evReport
	evBarrier
)

// event is one queued producer event. The node pointer is owned by the probe
// stage and is treated as read-only here.
type event struct {
	kind eventKind
	node *model.Node
	pr   *store.ProbeResult
	rep  *geo.NodeReport
	ack  chan struct{}
}

// Session is one wave's streaming coordinator. Construct it with Open; feed it
// through OnSettle/OnReport; call Close exactly once (idempotent). All state
// mutation happens on the single applier goroutine; the mutex only guards the
// closing handshake with the producers.
type Session struct {
	cfg Config
	out io.Writer
	now time.Time

	// Static wave inputs, read-only after Open.
	nodesByKey map[string]*model.Node
	filtered   map[string]struct{}
	latest     map[string]store.ProbeResult
	knownAlive map[string]store.KnownAliveRecord
	geoBase    map[string]*model.GeoRecord
	geoAll     map[string]*model.GeoRecord
	prior      map[string]model.SelectedNode
	lockPath   string

	// Streamed overlays and the eligible universe, owned by the applier.
	universe     map[string]*model.Node
	probeOverlay map[string]store.ProbeResult
	verdicts     map[string]bool // node key -> streamed Alive verdict
	reports      map[string]geo.NodeReport
	folded       map[string]struct{} // node key whose alive verdict+report joined
	tagByKey     map[string]string
	tagOwner     map[string]string // tag -> current owner key (reverse of tagByKey)
	hijackVeto   map[string]bool   // node key -> positive Hijack evidence (never cleared)

	dirty      bool
	degraded   bool
	lockWarned bool
	added      int
	removed    int
	cycles     int

	// Producer/applier handshake.
	events       chan event
	stop         chan struct{}
	done         chan struct{}
	mu           sync.Mutex
	closing      bool
	closeOnce    sync.Once
	lateOnce     sync.Once
	warningsOnce sync.Once
	logMu        sync.Mutex
}

// Open validates the wave gates and returns a running session. Any error means
// streaming is disabled for this wave: the caller prints exactly one loud line
// and continues the wave without streaming (a nil session is not an error
// path). The gates are the design's §4.7 set: no inherited unpersisted marker
// (the activation stage reconciles first), the running live.json exists and is
// an object, it carries an observatory (empty-pool bootstrap guard), it
// registers HandlerService, the core API answers, the geo base is readable,
// and a verified prior selection is provided (F5 R8/T3).
func Open(cfg Config) (*Session, error) {
	if err := prepareConfig(&cfg); err != nil {
		return nil, err
	}
	if err := liveGates(cfg.LivePath, cfg.Client); err != nil {
		return nil, err
	}
	geoRecs, err := store.ReadGeo(cfg.GeoBasePath)
	if err != nil {
		return nil, fmt.Errorf("read geo base: %w", err)
	}
	if cfg.Prior == nil {
		return nil, errors.New("verified prior selection is required")
	}
	if err := os.MkdirAll(cfg.WorkDir, 0o750); err != nil {
		return nil, fmt.Errorf("prepare work dir: %w", err)
	}
	s := newSession(cfg, geoRecs, cfg.Prior)
	go s.loop()
	return s, nil
}

// prepareConfig validates the required surface and fills the two optional
// zero values (clock, writer).
func prepareConfig(cfg *Config) error {
	if cfg.Cfg == nil {
		return errors.New("nil owner config")
	}
	if cfg.Client == nil {
		return errors.New("nil outbound client")
	}
	if cfg.LivePath == "" || cfg.SelectionPath == "" || cfg.GeoBasePath == "" || cfg.WorkDir == "" {
		return errors.New("live, selection, geo-base and work paths are required")
	}
	if cfg.Now.IsZero() {
		cfg.Now = time.Now().UTC()
	}
	if cfg.Out == nil {
		cfg.Out = io.Discard
	}
	return nil
}

// liveGates is §4.6/§4.7: the running config must be an object with an
// observatory and HandlerService, and the core API must answer before any
// session exists. An inherited unpersisted marker also refuses startup: the
// core is ahead of live.json, and a new cycle would diff routing against the
// stale file, remove the marker after persisting, and leave the core
// unreconciled (activation must take the full path first).
func liveGates(livePath string, client OutboundClient) error {
	if CoreUnpersisted(livePath) {
		return errors.New("core has unpersisted streaming changes; the next activation reconciles")
	}
	live, err := readLiveFile(livePath)
	if err != nil {
		return fmt.Errorf("read live config: %w", err)
	}
	if obs, ok := live["observatory"]; !ok || obs == nil {
		return errors.New("the running core was activated without an observatory (empty-pool bootstrap)")
	}
	if !hasService(live, "HandlerService") {
		return errors.New("the running core does not register HandlerService (api.services)")
	}
	if err := client.Reachable(context.Background()); err != nil {
		return fmt.Errorf("core API unreachable: %w", err)
	}
	return nil
}

// OnSettle receives one real per-node probe verdict. It is called from probe
// worker goroutines: it enqueues and returns. Events accepted before Close are
// applied; a stray event after Close is dropped silently (the probe stage has
// already returned, so it is a programming error, not a classification lag).
func (s *Session) OnSettle(node *model.Node, result store.ProbeResult) {
	if node == nil {
		return
	}
	pr := result
	_ = s.push(event{kind: evSettle, node: node, pr: &pr})
}

// OnReport receives one node's classification report. It is called from the
// classifier's goroutine, possibly after a budget-returning ClassifyNode. A
// report that lands after Close is dropped and the first such drop prints the
// design's one loud line; later drops stay silent to avoid log flood.
func (s *Session) OnReport(node *model.Node, rep geo.NodeReport) {
	if node == nil {
		return
	}
	r := rep
	if !s.push(event{kind: evReport, node: node, rep: &r}) {
		s.lateOnce.Do(func() {
			s.printf("streaming: late classification report(s) after close — the tail select or the next wave owns them")
		})
	}
}

// Close stops the producers and waits for the applier to drain the queue, run
// the final queued cycle, and print the one-line summary. It is idempotent and
// safe to call from a defer and explicitly (the T5 wiring does both).
func (s *Session) Close() {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closing = true
		close(s.stop)
		s.mu.Unlock()
	})
	<-s.done
}

// barrier is the test observation point: it enqueues an ack-only event and
// waits until every event queued before it has been applied (and the cycle
// they dirtied has completed). Production never calls it.
func (s *Session) barrier() {
	ack := make(chan struct{})
	if !s.push(event{kind: evBarrier, ack: ack}) {
		return
	}
	<-ack
}

// push serializes producers against the closing handshake. Holding the mutex
// across the (bounded, backpressured) send makes the close linearization exact:
// every event accepted before Close is in the channel and is drained, and no
// event is accepted after the closing flag is set.
func (s *Session) push(ev event) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return false
	}
	s.events <- ev
	return true
}

// newSession builds all static maps and the initial eligible universe (§3.2).
func newSession(cfg Config, geoRecs []*model.GeoRecord, prior *model.Selection) *Session {
	s := &Session{
		cfg:          cfg,
		out:          cfg.Out,
		now:          cfg.Now,
		nodesByKey:   make(map[string]*model.Node, len(cfg.Nodes)),
		filtered:     make(map[string]struct{}, len(cfg.Nodes)),
		latest:       cfg.Latest,
		knownAlive:   cfg.KnownAlive,
		geoBase:      make(map[string]*model.GeoRecord, len(geoRecs)),
		geoAll:       make(map[string]*model.GeoRecord, len(geoRecs)),
		prior:        make(map[string]model.SelectedNode),
		lockPath:     filepath.Join(filepath.Dir(filepath.Dir(cfg.LivePath)), "apply.lock"),
		universe:     make(map[string]*model.Node),
		probeOverlay: make(map[string]store.ProbeResult),
		verdicts:     make(map[string]bool),
		reports:      make(map[string]geo.NodeReport),
		folded:       make(map[string]struct{}),
		tagByKey:     make(map[string]string),
		tagOwner:     make(map[string]string),
		hijackVeto:   make(map[string]bool),
		events:       make(chan event, 1024),
		stop:         make(chan struct{}),
		done:         make(chan struct{}),
	}
	s.seedInputs(cfg, geoRecs, prior)
	s.seedUniverse(cfg)
	return s
}

// seedInputs builds the static by-key/by-identity maps and the prior-tag
// ledger. The journal and known-alive maps are normalized to non-nil so every
// later read is unconditional.
func (s *Session) seedInputs(cfg Config, geoRecs []*model.GeoRecord, prior *model.Selection) {
	if s.latest == nil {
		s.latest = map[string]store.ProbeResult{}
	}
	if s.knownAlive == nil {
		s.knownAlive = map[string]store.KnownAliveRecord{}
	}
	if prior != nil {
		for _, sn := range prior.Nodes {
			s.prior[sn.Key] = sn
			s.tagByKey[sn.Key] = sn.Tag
			s.tagOwner[sn.Tag] = sn.Key
		}
	}
	for _, n := range cfg.Nodes {
		if n == nil {
			continue
		}
		s.nodesByKey[n.Key] = n
		s.filtered[n.Key] = struct{}{}
	}
	for _, rec := range geoRecs {
		if rec == nil {
			continue
		}
		ident := model.GeoIdentity(rec)
		s.geoBase[ident] = rec
		s.geoAll[ident] = rec
	}
}

// seedUniverse is §3.2's initial eligible set. An empty journal activates the
// rank "every alive counts as fully checked" rule: every filtered node with a
// geo record is eligible. Otherwise eligibility needs the node's own alive
// journal verdict or a known-alive record.
func (s *Session) seedUniverse(cfg Config) {
	journalEmpty := len(s.latest) == 0
	for _, n := range cfg.Nodes {
		if n == nil {
			continue
		}
		ident := model.GeoIdentityOf(n.Scheme, n.Host, n.Port)
		if _, ok := s.geoBase[ident]; !ok {
			continue
		}
		if journalEmpty {
			s.universe[n.Key] = n
			continue
		}
		if pr, ok := s.latest[n.Key]; ok && pr.Alive {
			s.universe[n.Key] = n
			continue
		}
		if _, ok := s.knownAlive[n.Key]; ok {
			s.universe[n.Key] = n
		}
	}
}

// loop is the single consumer: every event burst is applied by exactly one
// cycle, in FIFO order. Coalescing caps a burst at the channel capacity so a
// continuous producer can never starve the apply cycle.
func (s *Session) loop() {
	for {
		select {
		case ev := <-s.events:
			acks := s.burst(&ev)
			s.maybeCycle()
			releaseAcks(acks)
		case <-s.stop:
			acks := s.drain()
			s.maybeCycle()
			releaseAcks(acks)
			s.printf("streaming: %d added, %d removed, %d apply cycles", s.added, s.removed, s.cycles)
			close(s.done)
			return
		}
	}
}

// maybeCycle runs one apply cycle when an event dirtied the selection and the
// stream is still healthy.
func (s *Session) maybeCycle() {
	if s.dirty && !s.degraded {
		s.runCycle()
	}
}

func (s *Session) burst(first *event) []chan struct{} {
	acks := s.consume(first, nil)
	for range cap(s.events) {
		select {
		case ev := <-s.events:
			acks = s.consume(&ev, acks)
		default:
			return acks
		}
	}
	return acks
}

// drain consumes every event still queued at Close. Close sets the closing
// flag under the same mutex producers use, so no sender can enqueue after the
// stop channel closes and this loop terminates.
func (s *Session) drain() []chan struct{} {
	var acks []chan struct{}
	for {
		select {
		case ev := <-s.events:
			acks = s.consume(&ev, acks)
		default:
			return acks
		}
	}
}

func (s *Session) consume(ev *event, acks []chan struct{}) []chan struct{} {
	switch ev.kind {
	case evSettle:
		s.onSettle(ev)
	case evReport:
		s.onReport(ev)
	case evBarrier:
		if ev.ack != nil {
			acks = append(acks, ev.ack)
		}
	}
	return acks
}

func releaseAcks(acks []chan struct{}) {
	for _, ack := range acks {
		close(ack)
	}
}

// onSettle folds one real verdict. A failed verdict is final: it marks the
// node dead in the probe overlay and removes it from the universe immediately
// (owner point 2), regardless of the known-alive escape rank would apply. An
// alive verdict waits for the node's classification report.
func (s *Session) onSettle(ev *event) {
	if ev.node == nil || ev.pr == nil {
		return
	}
	key := ev.node.Key
	s.nodesByKey[key] = ev.node
	if alive, ok := s.verdicts[key]; ok && !alive {
		return // failed is final; a late duplicate cannot resurrect it
	}
	_, inUniverse := s.universe[key]
	_, inPrior := s.prior[key]
	pr := *ev.pr
	s.probeOverlay[key] = pr
	if !pr.Alive {
		s.verdicts[key] = false
		delete(s.universe, key)
		if inUniverse || inPrior {
			s.dirty = true
		}
		return
	}
	s.verdicts[key] = true
	s.foldIfReady(key)
}

// onReport records one classification report. A report for a node whose
// verdict is already failed is irrelevant to streaming (the failed verdict
// owns the node; Flush still persists the classification separately).
func (s *Session) onReport(ev *event) {
	if ev.node == nil || ev.rep == nil {
		return
	}
	key := ev.node.Key
	s.nodesByKey[key] = ev.node
	// Positive hijack evidence is a per-key veto: two credential variants can
	// share one scheme|host|port identity, and the shared record must never
	// let a later clean sibling admit the intercepted variant. The veto is
	// never cleared in a wave, and it also prevents the vetoed key's report
	// from replacing the identity record (keeping clean siblings eligible).
	if ev.rep.Unlocks != nil && ev.rep.Unlocks.Hijack && !s.hijackVeto[key] {
		s.hijackVeto[key] = true
		if _, inUniverse := s.universe[key]; inUniverse {
			s.dirty = true
		}
		if _, inPrior := s.prior[key]; inPrior {
			s.dirty = true
		}
	}
	if alive, ok := s.verdicts[key]; ok && !alive {
		return
	}
	s.reports[key] = *ev.rep
	s.foldIfReady(key)
}

// foldIfReady joins an alive verdict with its report and folds the node's geo
// record exactly once per event pair. BuildRecord receives a value copy of the
// read-only base record because it mutates its prev (design §2.2 pins the copy
// semantic; Phase A's implementation reassigns prev in place).
func (s *Session) foldIfReady(key string) {
	alive, ok := s.verdicts[key]
	if !ok || !alive {
		return
	}
	if s.hijackVeto[key] {
		return
	}
	if _, done := s.folded[key]; done {
		return
	}
	rep, ok := s.reports[key]
	if !ok {
		return
	}
	n := s.nodesByKey[key]
	pr, ok := s.probeOverlay[key]
	if n == nil || !ok {
		return
	}
	ident := model.GeoIdentityOf(n.Scheme, n.Host, n.Port)
	var prev *model.GeoRecord
	if base, found := s.geoBase[ident]; found {
		cp := *base
		prev = &cp
	}
	rec := geo.BuildRecord(prev, n, pr, &rep, s.now, s.cfg.WaveSeq)
	s.geoAll[ident] = rec
	s.universe[key] = n
	s.folded[key] = struct{}{}
	s.dirty = true
}

// decided reports whether this wave reached a streaming decision for key: a
// failed verdict, or an alive verdict joined with its report. A verdict still
// waiting for its report is pending for the hold rule (§3.2).
func (s *Session) decided(key string) bool {
	if s.hijackVeto[key] {
		return true
	}
	alive, ok := s.verdicts[key]
	if !ok {
		return false
	}
	if !alive {
		return true
	}
	_, joined := s.folded[key]
	return joined
}

// printf serializes every loud line; the late-report path can print after the
// applier loop has finished, so the writer is shared.
func (s *Session) printf(format string, args ...any) {
	s.logMu.Lock()
	defer s.logMu.Unlock()
	_, _ = fmt.Fprintf(s.out, format+"\n", args...)
}

// hasService reports whether live.api.services registers name.
func hasService(live map[string]any, name string) bool {
	api, ok := live["api"].(map[string]any)
	if !ok {
		return false
	}
	services, ok := api["services"].([]any)
	if !ok {
		return false
	}
	for _, svc := range services {
		if str, ok := svc.(string); ok && str == name {
			return true
		}
	}
	return false
}

// readLiveFile decodes the running core's config object.
func readLiveFile(path string) (map[string]any, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var live map[string]any
	if err := json.Unmarshal(b, &live); err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}
	if live == nil {
		return nil, fmt.Errorf("decode %s: empty config object", path)
	}
	return live, nil
}
