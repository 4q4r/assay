package cli

// Rotation pipeline hooks (F5 S4): verified live-config provenance is the only
// feed door into the rotation engine. The supervisor installs one sink and
// syncRing feeds from the verified live.json/provenance pair; the streaming
// coordinator feeds after a durable verified transaction. Selection-tail
// feeding and Reconcile were removed (R3/R9).

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"assay/internal/config"
	"assay/internal/hotapply"
	"assay/internal/model"
	"assay/internal/rotate"
	"assay/internal/store"
	"assay/internal/stream"
)

// rotationEngine is the engine slice the pipeline drives: Update rebuilds the
// ring from a selection and live core tags.
type rotationEngine interface {
	Update(sel *model.Selection, geo map[string]*model.GeoRecord, liveTags []string)
	ReapplyPins(ctx context.Context) error
	PinsApplied() bool
}

type rotationLiveConfigState string

const (
	rotationLiveConfigUnknown    rotationLiveConfigState = "unknown"
	rotationLiveConfigVerified   rotationLiveConfigState = "verified"
	rotationLiveConfigAbsent     rotationLiveConfigState = "absent"
	rotationLiveConfigStale      rotationLiveConfigState = "stale"
	rotationLiveConfigUnpersist  rotationLiveConfigState = "unpersisted"
	rotationLiveConfigErrorState rotationLiveConfigState = "error"
)

// rotationLiveConfig is the supervisor's verified live-config bookkeeping.
type rotationLiveConfig struct {
	State     rotationLiveConfigState
	Reason    string
	Digest    string
	Source    string
	WrittenAt time.Time
	Nodes     int
	Selection *model.Selection
}

// rotationState is the installed rotation sink. The supervisor installs exactly
// one for its lifetime and uninstalls it on Stop; tests install fakes.
type rotationState struct {
	mu     sync.Mutex
	engine rotationEngine
	// live reports the running core's current outbound tags.
	live   func(context.Context) ([]string, error)
	paths  paths
	out    io.Writer
	status rotationLiveConfig
	// lastGood keeps the last verified provenance metadata so an error state
	// can still report the live-config line (R7).
	lastGood rotationLiveConfig
}

// rotationSink holds the installed state. Production installs it after the
// supervisor's engine exists and removes it on Stop; nil = rotation inert.
var rotationSink atomic.Pointer[rotationState]

// installRotationState publishes the sink. The supervisor is the only
// production caller.
func installRotationState(state *rotationState) { rotationSink.Store(state) }

// uninstallRotationState removes the sink (idempotent: storing nil twice is a
// no-op). Only the supervisor's Stop calls it.
func uninstallRotationState() { rotationSink.Store(nil) }

// currentRotationState is the hooks' read side.
func currentRotationState() *rotationState { return rotationSink.Load() }

// logf writes one loud line to the installed sink's destination.
func (s *rotationState) logf(format string, args ...any) {
	if s == nil || s.out == nil {
		return
	}
	outf(s.out, format, args...)
}

func (s *rotationState) setStatus(next rotationLiveConfig) {
	s.mu.Lock()
	old := s.status
	s.status = next
	if next.State == rotationLiveConfigVerified {
		s.lastGood = next
	}
	s.mu.Unlock()
	if old.State != next.State || old.Reason != next.Reason {
		if next.State == rotationLiveConfigVerified {
			s.logf("rotation: live-config provenance verified (%s, %d nodes)\n", next.Source, next.Nodes)
			return
		}
		s.logf("rotation: live-config provenance %s — %s; rotation refuses until a verified activation is available\n",
			next.State, next.Reason)
	}
}

func (s *rotationState) snapshot() rotationLiveConfig {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status
}

func (s *rotationState) liveConfigStatus() rotate.LiveConfigStatus {
	s.mu.Lock()
	st := s.status
	good := s.lastGood
	s.mu.Unlock()
	out := rotate.LiveConfigStatus{State: string(st.State), Reason: st.Reason}
	switch st.State {
	case rotationLiveConfigVerified:
		out.Source = st.Source
		out.WrittenAt = st.WrittenAt.UTC().Format(time.RFC3339)
		out.Nodes = st.Nodes
	case rotationLiveConfigErrorState:
		if good.State == rotationLiveConfigVerified {
			out.Source = good.Source
			out.WrittenAt = good.WrittenAt.UTC().Format(time.RFC3339)
			out.Nodes = good.Nodes
		}
	case rotationLiveConfigUnknown, rotationLiveConfigAbsent, rotationLiveConfigStale, rotationLiveConfigUnpersist:
		// no extra metadata
	}
	return out
}

func geoByNodeKey(nodes []*model.Node, geoRecs []*model.GeoRecord) map[string]*model.GeoRecord {
	byIdentity := make(map[string]*model.GeoRecord, len(geoRecs))
	for _, rec := range geoRecs {
		if rec != nil {
			byIdentity[model.GeoIdentity(rec)] = rec
		}
	}
	byKey := make(map[string]*model.GeoRecord, len(nodes))
	for _, node := range nodes {
		if node == nil {
			continue
		}
		if rec := byIdentity[model.GeoIdentityOf(node.Scheme, node.Host, node.Port)]; rec != nil {
			byKey[node.Key] = rec
		}
	}
	return byKey
}

func (s *rotationState) feedVerified(
	sel *model.Selection, geoByKey map[string]*model.GeoRecord, liveTags []string, meta rotationLiveConfig,
) {
	if s == nil || s.engine == nil || sel == nil {
		return
	}
	s.engine.Update(sel, geoByKey, liveTags)
	meta.State = rotationLiveConfigVerified
	meta.Selection = sel
	s.setStatus(meta)
}

func (s *rotationState) markUnverified(state rotationLiveConfigState, reason string) {
	if s == nil {
		return
	}
	s.setStatus(rotationLiveConfig{State: state, Reason: reason})
}

func (s *rotationState) feedFromProvenance(ctx context.Context) rotationLiveConfig {
	if s == nil {
		return rotationLiveConfig{State: rotationLiveConfigAbsent, Reason: "rotation sink is not installed"}
	}
	livePath := ownLivePath(s.paths)
	if stream.CoreUnpersisted(livePath) {
		st := rotationLiveConfig{
			State:  rotationLiveConfigUnpersist,
			Reason: "streaming changed the running core; live.json is not authoritative",
		}
		s.markUnverified(st.State, st.Reason)
		return st
	}
	prov, err := store.ReadLiveProvenance(ownLiveProvenancePath(s.paths))
	if err != nil {
		st := rotationLiveConfig{State: rotationLiveConfigErrorState, Reason: fmt.Sprintf("read live provenance: %v", err)}
		s.markUnverified(st.State, st.Reason)
		return st
	}
	if prov == nil {
		st := rotationLiveConfig{State: rotationLiveConfigAbsent, Reason: "live provenance is missing"}
		s.markUnverified(st.State, st.Reason)
		return st
	}
	raw, err := os.ReadFile(livePath)
	if err != nil {
		st := rotationLiveConfig{State: rotationLiveConfigStale, Reason: fmt.Sprintf("read live config: %v", err)}
		s.markUnverified(st.State, st.Reason)
		return st
	}
	digest := store.LiveProvenanceDigest(raw)
	if prov.LiveSHA256 == "" || prov.LiveSHA256 != digest {
		st := rotationLiveConfig{State: rotationLiveConfigStale, Reason: "live provenance digest does not match live.json"}
		s.markUnverified(st.State, st.Reason)
		return st
	}
	nodes, err := store.ReadNodes(s.paths.nodes)
	if err != nil {
		st := rotationLiveConfig{State: rotationLiveConfigErrorState, Reason: fmt.Sprintf("read nodes: %v", err)}
		s.markUnverified(st.State, st.Reason)
		return st
	}
	geoRecs, err := store.ReadGeo(s.paths.geoBase)
	if err != nil {
		st := rotationLiveConfig{State: rotationLiveConfigErrorState, Reason: fmt.Sprintf("read geo: %v", err)}
		s.markUnverified(st.State, st.Reason)
		return st
	}
	liveTags, err := s.live(ctx)
	if err != nil {
		st := rotationLiveConfig{State: rotationLiveConfigErrorState, Reason: fmt.Sprintf("list live outbounds: %v", err)}
		s.markUnverified(st.State, st.Reason)
		return st
	}
	meta := rotationLiveConfig{
		Digest:    digest,
		Source:    prov.Source,
		WrittenAt: prov.WrittenAt,
		Nodes:     len(prov.Selection.Nodes),
	}
	s.feedVerified(&prov.Selection, geoByNodeKey(nodes, geoRecs), liveTags, meta)
	return s.snapshot()
}

// reconcileRotationAfterApply is the streaming coordinator's durable OnApply
// hook. It feeds only verified provenance-aligned selections (F5 R4/R8).
func reconcileRotationAfterApply(
	sel *model.Selection, geoByKey map[string]*model.GeoRecord, applied map[string]bool, liveSHA256 string,
) {
	state := currentRotationState()
	if state == nil || sel == nil {
		return
	}
	if stream.CoreUnpersisted(ownLivePath(state.paths)) {
		state.markUnverified(
			rotationLiveConfigUnpersist,
			"streaming changed the running core; live.json is not authoritative",
		)
		return
	}
	raw, err := os.ReadFile(ownLivePath(state.paths))
	if err != nil {
		state.markUnverified(rotationLiveConfigErrorState, fmt.Sprintf("read live config: %v", err))
		return
	}
	digest := store.LiveProvenanceDigest(raw)
	if liveSHA256 == "" || liveSHA256 != digest {
		state.markUnverified(rotationLiveConfigStale, "streamed live digest does not match live.json")
		return
	}
	tags := make([]string, 0, len(applied))
	for tag, ok := range applied {
		if ok {
			tags = append(tags, tag)
		}
	}
	state.feedVerified(sel, geoByKey, tags, rotationLiveConfig{
		Digest:    digest,
		Source:    model.LiveProvenanceSourceStreaming,
		WrittenAt: time.Now().UTC(),
		Nodes:     len(sel.Nodes),
	})
}

// reapplyRotationPins re-execs pins for the installed rotation engine.
func reapplyRotationPins(ctx context.Context) error {
	state := currentRotationState()
	if state == nil || state.engine == nil {
		return nil
	}
	return state.engine.ReapplyPins(ctx)
}

// rotationPinsApplied reports whether the installed engine is fully pinned.
func rotationPinsApplied() (bool, bool) {
	state := currentRotationState()
	if state == nil || state.engine == nil {
		return false, false
	}
	return state.engine.PinsApplied(), true
}

// warnRotationReapply re-applies slot pins after a routing replace and logs a
// WARNING when the re-apply fails. The apply itself stays successful: the
// readiness gate keeps refusing until the re-apply succeeds.
func warnRotationReapply(ctx context.Context, cfg *config.Config, out io.Writer, what string) {
	if err := reapplyRotationAfterReplace(ctx, cfg); err != nil {
		outf(out, "WARNING: apply: %s but rotation pin reapply failed: %v"+
			" (rotation may refuse until reapply succeeds)\n", what, err)
	}
}

// reapplyRotationAfterReplace re-applies slot pins after a routing replace or a
// core generation change. When this process owns the rotation sink (daemon/watch),
// it delegates to the engine. Otherwise it reads daemon status over the control
// socket and re-execs balancer overrides through the core API client; if no
// daemon is reachable, it is a no-op.
func reapplyRotationAfterReplace(ctx context.Context, cfg *config.Config) error {
	if cfg == nil {
		return nil
	}
	if state := currentRotationState(); state != nil && state.engine != nil {
		return state.engine.ReapplyPins(ctx)
	}

	var st struct {
		Slots []struct {
			Index  int    `json:"index"`
			Tag    string `json:"tag"`
			Pinned bool   `json:"pinned"`
		} `json:"slots"`
	}
	//nolint:contextcheck // controlCall is the status-only control socket client; it owns its own dial timeout
	if err := controlCall(cfg, "status", &st); err != nil {
		if errors.Is(err, errControlDaemonAbsent) {
			// No daemon/control socket: nothing to reapply.
			return nil
		}
		// A live daemon answered with a protocol failure: surface it so the
		// caller logs the WARNING instead of silently skipping the re-apply.
		return err
	}
	if len(st.Slots) == 0 {
		return nil
	}
	client := hotapply.NewClient(coreXrayBin(cfg), cfg.Core.APIPort)
	var firstErr error
	for _, slot := range st.Slots {
		if slot.Tag == "" {
			continue
		}
		balancer := rotateBalancerPrefix + strconv.Itoa(slot.Index)
		if err := client.OverrideBalancerTarget(ctx, balancer, slot.Tag); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
