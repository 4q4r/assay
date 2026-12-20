package cli

// Rotation pipeline hooks (design §13.3, §18.5). The rotation engine's pool is
// fed from two places: the select stage's authoritative tail (Update) and the
// streaming coordinator's successful apply (Reconcile). Both writes go through
// ONE installable sink the supervisor owns, so every non-rotation command and
// every test that does not care about rotation pays a single atomic load and
// nothing else. A nil sink is inert: the hooks are optional by construction.

import (
	"context"
	"io"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"

	"assay/internal/config"
	"assay/internal/hotapply"
	"assay/internal/model"
)

// rotationEngine is the engine slice the pipeline drives: Update rebuilds the
// ring from a selection, Reconcile intersects the existing ring with the live
// outbound tags (R20 semantics live in the engine).
type rotationEngine interface {
	Update(sel *model.Selection, geo map[string]*model.GeoRecord, liveTags []string)
	Reconcile(liveTags []string)
	ReapplyPins(ctx context.Context) error
	PinsApplied() bool
}

// rotationState is the installed rotation sink. The supervisor installs exactly
// one for its lifetime and uninstalls it on Stop; tests install fakes.
type rotationState struct {
	engine rotationEngine
	// live reports the running core's current outbound tags. The engine needs
	// the pool intersection on every Update (R20), and the select stage has no
	// core handle of its own.
	live func(context.Context) ([]string, error)
	out  io.Writer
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

// updateRotationAfterSelection feeds the fresh selection and its geo evidence
// to the rotation engine. It runs at the select stage tail, AFTER selection.json
// is written (single-writer discipline: the file is the authority). The geo map
// is keyed by SelectedNode.Key — the caller performs the node-record →
// GeoIdentityOf join the engine documents (R7/R9). A failed live-tag read keeps
// the current ring untouched: emptying the pool on a transient core-API error
// would rotate every live session for nothing.
func updateRotationAfterSelection(sel *model.Selection, nodes []*model.Node, geoRecs []*model.GeoRecord) {
	state := currentRotationState()
	if state == nil || sel == nil {
		return
	}
	byIdentity := make(map[string]*model.GeoRecord, len(geoRecs))
	for _, rec := range geoRecs {
		byIdentity[model.GeoIdentity(rec)] = rec
	}
	geoByKey := make(map[string]*model.GeoRecord, len(nodes))
	for _, node := range nodes {
		if rec := byIdentity[model.GeoIdentityOf(node.Scheme, node.Host, node.Port)]; rec != nil {
			geoByKey[node.Key] = rec
		}
	}
	live, err := state.live(context.Background())
	if err != nil {
		state.logf("rotation: live outbounds unavailable: %v (the ring keeps its previous pool)\n", err)
		return
	}
	state.engine.Update(sel, geoByKey, live)
}

// reconcileRotationAfterApply is the streaming coordinator's OnApply hook: the
// applied pool tag set becomes the engine's new ring, and the QUIC flows pinned
// to tags that left it are closed with reason=node_removed. The tag set is
// sorted so the logs and the flow sweep are deterministic.
func reconcileRotationAfterApply(applied map[string]bool) {
	state := currentRotationState()
	if state == nil {
		return
	}
	tags := make([]string, 0, len(applied))
	for tag, live := range applied {
		if live {
			tags = append(tags, tag)
		}
	}
	sort.Strings(tags)
	state.engine.Reconcile(tags)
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
		if strings.HasPrefix(err.Error(), "daemon not running:") {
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
