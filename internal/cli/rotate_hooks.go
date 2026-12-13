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
	"sync/atomic"

	"assay/internal/model"
)

// rotationEngine is the engine slice the pipeline drives: Update rebuilds the
// ring from a selection, Reconcile intersects the existing ring with the live
// outbound tags (R20 semantics live in the engine).
type rotationEngine interface {
	Update(sel *model.Selection, geo map[string]*model.GeoRecord, liveTags []string)
	Reconcile(liveTags []string)
}

// rotationFlowCloser closes the CONNECT-UDP flows pinned to nodes that left the
// live pool (design §15.8.4). The tag slice follows CloseRemoved's contract:
// nil = no information (nothing closes), an empty non-nil set = nothing is
// live (every flow closes). A nil closer is inert (QUIC disabled).
type rotationFlowCloser interface {
	CloseRemoved(liveTags []string)
}

// rotationState is the installed rotation sink. The supervisor installs exactly
// one for its lifetime and uninstalls it on Stop; tests install fakes.
type rotationState struct {
	engine rotationEngine
	// live reports the running core's current outbound tags. The engine needs
	// the pool intersection on every Update (R20), and the select stage has no
	// core handle of its own.
	live  func(context.Context) ([]string, error)
	flows rotationFlowCloser
	out   io.Writer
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
	if state.flows != nil {
		// tags is always non-nil (make with len(applied) capacity): a drained
		// apply yields the empty set, which CloseRemoved reads as "nothing is
		// live" and closes every flow. nil is reserved for "no information".
		state.flows.CloseRemoved(tags)
	}
}
