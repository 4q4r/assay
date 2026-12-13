package rotate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"

	"assay/internal/quic"
)

// nodeRemovedReason closes a flow whose pinned node disappeared from the live
// wave/stream snapshot (design §15.8.4).
const nodeRemovedReason = "node_removed"

// flowSet is the rotation-side CONNECT-UDP flow registry (design §15.8.4): it
// is the only owner of the client-flow ceiling, the slot lifecycle, and the
// close fan-outs for rotate/shutdown/node removal. The engine stays the only
// slot owner; the set never acquires a slot by itself.
type flowSet struct {
	engine *Engine
	max    int
	logs   io.Writer

	mu         sync.Mutex
	logMu      sync.Mutex
	flows      map[*flow]struct{}
	active     int    // established flows + pending reservations
	generation uint64 // bumped by every close sweep to fence pending establishments
}

// flow is one live CONNECT-UDP flow: one slot, one target, one close reason.
type flow struct {
	set    *flowSet
	slot   *Slot
	target string

	done   chan struct{}
	once   sync.Once
	reason atomic.Value
}

// newFlowSet builds the flow registry. max is the validated [rotate.quic]
// max_flows ceiling, which config validation keeps at 1 ≤ max_flows ≤ slots.
func newFlowSet(engine *Engine, maxFlows int, logs io.Writer) *flowSet {
	return &flowSet{
		engine: engine,
		max:    maxFlows,
		logs:   logs,
		flows:  make(map[*flow]struct{}),
	}
}

// FlowRegistry is the CONNECT-UDP flow surface the daemon's supervisor owns:
// the QUIC listener's flow starter plus the rotate/shutdown/node-removal
// fan-outs (design §15.8.4). CloseRemoved distinguishes nil ("no information")
// from an empty non-nil set ("nothing is live"): the concrete registry stays
// package-private so the engine remains the only slot owner; the daemon holds
// the narrow surface.
type FlowRegistry interface {
	quic.FlowStarter
	Count() int
	CloseAll(reason string)
	CloseRemoved(liveTags []string)
}

// NewFlowRegistry builds the rotation-side flow registry the QUIC listener and
// the daemon's pipeline hooks share. maxFlows is the validated
// [rotate.quic].max_flows ceiling.
//
//nolint:ireturn // the daemon consumes the narrow surface; the registry stays package-private.
func NewFlowRegistry(engine *Engine, maxFlows int, logs io.Writer) FlowRegistry {
	return newFlowSet(engine, maxFlows, logs)
}

// StartFlow reserves one capacity unit, acquires exactly one rotation slot and
// registers the flow. A pending reservation counts against max_flows, so a
// second request is refused immediately while the first is still establishing
// instead of waiting for a slot that must never be taken.
//
//nolint:ireturn // FlowStarter is the quic listener's seam
func (f *flowSet) StartFlow(ctx context.Context, target string) (quic.Flow, error) {
	generation, err := f.reserve()
	if err != nil {
		return nil, err
	}
	slot, err := f.engine.Acquire(ctx, "udp:"+target)
	if err != nil {
		f.releaseReservation()
		if errors.Is(err, ErrExhausted) || errors.Is(err, ErrPoolEmpty) {
			return nil, fmt.Errorf("%w: %w", quic.ErrCapacity, err)
		}
		return nil, err
	}
	live := &flow{
		set:    f,
		slot:   slot,
		target: target,
		done:   make(chan struct{}),
	}
	f.engine.counters.FlowsOpen.Add(1)
	if err := f.establish(live, generation); err != nil {
		f.engine.counters.FlowsOpen.Add(-1)
		return nil, err
	}
	f.engine.counters.FlowsTotal.Add(1)
	f.logf("event=quic_flow_open slot=%d target=%s", slot.Index, target)
	return live, nil
}

// Count reports the number of established flows; a pending reservation is not
// a flow.
func (f *flowSet) Count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.flows)
}

// CloseAll closes every live flow with the given reason (rotate, shutdown). It
// snapshots under the lock and closes outside it because Flow.Close reaches
// the engine.
func (f *flowSet) CloseAll(reason string) {
	f.closeMatching(reason, nil)
}

// CloseRemoved closes the flows pinned to a node that is absent from liveTags
// (design §15.8.4, node-removal row). A nil liveTags list means "no
// information": nothing is closed. A non-nil EMPTY list means "nothing is
// live" — a stream apply that drained the pool passes exactly that — and every
// flow is closed with reason=node_removed. The caller owns the live set; it
// must pass nil, never an empty slice, when it does not know.
func (f *flowSet) CloseRemoved(liveTags []string) {
	if liveTags == nil {
		return
	}
	live := make(map[string]struct{}, len(liveTags))
	for _, tag := range liveTags {
		live[tag] = struct{}{}
	}
	f.closeMatching(nodeRemovedReason, func(candidate *flow) bool {
		_, ok := live[candidate.slot.OutboundTag]
		return !ok
	})
}

// closeMatching closes the flows selected by keep; nil keep selects all. The
// generation bump fences every establishment racing this sweep: a flow that
// was still acquiring its slot when the registry was snapshotted must not
// register afterwards and escape the fan-out.
func (f *flowSet) closeMatching(reason string, closeIf func(*flow) bool) {
	f.mu.Lock()
	f.generation++
	selected := make([]*flow, 0, len(f.flows))
	for candidate := range f.flows {
		if closeIf == nil || closeIf(candidate) {
			selected = append(selected, candidate)
		}
	}
	f.mu.Unlock()
	for _, candidate := range selected {
		candidate.Close(reason)
	}
}

// reserve takes one capacity unit before the slot acquisition starts and
// samples the close-sweep generation, so an establishment racing a sweep is
// detected instead of escaping it.
func (f *flowSet) reserve() (uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.active >= f.max {
		return 0, quic.ErrCapacity
	}
	f.active++
	return f.generation, nil
}

// releaseReservation returns a unit whose acquisition failed.
func (f *flowSet) releaseReservation() {
	f.mu.Lock()
	f.active--
	f.mu.Unlock()
}

// establish converts a pending reservation into a registered flow. A close
// sweep that ran since the reservation may have snapshotted the registry
// before this flow was visible; registering it now would let it outlive the
// rotate/shutdown/node-removal fan-out. The reservation and the acquired slot
// are released exactly once and the client is refused with quic.ErrCapacity.
func (f *flowSet) establish(live *flow, generation uint64) error {
	f.mu.Lock()
	if f.generation != generation {
		f.active--
		f.mu.Unlock()
		f.engine.Release(live.slot)
		return fmt.Errorf("%w: flow establishment raced a close sweep", quic.ErrCapacity)
	}
	f.flows[live] = struct{}{}
	f.mu.Unlock()
	return nil
}

// remove deregisters a closed flow and returns its capacity unit.
func (f *flowSet) remove(live *flow) {
	f.mu.Lock()
	delete(f.flows, live)
	f.active--
	f.mu.Unlock()
}

// logf serialises the flow lifecycle lines.
func (f *flowSet) logf(format string, args ...any) {
	if f.logs == nil {
		return
	}
	f.logMu.Lock()
	defer f.logMu.Unlock()
	_, _ = fmt.Fprintf(f.logs, format+"\n", args...)
}

// SlotIndex reports the flow's slot index.
func (c *flow) SlotIndex() int { return c.slot.Index }

// SlotUser reports the derived rot-<i> inbound identity.
func (c *flow) SlotUser() string { return c.slot.User }

// SlotPassword reports the derived slot password. It is handed verbatim to the
// internal SOCKS5 association and never logged.
func (c *flow) SlotPassword() string { return c.slot.Pass }

// Done is closed when the flow closes.
func (c *flow) Done() <-chan struct{} { return c.done }

// CloseReason reports the first close reason, or "" while the flow is live.
func (c *flow) CloseReason() string {
	reason, _ := c.reason.Load().(string)
	return reason
}

// Close releases the slot exactly once and signals Done. The first reason
// wins: a rotate/shutdown fan-out is never overwritten by the handler.
func (c *flow) Close(reason string) {
	c.once.Do(func() {
		c.reason.Store(reason)
		c.set.remove(c)
		c.set.engine.Release(c.slot)
		c.set.engine.counters.FlowsOpen.Add(-1)
		close(c.done)
		c.set.logf("event=quic_flow_close slot=%d reason=%s", c.slot.Index, reason)
	})
}
