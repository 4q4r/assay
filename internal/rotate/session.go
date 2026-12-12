package rotate

import (
	"sync"
	"sync/atomic"
)

// sessionRegistry tracks the live client sessions of one Server so the control
// surface can count them without touching a session (§12.2). Registration
// happens once per client connection in ServeHTTP; the handler never contacts
// a registered session, it only bumps the process-wide rotation epoch and every
// session notices at its next boundary.
type sessionRegistry struct {
	engine  *Engine
	mu      sync.Mutex
	handles map[*sessionHandle]struct{}
}

// sessionHandle is one registered client session. seenEpoch is the rotation
// epoch the session has already applied; opaque is one-way for the lifetime of
// the connection (set before an opaque CONNECT, 101 Upgrade, or MITM 101 relay
// starts).
type sessionHandle struct {
	registry *sessionRegistry
	seen     atomic.Uint64
	opaque   atomic.Bool
}

// newSessionRegistry owns the registry for one Server.
func newSessionRegistry(engine *Engine) *sessionRegistry {
	return &sessionRegistry{
		engine:  engine,
		handles: make(map[*sessionHandle]struct{}),
	}
}

// register adds one live session. seenEpoch is seeded with the current rotation
// epoch, so a session created after a rotate call does not re-point on its
// first request (§12.2). A bump that lands between the epoch read and the map
// insert leaves seenEpoch one behind: the session's first boundary then claims
// that bump while it still owns no slot, so it consumes the bump and rotates
// nothing. The race is therefore benign and the ordering is left as is.
func (r *sessionRegistry) register() *sessionHandle {
	handle := &sessionHandle{registry: r}
	if r.engine != nil {
		handle.seen.Store(r.engine.RotationEpoch())
	}
	r.mu.Lock()
	r.handles[handle] = struct{}{}
	r.mu.Unlock()
	return handle
}

// unregister removes one session; the caller defers it exactly once from the
// session entry point.
func (r *sessionRegistry) unregister(handle *sessionHandle) {
	if handle == nil {
		return
	}
	r.mu.Lock()
	delete(r.handles, handle)
	r.mu.Unlock()
}

// markOpaque marks the session opaque for the rest of its lifetime. There is
// deliberately no reset: every opaque path (CONNECT, plain 101, MITM 101) runs
// until the connection closes.
func (h *sessionHandle) markOpaque() { h.opaque.Store(true) }

// isOpaque reports whether the session runs an opaque tunnel.
func (h *sessionHandle) isOpaque() bool { return h.opaque.Load() }

// epochStale reports whether a rotate happened since the session last applied
// one, and claims that bump: exactly one boundary observes true per bump even
// when several h2 streams check concurrently.
func (h *sessionHandle) epochStale() bool {
	if h.registry == nil || h.registry.engine == nil {
		return false
	}
	for {
		seen := h.seen.Load()
		current := h.registry.engine.RotationEpoch()
		if current == seen {
			return false
		}
		if h.seen.CompareAndSwap(seen, current) {
			return true
		}
	}
}

// Counts returns the current session numbers under the registry mutex: active
// counts every registered session, opaque those marked opaque.
//
//nolint:nonamedreturns // the brief's pinned (active, opaque) signature names the pair at the call site.
func (r *sessionRegistry) Counts() (active, opaque int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for handle := range r.handles {
		active++
		if handle.isOpaque() {
			opaque++
		}
	}
	return active, opaque
}
