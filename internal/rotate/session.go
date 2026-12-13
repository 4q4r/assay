package rotate

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
)

// sessionRegistry tracks the live client sessions of one Server so the control
// surface can count them without touching a session (§12.2) and the shutdown
// path can join them (§12.1 step 3). Registration happens in the ACCEPT loop
// before the session goroutine starts, so a Drain that begins after the accept
// loop has returned can never miss a just-accepted connection; the handler
// never contacts a registered session, it only bumps the process-wide rotation
// epoch and every session notices at its next boundary.
type sessionRegistry struct {
	engine  *Engine
	mu      sync.Mutex
	handles map[*sessionHandle]struct{}
	// empty is signalled when the last session unregisters. Buffered so a
	// single send wakes one drain without blocking the session goroutine.
	empty chan struct{}
}

// sessionHandle is one registered client session. seenEpoch is the rotation
// epoch the session has already applied; opaque is one-way for the lifetime of
// the connection (set before an opaque CONNECT, 101 Upgrade, or MITM 101 relay
// starts). conn is the client connection the drain closes when the stop bound
// expires; a registry-only registration may pass nil.
type sessionHandle struct {
	registry *sessionRegistry
	conn     net.Conn
	seen     atomic.Uint64
	opaque   atomic.Bool
}

// newSessionRegistry owns the registry for one Server.
func newSessionRegistry(engine *Engine) *sessionRegistry {
	return &sessionRegistry{
		engine:  engine,
		handles: make(map[*sessionHandle]struct{}),
		empty:   make(chan struct{}, 1),
	}
}

// register adds one live session bound to conn. seenEpoch is seeded with the
// current rotation epoch, so a session created after a rotate call does not
// re-point on its first request (§12.2). A bump that lands between the epoch
// read and the map insert leaves seenEpoch one behind: the session's first
// boundary then claims that bump while it still owns no slot, so it consumes
// the bump and rotates nothing. The race is therefore benign and the ordering
// is left as is.
func (r *sessionRegistry) register(conn net.Conn) *sessionHandle {
	handle := &sessionHandle{registry: r, conn: conn}
	if r.engine != nil {
		handle.seen.Store(r.engine.RotationEpoch())
	}
	r.mu.Lock()
	r.handles[handle] = struct{}{}
	r.mu.Unlock()
	return handle
}

// unregister removes one session; the caller defers it exactly once from the
// session entry point. The final removal wakes a waiting Drain.
func (r *sessionRegistry) unregister(handle *sessionHandle) {
	if handle == nil {
		return
	}
	r.mu.Lock()
	delete(r.handles, handle)
	empty := len(r.handles) == 0
	r.mu.Unlock()
	if empty {
		select {
		case r.empty <- struct{}{}:
		default:
		}
	}
}

// drain waits until every registered session has finished. It is safe only
// after the accept loop returned AND no ServeHTTP caller can register: Serve is
// not the registry's sole producer (ServeHTTP feeds it too), so the
// precondition binds both entry points — an embedder that registers a session
// concurrently must never call Drain. The supervisor enforces the Serve half by
// closing the listener and awaiting Serve first. When ctx expires, drain closes
// the connections of the sessions still registered — a handler blocked on a
// read unblocks — and reports the expiry; the supervisor treats that as the
// bounded stop and proceeds.
func (r *sessionRegistry) drain(ctx context.Context) error {
	for {
		r.mu.Lock()
		active := len(r.handles)
		r.mu.Unlock()
		if active == 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			r.abort()
			return ctx.Err()
		case <-r.empty:
		}
	}
}

// abort closes the connections of the sessions still registered. The handles
// stay registered until their goroutines observe the close and unregister, so
// the caller must not assume the registry is empty when abort returns.
func (r *sessionRegistry) abort() {
	r.mu.Lock()
	conns := make([]net.Conn, 0, len(r.handles))
	for handle := range r.handles {
		if handle.conn != nil {
			conns = append(conns, handle.conn)
		}
	}
	r.mu.Unlock()
	for _, conn := range conns {
		_ = conn.Close()
	}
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
