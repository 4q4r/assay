package rotate

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"
)

// sessionRegistry tracks live client sessions for status and bounded drain.
type sessionRegistry struct {
	mu      sync.Mutex
	handles map[*sessionHandle]struct{}
	empty   chan struct{}
}

type sessionHandle struct {
	registry *sessionRegistry
	conn     net.Conn
}

func newSessionRegistry() *sessionRegistry {
	return &sessionRegistry{handles: make(map[*sessionHandle]struct{}), empty: make(chan struct{}, 1)}
}

func (r *sessionRegistry) register(conn net.Conn) *sessionHandle {
	handle := &sessionHandle{registry: r, conn: conn}
	r.mu.Lock()
	r.handles[handle] = struct{}{}
	r.mu.Unlock()
	return handle
}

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
			// After abort, handlers should unwind promptly because every
			// registered connection was closed. Wait for them so a cleanup
			// never returns while a session can still touch process-wide
			// state (the upstream reader free list).
			wait := time.NewTimer(5 * time.Second)
			defer wait.Stop()
			for {
				r.mu.Lock()
				active = len(r.handles)
				r.mu.Unlock()
				if active == 0 {
					return ctx.Err()
				}
				select {
				case <-r.empty:
				case <-wait.C:
					r.mu.Lock()
					remaining := len(r.handles)
					r.mu.Unlock()
					return fmt.Errorf("rotate: drain: %d session(s) still active after abort: %w", remaining, ctx.Err())
				}
			}
		case <-r.empty:
		}
	}
}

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

// Counts returns active sessions.
func (r *sessionRegistry) Counts() (int, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.handles), 0
}
