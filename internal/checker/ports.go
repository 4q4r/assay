package checker

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"
)

// Port reservation ledger for the temporary instances (owner ruling
// 2026-11-30, item 3: ports are allocated for the real batch size).
//
// Before this ledger a batch took its ports by bind-testing and closing
// them one by one, first come first served, and gave up the moment no port
// bind-tested free. A 1000-outbound batch could never fit the 500-port
// band, and with twenty batches racing for it nineteen failed at once and
// fell down the halving ladder while one held every port.
//
// The ledger makes the handout exact: a reservation is taken under one
// mutex after a bind test (a port held by ANOTHER process is never handed
// out), it is owned until the instance releases it, and a request that
// cannot be satisfied waits for the in-process holders — their ports are
// always released when their instance closes — instead of failing. It
// fails fast only when waiting cannot help: the request is larger than the
// whole band, or the free plus the in-process ports are fewer than the
// request (the rest is held by other processes). A safety-net bound turns
// a holder that never releases into a loud error instead of a hung worker.

// portWaitBound is the safety net for a reservation that waits: longer
// than any legitimate holder (boot bound 10 s + the per-node classification
// ceiling 20 min + probe time), so it only fires on a leak. A var, not a
// const: the test seam (the instanceReapBound precedent).
var portWaitBound = 30 * time.Minute

// PortWaitStats is the allocator's cumulative accounting of reservations
// that had to wait for in-process releases.
type PortWaitStats struct {
	Waits   int           // reservations that waited at least once
	Waited  time.Duration // total time spent waiting
	Longest time.Duration // the longest single wait
}

// portAllocator is the per-band ledger. One instance is process-wide
// (instancePorts); tests build private ones over sub-ranges of the test
// band.
type portAllocator struct {
	mu       sync.Mutex
	min, max int
	// reserved maps every port held by a live temp instance to the time it
	// was taken (the leak diagnostic names the oldest holder).
	reserved map[int]time.Time
	// changed is closed and replaced on every release and band change: the
	// broadcast every waiter selects on.
	changed chan struct{}
	stats   PortWaitStats
}

func newPortAllocator(minPort, maxPort int) *portAllocator {
	return &portAllocator{
		min: minPort, max: maxPort,
		reserved: make(map[int]time.Time),
		changed:  make(chan struct{}),
	}
}

// setBand re-points the ledger; ports already reserved stay reserved until
// their instances release them.
func (a *portAllocator) setBand(minPort, maxPort int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.min, a.max = minPort, maxPort
	a.broadcastLocked()
}

func (a *portAllocator) size() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.max - a.min + 1
}

func (a *portAllocator) held() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.reserved)
}

func (a *portAllocator) snapshot() PortWaitStats {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.stats
}

func (a *portAllocator) broadcastLocked() {
	close(a.changed)
	a.changed = make(chan struct{})
}

// release gives the ports back and wakes every waiter.
func (a *portAllocator) release(ports []int) {
	if len(ports) == 0 {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, p := range ports {
		delete(a.reserved, p)
	}
	a.broadcastLocked()
}

type takeResult struct {
	ports   []int
	free    int
	held    int
	oldest  time.Duration
	changed <-chan struct{}
	err     error
}

// take is ONE scan attempt under the mutex: it bind-tests the band's
// unreserved ports in order and takes up to n of them. It returns the
// taken ports (exactly n on success), the number of bindable free ports it
// saw when it could not (a full scan in that case), the ports held by
// other instances, the oldest holder's age, and the channel to wait on.
func (a *portAllocator) take(ctx context.Context, n int) takeResult {
	a.mu.Lock()
	defer a.mu.Unlock()
	changed := a.changed
	held := 0
	var oldestAt time.Time
	for p, at := range a.reserved {
		if p >= a.min && p <= a.max {
			held++
			if oldestAt.IsZero() || at.Before(oldestAt) {
				oldestAt = at
			}
		}
	}
	if size := a.max - a.min + 1; n > size {
		return takeResult{
			held: held, changed: changed,
			err: fmt.Errorf(
				"%w: a batch of %d nodes needs %d ports but the band [%d,%d] has %d — "+
					"lower [probe].batch_size or widen [probe].instance_port_band",
				ErrPortBandExhausted, n, n, a.min, a.max, size),
		}
	}
	var lc net.ListenConfig
	taken := make([]int, 0, n)
	now := time.Now()
	for p := a.min; p <= a.max && len(taken) < n; p++ {
		if _, isReserved := a.reserved[p]; isReserved {
			continue
		}
		ln, lerr := lc.Listen(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(p)))
		if lerr != nil {
			continue // held by another process (or not bindable): never handed out
		}
		_ = ln.Close()
		taken = append(taken, p)
	}
	if len(taken) == n {
		for _, p := range taken {
			a.reserved[p] = now
		}
		return takeResult{ports: taken, held: held, changed: changed}
	}
	free := len(taken)
	if oldestAt.IsZero() {
		return takeResult{
			free: free, held: held, changed: changed,
			err: fmt.Errorf(
				"%w: a batch of %d nodes needs %d ports but only %d are bindable and free and no temp "+
					"instance of this process holds one (band [%d,%d], %d ports) — the rest is held by other "+
					"processes; free them, widen or repoint [probe].instance_port_band, or lower [probe].batch_size",
				ErrPortBandExhausted, n, n, free, a.min, a.max, a.max-a.min+1),
		}
	}
	return takeResult{
		free: free, held: held, oldest: now.Sub(oldestAt), changed: changed,
		err: fmt.Errorf(
			"%w: a batch of %d nodes needs %d ports; %d are bindable and free and %d are held by live temp "+
				"instances of this process (band [%d,%d]) — the holders release their ports when they close, "+
				"so a batch that lacks ports WAITS; to stop the contention for good, widen or repoint "+
				"[probe].instance_port_band",
			ErrPortBandExhausted, n, n, free, held, a.min, a.max),
	}
}

// reserve takes n distinct bindable ports, all or nothing. It returns the
// ports, how long it waited for in-process releases, and an error wrapping
// ErrPortBandExhausted when the request can never be satisfied or the wait
// bound expired (the message says which), or the context's error when the
// context ended first. Every caller owns exactly one release per successful
// reserve.
func (a *portAllocator) reserve(ctx context.Context, n int) ([]int, time.Duration, error) {
	if n <= 0 {
		return nil, 0, fmt.Errorf("checker: a temp instance needs at least one port (asked for %d)", n)
	}
	timer := time.NewTimer(portWaitBound)
	defer timer.Stop()
	var waitStart time.Time // set when the first wait begins
	waited := false
	for {
		if ctx.Err() != nil {
			// The caller is gone: no point scanning or waiting.
			return nil, waitedFor(waited, waitStart), fmt.Errorf(
				"checker: waiting for %d instance ports: %w", n, ctx.Err())
		}
		res := a.take(ctx, n)
		if res.err == nil {
			wait := waitedFor(waited, waitStart)
			a.recordWait(waited, wait)
			return res.ports, wait, nil
		}
		if ctx.Err() != nil {
			return nil, waitedFor(waited, waitStart), fmt.Errorf(
				"checker: waiting for %d instance ports (need %d, %d free, %d held): %w",
				n, n, res.free, res.held, ctx.Err())
		}
		if res.free+res.held < n {
			// Permanent: nothing in this process can free enough ports.
			return nil, waitedFor(waited, waitStart), res.err
		}
		if !waited {
			waited = true
			waitStart = time.Now()
			a.mu.Lock()
			a.stats.Waits++
			a.mu.Unlock()
		}
		select {
		case <-res.changed:
		case <-ctx.Done():
			return nil, waitedFor(waited, waitStart), fmt.Errorf(
				"checker: waiting for %d instance ports (need %d, %d free, %d held): %w",
				n, n, res.free, res.held, ctx.Err())
		case <-timer.C:
			return nil, waitedFor(waited, waitStart), fmt.Errorf(
				"%w: gave up after %s waiting for %d ports (need %d, %d free, %d held by live temp "+
					"instances of this process, the oldest reservation is %s old — a holder that never "+
					"releases is a leak); widen or repoint [probe].instance_port_band",
				ErrPortBandExhausted, portWaitBound, n, n, res.free, res.held, res.oldest.Round(time.Second))
		}
	}
}

// waitedFor is the time a request spent waiting (zero when it never did).
func waitedFor(waited bool, waitStart time.Time) time.Duration {
	if !waited {
		return 0
	}
	return time.Since(waitStart)
}

func (a *portAllocator) recordWait(waited bool, wait time.Duration) {
	if !waited {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.stats.Waited += wait
	if wait > a.stats.Longest {
		a.stats.Longest = wait
	}
}

// PortBandSize is the number of ports in the configured instance band.
func PortBandSize() int { return instancePorts.size() }

// ReservedInstancePorts is the number of band ports currently held by the
// live temp instances of this process (diagnostics and tests).
func ReservedInstancePorts() int { return instancePorts.held() }

// PortWaitSnapshot is the allocator's cumulative wait accounting since
// process start; a wave reports the difference between two snapshots.
func PortWaitSnapshot() PortWaitStats { return instancePorts.snapshot() }
