package checker

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"
)

// loopbackIPv4 is reused across bind-tests so take avoids per-port string
// formatting, IP parsing, and resolver lookups.
var loopbackIPv4 = net.IPv4(127, 0, 0, 1)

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
	next     int // rotating scan cursor inside [min, max]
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
		min: minPort, max: maxPort, next: minPort,
		reserved: make(map[int]time.Time),
		changed:  make(chan struct{}),
	}
}

// setBand re-points the ledger; ports already reserved stay reserved until
// their instances release them.
func (a *portAllocator) setBand(minPort, maxPort int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.min, a.max, a.next = minPort, maxPort, minPort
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
	ports    []int
	free     int
	held     int
	oldest   time.Duration
	changed  <-chan struct{}
	shortage bool // true when fewer than n ports were available right now
	err      error
}

// heldInBandLocked counts reserved ports inside [a.min, a.max] and finds the
// oldest holder's reservation timestamp. Called ONLY on the shortage slow
// path so the common fast path never iterates the map.
func (a *portAllocator) heldInBandLocked() (int, time.Time) {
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
	return held, oldestAt
}

// take is ONE scan attempt under the mutex: it bind-tests the band's
// unreserved ports from the rotating cursor and takes up to n of them. On the
// common fast path it allocates only the returned port slice — no map
// iteration, no string/resolver formatting, no error formatting.
func (a *portAllocator) take(n int) takeResult {
	a.mu.Lock()
	defer a.mu.Unlock()
	changed := a.changed
	size := a.max - a.min + 1
	if n > size {
		held, _ := a.heldInBandLocked()
		return takeResult{
			held: held, changed: changed, shortage: true,
			err: fmt.Errorf(
				"%w: a batch of %d nodes needs %d ports but the band [%d,%d] has %d — "+
					"lower [probe].batch_size or widen [probe].instance_port_band",
				ErrPortBandExhausted, n, n, a.min, a.max, size),
		}
	}
	// Fast contention reject: if the band has fewer than n unreserved slots
	// right now AND in-process holders already hold at least n ports inside
	// the band, waiting is guaranteed to be transient (free+held >= held >= n)
	// and scanning or bind-testing sockets under the mutex would only stall
	// the release path.
	if size-len(a.reserved) < n {
		held, oldestAt := a.heldInBandLocked()
		if size-held < n && held >= n {
			return takeResult{
				free: 0, held: held, oldest: time.Since(oldestAt),
				changed: changed, shortage: true,
			}
		}
	}
	taken := make([]int, 0, n)
	addr := net.TCPAddr{IP: loopbackIPv4}
	p := a.next
	if p < a.min || p > a.max {
		p = a.min
	}
	for range size {
		if len(taken) == n {
			break
		}
		if _, isReserved := a.reserved[p]; !isReserved {
			addr.Port = p
			ln, lerr := net.ListenTCP("tcp4", &addr)
			if lerr == nil {
				_ = ln.Close()
				taken = append(taken, p)
			}
		}
		p++
		if p > a.max {
			p = a.min
		}
	}
	a.next = p
	now := time.Now()
	if len(taken) == n {
		for _, port := range taken {
			a.reserved[port] = now
		}
		return takeResult{ports: taken, changed: changed}
	}
	// Slow path: fewer than n bindable unreserved ports right now.
	return a.shortageLocked(n, size, len(taken), now, changed)
}

func (a *portAllocator) shortageLocked(
	n, size, free int, now time.Time, changed <-chan struct{},
) takeResult {
	held, oldestAt := a.heldInBandLocked()
	if free+held >= n {
		// Transient contention: reserve will wait on changed, so skip
		// formatting an error message that would be discarded immediately.
		return takeResult{
			free: free, held: held, oldest: now.Sub(oldestAt),
			changed: changed, shortage: true,
		}
	}
	if oldestAt.IsZero() {
		return takeResult{
			free: free, held: held, changed: changed, shortage: true,
			err: fmt.Errorf(
				"%w: a batch of %d nodes needs %d ports but only %d are bindable and free and no temp "+
					"instance of this process holds one (band [%d,%d], %d ports) — the rest is held by other "+
					"processes; free them, widen or repoint [probe].instance_port_band, or lower [probe].batch_size",
				ErrPortBandExhausted, n, n, free, a.min, a.max, size),
		}
	}
	return takeResult{
		free: free, held: held, oldest: now.Sub(oldestAt), changed: changed, shortage: true,
		err: fmt.Errorf(
			"%w: a batch of %d nodes needs %d ports; %d are bindable and free and %d are held by live temp "+
				"instances of this process (band [%d,%d]) — the rest is held by other processes; free them, "+
				"widen or repoint [probe].instance_port_band, or lower [probe].batch_size",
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
	var (
		timer     *time.Timer // allocated lazily on the first wait only
		waitStart time.Time
		waited    bool
	)
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		if ctx.Err() != nil {
			// The caller is gone: no point scanning or waiting.
			return nil, waitedFor(waited, waitStart), fmt.Errorf(
				"checker: waiting for %d instance ports: %w", n, ctx.Err())
		}
		res := a.take(n)
		if !res.shortage {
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
			timer = time.NewTimer(portWaitBound)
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
