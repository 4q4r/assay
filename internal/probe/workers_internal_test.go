package probe

import (
	"context"
	"fmt"
	"net"
	"runtime"
	"sync"
	"syscall"
	"testing"
	"time"
)

// TestDialVerdictsGoroutinesBounded pins the P2-3 fix: the pre-filter pool
// keeps goroutine count O(workers), not O(endpoints). With 200 endpoints and
// 4 workers the old goroutine-per-endpoint fan-out leaves ~200 goroutines
// parked on its semaphore; the fixed pool keeps exactly the 4 dialing
// workers (plus the caller) alive.
func TestDialVerdictsGoroutinesBounded(t *testing.T) {
	const (
		workers   = 4
		endpoints = 200
	)

	eps := make([]string, endpoints)
	for i := range eps {
		eps[i] = fmt.Sprintf("127.0.0.1:%d", 19500+i) // never resolved: the dial seam answers
	}

	started := make(chan struct{}, len(eps))
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unblock)

	base := runtime.NumGoroutine()
	done := make(chan map[string]dialOutcome, 1)
	go func() {
		done <- dialVerdicts(context.Background(), func(context.Context, string, string) (net.Conn, error) {
			started <- struct{}{}
			<-release
			return nil, syscall.ECONNREFUSED
		}, eps, time.Second, workers, time.Now)
	}()

	for range workers {
		<-started
	}
	delta := runtime.NumGoroutine() - base
	unblock()

	verdicts := <-done
	if delta > workers+2 {
		t.Fatalf("dialVerdicts fan-out is not bounded by the worker count: %d goroutines with %d workers over %d endpoints", delta, workers, endpoints)
	}
	if len(verdicts) != endpoints {
		t.Fatalf("verdicts = %d entries, want %d (every endpoint must keep its slot)", len(verdicts), endpoints)
	}
	for ep, v := range verdicts {
		if !v.checked || v.reason != dialClassRefused {
			t.Fatalf("endpoint %s: outcome %+v, want a checked refused verdict", ep, v)
		}
	}
}
