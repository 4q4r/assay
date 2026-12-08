package checker

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptrace"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

var errTraceRaceRoundTrip = errors.New("trace race round trip")

const (
	traceRaceWorkers = 256
)

type traceRaceRoundTripper struct {
	ready     chan struct{}
	start     chan struct{}
	stop      atomic.Bool
	fired     atomic.Uint64
	firedCh   chan struct{}
	firedOnce sync.Once
	workers   sync.WaitGroup
}

func (r *traceRaceRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	trace := httptrace.ContextClientTrace(req.Context())
	for range traceRaceWorkers {
		r.workers.Go(func() {
			r.ready <- struct{}{}
			<-r.start
			for !r.stop.Load() {
				trace.GotFirstResponseByte()
				r.fired.Add(1)
				r.firedOnce.Do(func() { close(r.firedCh) })
				runtime.Gosched()
			}
		})
	}
	for range traceRaceWorkers {
		<-r.ready
	}
	close(r.start)
	for range 100 {
		runtime.Gosched()
	}
	return nil, errTraceRaceRoundTrip
}

func (r *traceRaceRoundTripper) stopAndWait() {
	r.stop.Store(true)
	r.workers.Wait()
}

func TestGetCanceledResponseDoesNotRaceTraceCallbacks(t *testing.T) {
	roundTripper := &traceRaceRoundTripper{
		ready:   make(chan struct{}, traceRaceWorkers),
		start:   make(chan struct{}),
		firedCh: make(chan struct{}),
	}
	t.Cleanup(roundTripper.stopAndWait)
	tc := &TunnelClient{
		httpClient: &http.Client{Transport: roundTripper},
	}

	_, err := tc.Get(context.Background(), "http://trace-race.invalid/")
	<-roundTripper.firedCh
	roundTripper.stopAndWait()

	require.ErrorIs(t, err, errTraceRaceRoundTrip)
	require.Positive(t, roundTripper.fired.Load(), "trace callbacks did not run")
}
