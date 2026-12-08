package checker

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestGetCanceledResponseDoesNotRaceTraceCallbacks(t *testing.T) {
	const (
		requestsPerRound = 64
		rounds           = 6
	)
	totalRequests := requestsPerRound * rounds
	rootCtx, rootCancel := context.WithCancel(t.Context())
	defer rootCancel()
	ctxs := make([]context.Context, totalRequests)
	cancels := make([]context.CancelFunc, totalRequests)
	for id := range totalRequests {
		// Each request must be canceled independently after its response headers arrive.
		//nolint:fatcontext // Independent cancellation makes each trace race reproducible.
		ctxs[id], cancels[id] = context.WithCancel(rootCtx)
	}
	var served atomic.Int32
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/"))
		if err != nil {
			http.Error(w, "invalid request id", http.StatusBadRequest)
			return
		}
		served.Add(1)
		w.Header().Set("Content-Length", "2")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		cancels[id]()
		_, _ = w.Write([]byte("ok"))
	}))
	defer site.Close()

	socks := newSocksServerForward(t, site.Listener.Addr().String())
	tc := NewTunnelClient(socks.addr(), 2*time.Second)

	for round := range rounds {
		firstID := round * requestsPerRound
		start := make(chan struct{})
		results := make(chan error, requestsPerRound)
		var wg sync.WaitGroup
		for request := range requestsPerRound {
			id := firstID + request
			wg.Go(func() {
				<-start
				_, err := tc.Get(ctxs[id], fmt.Sprintf("%s/%d", site.URL, id))
				results <- err
			})
		}
		close(start)
		wg.Wait()
		close(results)

		for request := range requestsPerRound {
			id := firstID + request
			require.ErrorIs(t, ctxs[id].Err(), context.Canceled, "round %d request %d was not canceled", round, id)
		}
		for err := range results {
			require.True(t, err == nil || errors.Is(err, context.Canceled), "unexpected request error: %v", err)
		}
	}
	require.Equal(t, int32(totalRequests), served.Load())
}
