package probe

// Streaming-activation settle seam (design §1): every REAL per-node verdict
// is announced at the moment it is final. Failed verdicts fire immediately in
// the worker; alive verdicts fire only after that node's own classifier call;
// pre-filter exclusions fire right after the pre-filter; skips, carry-overs
// and unprobed slots never fire. Nil Settle keeps the engine byte-identical.

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"assay/internal/model"
	"assay/internal/store"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// settleFixedNow is the wave clock every settle record must carry.
var settleFixedNow = time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC)

type settleBatch struct {
	addrs  []string
	closed atomic.Bool
}

func (b *settleBatch) Addr() string    { return b.addrs[0] }
func (b *settleBatch) Addrs() []string { return b.addrs }
func (b *settleBatch) Close() error    { b.closed.Store(true); return nil }

func settleBatchFactory(b *settleBatch) BatchFactory {
	return func(context.Context, []*model.Node) (BatchSocksInstance, error) { return b, nil }
}

type settleRecorder struct {
	mu     sync.Mutex
	nodes  []*model.Node
	events []store.ProbeResult
}

func (r *settleRecorder) fn(node *model.Node, res store.ProbeResult) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nodes = append(r.nodes, node)
	r.events = append(r.events, res)
}

func (r *settleRecorder) snapshot() ([]*model.Node, []store.ProbeResult) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*model.Node(nil), r.nodes...), append([]store.ProbeResult(nil), r.events...)
}

// TestSettleFailedNodeImmediate pins owner point 2 at the earliest instant:
// a failed real verdict reaches the settle hook while a sibling node of the
// SAME batch is still probing.
func TestSettleFailedNodeImmediate(t *testing.T) {
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unblock)

	slowSite := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		<-release
		_, _ = w.Write([]byte("OK — released."))
	}))
	t.Cleanup(slowSite.Close)
	deadSocks := newSocksServer(t, "127.0.0.1:1")
	slowSocks := newSocksServer(t, slowSite.Listener.Addr().String())

	dead := node(t, "settle-dead")
	slow := node(t, "settle-slow")
	batch := &settleBatch{addrs: []string{deadSocks.Addr(), slowSocks.Addr()}}

	events := make(chan store.ProbeResult, 4)
	opts := Options{
		Timeout: 5 * time.Second, Attempts: 1, URL: slowSite.URL,
		ExitProbe: new(false), BatchConcurrency: 2, TCPPrefilter: prefilterOff(),
		Now:    func() time.Time { return settleFixedNow },
		Settle: func(_ *model.Node, r store.ProbeResult) { events <- r },
	}

	done := make(chan error, 1)
	go func() {
		_, err := RunWithBatchFactory(context.Background(), []*model.Node{dead, slow}, nil,
			settleBatchFactory(batch), opts, "")
		done <- err
	}()

	select {
	case r := <-events:
		assert.Equal(t, dead.Key, r.Key, "the failed sibling settles before the slow probe finishes")
		assert.False(t, r.Alive)
		assert.Equal(t, "failed", r.Status)
		assert.Equal(t, settleFixedNow, r.CheckedAt, "hook records share the wave stamp")
	case <-time.After(10 * time.Second):
		t.Fatal("a failed real verdict must settle immediately, not after the batch barrier")
	}

	select {
	case r := <-events:
		t.Fatalf("slow sibling settled before its probe completed: %+v", r)
	default:
	}

	unblock()
	require.NoError(t, <-done)
}

// TestSettleAliveAfterClassification pins the alive ordering: the classifier
// call for that node happens first, the settle event right after it, inside
// the same worker, and the record equals the engine's own outcome record.
func TestSettleAliveAfterClassification(t *testing.T) {
	site := healthySite(t)
	socks := newSocksServer(t, site.Listener.Addr().String())
	n := node(t, "settle-alive")
	batch := &settleBatch{addrs: []string{socks.Addr()}}

	var order []string
	var got store.ProbeResult
	opts := Options{
		Timeout: 5 * time.Second, Attempts: 1, URL: site.URL,
		ExitProbe: new(false), BatchConcurrency: 1, TCPPrefilter: prefilterOff(),
		Now: func() time.Time { return settleFixedNow },
		Classifier: func(context.Context, *model.Node, string, string, float64) {
			order = append(order, "classify")
		},
		Settle: func(_ *model.Node, r store.ProbeResult) {
			order = append(order, "settle")
			got = r
		},
	}

	_, err := RunWithBatchFactory(context.Background(), []*model.Node{n}, nil,
		settleBatchFactory(batch), opts, "")
	require.NoError(t, err)

	assert.Equal(t, []string{"classify", "settle"}, order, "alive settles only after its own classification")
	assert.Equal(t, n.Key, got.Key)
	assert.True(t, got.Alive)
	assert.Equal(t, "passed", got.Status)
	assert.Equal(t, settleFixedNow, got.CheckedAt)
}

// TestSettleSingleNodePath covers the runJob fallback: the same events around
// the single-node instance's classifier call.
func TestSettleSingleNodePath(t *testing.T) {
	site := healthySite(t)
	socks := newSocksServer(t, site.Listener.Addr().String())
	n := node(t, "settle-single")

	var order []string
	opts := Options{
		Timeout: 5 * time.Second, Attempts: 1, URL: site.URL,
		ExitProbe: new(false), TCPPrefilter: prefilterOff(),
		Now: func() time.Time { return settleFixedNow },
		Classifier: func(context.Context, *model.Node, string, string, float64) {
			order = append(order, "classify")
		},
		Settle: func(_ *model.Node, r store.ProbeResult) {
			order = append(order, "settle")
			assert.True(t, r.Alive)
		},
	}

	_, err := Run(context.Background(), []*model.Node{n}, tunnelFactory(socks.Addr()), opts, "")
	require.NoError(t, err)
	assert.Equal(t, []string{"classify", "settle"}, order)
}

// TestSettlePrefilterExclusion pins owner ruling «А»: a failed cheap dial is
// a real failed verdict, emitted for every key as soon as the pre-filter
// completes — before any batching.
func TestSettlePrefilterExclusion(t *testing.T) {
	nodes := []*model.Node{node(t, "settle-prefilter-a"), node(t, "settle-prefilter-b")}
	rec := &settleRecorder{}
	opts := Options{
		Attempts: 1, URL: "http://prefilter.invalid/",
		TCPPrefilterTimeout: 50 * time.Millisecond, TCPPrefilterWorkers: 2,
		dialer: func(context.Context, string, string) (net.Conn, error) {
			return nil, syscall.ECONNREFUSED
		},
		Now:    func() time.Time { return settleFixedNow },
		Settle: rec.fn,
	}

	_, err := Run(context.Background(), nodes, func(context.Context, *model.Node) (SocksInstance, error) {
		t.Fatal("a pre-filter-excluded node must never reach an instance")
		return nil, nil
	}, opts, "")
	require.NoError(t, err)

	gotNodes, events := rec.snapshot()
	require.Len(t, events, 2, "one pre-filter verdict per key, immediately")
	for i, r := range events {
		assert.Equal(t, nodes[i].Key, r.Key)
		assert.False(t, r.Alive)
		assert.Equal(t, "failed", r.Status)
		assert.Equal(t, FailureKindPrefilter, r.FailureKind)
		assert.Equal(t, settleFixedNow, r.CheckedAt)
		assert.Same(t, nodes[i], gotNodes[i])
	}
}

// TestSettleSkipsAndCarryovers pins the silence: fresh/known-alive skips and
// infrastructure carry-overs are not verdicts and emit nothing.
func TestSettleSkipsAndCarryovers(t *testing.T) {
	now := settleFixedNow
	never := func(*model.Node, store.ProbeResult) {
		t.Fatal("a skip or carry-over must never emit a settle event")
	}
	noInstance := func(context.Context, *model.Node) (SocksInstance, error) {
		t.Fatal("a skipped node must never reach an instance")
		return nil, nil
	}

	t.Run("fresh skip", func(t *testing.T) {
		n := node(t, "settle-fresh")
		opts := Options{
			Attempts: 1, URL: "http://skip.invalid/", TCPPrefilter: prefilterOff(),
			SkipFreshWithin: time.Hour, Now: func() time.Time { return now }, Settle: never,
			Latest: map[string]store.ProbeResult{
				n.Key: {Key: n.Key, Alive: true, Status: "passed", CheckedAt: now.Add(-time.Minute)},
			},
		}
		out, err := Run(context.Background(), []*model.Node{n}, noInstance, opts, "")
		require.NoError(t, err)
		assert.Empty(t, out)
	})

	t.Run("known-alive skip", func(t *testing.T) {
		n := node(t, "settle-known")
		opts := Options{
			Attempts: 1, URL: "http://skip.invalid/", TCPPrefilter: prefilterOff(),
			KnownAliveTTL: time.Hour, Now: func() time.Time { return now }, Settle: never,
			KnownAlive: map[string]store.KnownAliveRecord{
				n.Key: {Key: n.Key, LastSeen: now.Add(-time.Minute), LastStatus: "passed"},
			},
		}
		out, err := Run(context.Background(), []*model.Node{n}, noInstance, opts, "")
		require.NoError(t, err)
		assert.Empty(t, out)
	})

	t.Run("carry-over", func(t *testing.T) {
		n := node(t, "settle-carry")
		opts := Options{
			Attempts: 1, URL: "http://carry.invalid/", TCPPrefilter: prefilterOff(),
			Now: func() time.Time { return now }, Settle: never,
		}
		out, err := Run(context.Background(), []*model.Node{n}, bootFailFactory(context.DeadlineExceeded), opts, "")
		require.NoError(t, err)
		assert.Empty(t, out, "unprobed is not failed — no verdict, no settle event")
	})
}

// TestSettleDuplicateKeys pins one event per key of an identical-identity
// twin job, exactly as settleWave writes one record per key.
func TestSettleDuplicateKeys(t *testing.T) {
	site := healthySite(t)
	socks := newSocksServer(t, site.Listener.Addr().String())
	first := node(t, "settle-twin")
	twin := *first
	nodes := []*model.Node{first, &twin}

	rec := &settleRecorder{}
	opts := Options{
		Timeout: 5 * time.Second, Attempts: 1, URL: site.URL,
		ExitProbe: new(false), TCPPrefilter: prefilterOff(),
		Now:    func() time.Time { return settleFixedNow },
		Settle: rec.fn,
	}
	_, err := Run(context.Background(), nodes, tunnelFactory(socks.Addr()), opts, "")
	require.NoError(t, err)

	_, events := rec.snapshot()
	require.Len(t, events, 2, "both keys of the deduplicated job take the outcome")
	for _, r := range events {
		assert.Equal(t, first.Key, r.Key)
		assert.True(t, r.Alive)
		assert.Equal(t, settleFixedNow, r.CheckedAt)
	}
}

// TestClassifyInWorkerBeforeTeardown pins design §1.3: classification moved
// INTO the probe worker, so it runs while the batch instance is still open.
func TestClassifyInWorkerBeforeTeardown(t *testing.T) {
	site := healthySite(t)
	socks := newSocksServer(t, site.Listener.Addr().String())
	n := node(t, "settle-teardown")
	batch := &settleBatch{addrs: []string{socks.Addr()}}

	var classifierRan, sawClosed bool
	opts := Options{
		Timeout: 5 * time.Second, Attempts: 1, URL: site.URL,
		ExitProbe: new(false), BatchConcurrency: 1, TCPPrefilter: prefilterOff(),
		Now: func() time.Time { return settleFixedNow },
		Classifier: func(context.Context, *model.Node, string, string, float64) {
			classifierRan = true
			sawClosed = batch.closed.Load()
		},
	}

	_, err := RunWithBatchFactory(context.Background(), []*model.Node{n}, nil,
		settleBatchFactory(batch), opts, "")
	require.NoError(t, err)
	assert.True(t, classifierRan)
	assert.False(t, sawClosed, "the battery must ride the hot instance before teardown")
	assert.True(t, batch.closed.Load(), "the batch instance is closed when the wave returns")
}
