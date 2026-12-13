package quic

import (
	"context"
	"errors"
	"sync"
	"time"

	quicgo "github.com/quic-go/quic-go"
)

// Close reasons (design §15.8.6). The first close wins: a rotate/shutdown
// fan-out is never overwritten by the handler's own verdict.
const (
	closeReasonClientClose      = "client_close"
	closeReasonShutdown         = "shutdown"
	closeReasonRotate           = "rotate"
	closeReasonNodeRemoved      = "node_removed"
	closeReasonAssocDial        = "assoc_dial"
	closeReasonAssocAuth        = "assoc_auth"
	closeReasonAssocDead        = "assoc_dead"
	closeReasonIdle             = "idle"
	closeReasonMaxAge           = "max_session_age"
	closeReasonCapsuleMalformed = "capsule_malformed"
	closeReasonWriteError       = "write_error"
)

// Per-flow queue bounds (design §15.8.6): 256 datagrams or 256 KiB, whichever
// is smaller. On overflow the newest datagram is dropped; the relay never
// blocks a QUIC reader on a slow peer.
const (
	queueMaxDatagrams = 256
	queueMaxBytes     = 256 * 1024
)

// dropLogInterval bounds the per-flow datagram-drop logging rate (design
// §15.8.6: at most once per flow per second). The counters stay exact; only
// the log lines are throttled.
const dropLogInterval = time.Second

// datagramQueue is the bounded drop-newest queue between the client reader and
// the association writer. It is exact on both bounds and cancellable.
type datagramQueue struct {
	mu     sync.Mutex
	items  [][]byte
	head   int
	bytes  int
	notify chan struct{}
}

// newDatagramQueue returns an empty queue with its wakeup latch.
func newDatagramQueue() *datagramQueue {
	return &datagramQueue{notify: make(chan struct{}, 1)}
}

// push appends a datagram unless the queue already holds the maximum count or
// the payload would exceed the byte ceiling. The queue keeps payload itself:
// the caller must not reuse its backing array until the datagram is popped.
func (q *datagramQueue) push(payload []byte) bool {
	q.mu.Lock()
	if len(q.items)-q.head >= queueMaxDatagrams || q.bytes+len(payload) > queueMaxBytes {
		q.mu.Unlock()
		return false
	}
	q.items = append(q.items, payload)
	q.bytes += len(payload)
	q.mu.Unlock()
	select {
	case q.notify <- struct{}{}:
	default:
	}
	return true
}

// pop blocks until a datagram is queued or ctx ends.
func (q *datagramQueue) pop(ctx context.Context) ([]byte, bool) {
	for {
		q.mu.Lock()
		if q.head < len(q.items) {
			payload := q.items[q.head]
			q.items[q.head] = nil
			q.head++
			q.bytes -= len(payload)
			// Keep the backing array reusable instead of reslicing it: a
			// plain q.items = q.items[1:] drops one slot of capacity per
			// pop, so the first push after a drained burst reallocates. An
			// empty queue resets to the front; a consumed prefix that
			// reaches half the array is moved forward once, which bounds the
			// array at twice the ceiling when the queue never fully drains.
			switch {
			case q.head == len(q.items):
				q.items = q.items[:0]
				q.head = 0
			case q.head >= len(q.items)/2:
				live := q.items[q.head:]
				copy(q.items, live)
				clear(q.items[len(live):])
				q.items = q.items[:len(live)]
				q.head = 0
			}
			q.mu.Unlock()
			return payload, true
		}
		q.mu.Unlock()
		select {
		case <-q.notify:
		case <-ctx.Done():
			return nil, false
		}
	}
}

// flowRunner relays one flow until it closes: one bounded client→relay queue,
// two pumps, and the idle/max-age watcher. It returns the close reason; the
// caller records it on the flow.
type flowRunner struct {
	flow        Flow
	client      datagramIO
	relay       Relay
	maxPayload  int
	idleTimeout time.Duration
	maxAge      time.Duration
	stats       *serverCounters
	logf        func(format string, args ...any)
	now         func() time.Time

	activity chan struct{}

	dropMu   sync.Mutex
	lastDrop time.Time
}

// flowRunnerConfig is the runner's construction input. Now is the injectable
// clock for the drop-log throttle; nil means time.Now.
type flowRunnerConfig struct {
	Flow        Flow
	Client      datagramIO
	Relay       Relay
	MaxPayload  int
	IdleTimeout time.Duration
	MaxAge      time.Duration
	Stats       *serverCounters
	Log         func(format string, args ...any)
	Now         func() time.Time
}

// newFlowRunner builds one runner.
func newFlowRunner(cfg flowRunnerConfig) *flowRunner {
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &flowRunner{
		flow:        cfg.Flow,
		client:      cfg.Client,
		relay:       cfg.Relay,
		maxPayload:  cfg.MaxPayload,
		idleTimeout: cfg.IdleTimeout,
		maxAge:      cfg.MaxAge,
		stats:       cfg.Stats,
		logf:        cfg.Log,
		now:         now,
		activity:    make(chan struct{}, 1),
	}
}

// run pumps the flow until the first terminal event, then closes the client
// media and the association and waits for the pumps to return.
func (r *flowRunner) run(ctx context.Context) string {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	queue := newDatagramQueue()
	reasons := make(chan string, 3)
	var pumps sync.WaitGroup
	pumps.Add(3)
	go func() { defer pumps.Done(); r.readClient(runCtx, queue, reasons) }()
	go func() { defer pumps.Done(); r.sendRelay(runCtx, queue, reasons) }()
	go func() { defer pumps.Done(); r.readRelay(runCtx, reasons) }()

	reason := r.watch(runCtx, reasons)
	cancel()
	_ = r.client.Close()
	_ = r.relay.Close()
	pumps.Wait()
	return reason
}

// watch waits for the first terminal event: a pump verdict, an external close
// (rotate/shutdown/node removal), idle expiry, max age, or the request context.
func (r *flowRunner) watch(ctx context.Context, reasons <-chan string) string {
	deadline := time.Now().Add(r.idleTimeout)

	// One idle timer for the whole watch. touch() fires on every relayed
	// datagram, so a timer per loop iteration is an allocation per datagram on
	// the §14.1 hot path. Reset is stale-value safe as of Go 1.23: the runtime
	// bumps the timer sequence and drains the channel, so a value left over
	// from an earlier deadline can never be received here (time.Timer.Reset).
	idle := time.NewTimer(r.idleTimeout)
	defer idle.Stop()

	var maxAge <-chan time.Time
	if r.maxAge > 0 {
		age := time.NewTimer(r.maxAge)
		defer age.Stop()
		maxAge = age.C
	}

	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return closeReasonIdle
		}
		idle.Reset(remaining)
		select {
		case reason := <-reasons:
			return reason
		case <-r.activity:
			deadline = time.Now().Add(r.idleTimeout)
		case <-idle.C:
			return closeReasonIdle
		case <-maxAge:
			return closeReasonMaxAge
		case <-r.flow.Done():
			return r.flow.CloseReason()
		case <-ctx.Done():
			return closeReasonClientClose
		}
	}
}

// readClient decodes client datagrams, drops malformed/oversize units and
// enqueues the rest. A malformed capsule is fatal; a malformed datagram never
// closes the flow (design §15.8.6).
func (r *flowRunner) readClient(ctx context.Context, queue *datagramQueue, reasons chan<- string) {
	for {
		wire, err := r.client.ReceiveDatagram(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if errors.Is(err, errDatagramOversize) {
				r.stats.droppedOversize.Add(1)
				r.logDrop("event=quic_datagram_dropped reason=datagram_oversize")
				continue
			}
			if errors.Is(err, errCapsuleMalformed) {
				reasons <- closeReasonCapsuleMalformed
				return
			}
			reasons <- closeReasonClientClose
			return
		}
		payload, err := decodeDatagramPayload(wire, r.maxPayload)
		if err != nil {
			if errors.Is(err, errDatagramOversize) {
				r.stats.droppedOversize.Add(1)
				r.logDrop("event=quic_datagram_dropped reason=datagram_oversize")
			} else {
				r.stats.droppedMalformed.Add(1)
				r.logDrop("event=quic_datagram_dropped reason=malformed")
			}
			continue
		}
		if !queue.push(payload) {
			r.stats.droppedQueue.Add(1)
			r.logDrop("event=quic_datagram_dropped reason=queue")
			continue
		}
		r.touch()
	}
}

// sendRelay drains the queue into the association. The relayed counter is
// incremented only after a successful Send, so a dropped datagram is never
// counted as relayed.
func (r *flowRunner) sendRelay(ctx context.Context, queue *datagramQueue, reasons chan<- string) {
	for {
		payload, ok := queue.pop(ctx)
		if !ok {
			return
		}
		if err := r.relay.Send(payload); err != nil {
			if ctx.Err() != nil {
				return
			}
			r.stats.relayErrors.Add(1)
			reasons <- closeReasonAssocDead
			return
		}
		r.stats.datagramsIn.Add(1)
		r.touch()
	}
}

// readRelay forwards association datagrams to the client. A payload over the
// configured cap (or the peer's datagram ceiling) is dropped and counted, not
// truncated.
func (r *flowRunner) readRelay(ctx context.Context, reasons chan<- string) {
	for {
		payload, err := r.relay.Receive(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			r.stats.relayErrors.Add(1)
			reasons <- closeReasonAssocDead
			return
		}
		if len(payload) > r.maxPayload {
			r.stats.droppedPeerMax.Add(1)
			r.logDrop("event=quic_datagram_dropped reason=peer_max")
			continue
		}
		if err := r.client.SendDatagram(payload); err != nil {
			if ctx.Err() != nil {
				return
			}
			if _, tooLarge := errors.AsType[*quicgo.DatagramTooLargeError](err); tooLarge {
				r.stats.droppedPeerMax.Add(1)
				r.logDrop("event=quic_datagram_dropped reason=peer_max")
				continue
			}
			reasons <- closeReasonWriteError
			return
		}
		r.stats.datagramsOut.Add(1)
		r.touch()
	}
}

// touch resets the idle deadline; a full latch already signals activity.
func (r *flowRunner) touch() {
	select {
	case r.activity <- struct{}{}:
	default:
	}
}

// logDrop writes one datagram-drop event, at most once per dropLogInterval.
// The window is per flow and shared by every drop reason: a stream of mixed
// verdicts cannot bypass it, and the counters stay exact.
func (r *flowRunner) logDrop(message string) {
	if r.logf == nil {
		return
	}
	r.dropMu.Lock()
	now := r.now()
	if !r.lastDrop.IsZero() && now.Sub(r.lastDrop) < dropLogInterval {
		r.dropMu.Unlock()
		return
	}
	r.lastDrop = now
	r.dropMu.Unlock()
	r.logf("%s\n", message)
}
