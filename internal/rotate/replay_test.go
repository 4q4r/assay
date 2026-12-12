package rotate

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"assay/internal/config"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// manualClock is the deterministic Clock seam: Now is test-controlled and the
// acquire timer never fires (the fast path is taken).
type manualClock struct {
	mu  sync.Mutex
	now time.Time
}

func newManualClock(now time.Time) *manualClock { return &manualClock{now: now} }

func (c *manualClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *manualClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type frozenTimer struct {
	ch chan time.Time
}

func (t frozenTimer) C() <-chan time.Time { return t.ch }

func (t frozenTimer) Stop() bool { return true }

//nolint:ireturn // the Clock interface requires returning the Timer seam type.
func (c *manualClock) NewTimer(time.Duration) Timer {
	return frozenTimer{ch: make(chan time.Time)}
}

func mustExpr(t *testing.T, raw config.RawExpr) *Expr {
	t.Helper()
	expr, err := Compile(raw)
	require.NoError(t, err)
	require.NotNil(t, expr)
	return expr
}

func statusTrigger(t *testing.T, status int) Trigger {
	t.Helper()
	return Trigger{Name: "status", When: mustExpr(t, config.RawExpr{StatusIn: []int{status}})}
}

// scriptedFailover returns 429 on the first attempt and 200 afterwards.
func scriptedFailover(status int) func(int, *Head, []byte) fakeReply {
	return func(attempt int, _ *Head, _ []byte) fakeReply {
		if attempt == 0 {
			return fakeReply{status: status, body: "first"}
		}
		return fakeReply{status: http.StatusOK, body: "second"}
	}
}

// TestReplayBodyExactlyAtCap pins that a body of exactly max_replay_body is
// fully buffered and replayable (§9.2).
func TestReplayBodyExactlyAtCap(t *testing.T) {
	up := &fakeUpstream{script: scriptedFailover(http.StatusTooManyRequests)}
	cfg := testProxyConfig()
	cfg.MaxReplayBody = config.ByteSize{Bytes: 4}
	harness := newProxyHarness(t, cfg, []Trigger{statusTrigger(t, http.StatusTooManyRequests)}, nil, up, ServerOptions{})

	harness.send(t, "POST http://example.com/up HTTP/1.1\r\nHost: example.com\r\n"+
		"Content-Length: 4\r\n\r\nabcd")
	_, status, body := readResponse(t, harness.clientBR)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, "second", string(body))
	attempts, _, _ := up.counters()
	assert.Equal(t, 2, attempts)
	assert.Equal(t, []byte("abcd"), up.capturedBody(t, 1), "the replayed body is byte-identical")
}

// TestReplayBodyOneByteOver pins that one byte over the cap marks the request
// not_replayable: the triggering response is delivered unchanged.
func TestReplayBodyOneByteOver(t *testing.T) {
	up := &fakeUpstream{script: scriptedFailover(http.StatusTooManyRequests)}
	cfg := testProxyConfig()
	cfg.MaxReplayBody = config.ByteSize{Bytes: 4}
	harness := newProxyHarness(t, cfg, []Trigger{statusTrigger(t, http.StatusTooManyRequests)}, nil, up, ServerOptions{})

	harness.send(t, "POST http://example.com/up HTTP/1.1\r\nHost: example.com\r\n"+
		"Content-Length: 5\r\n\r\nabcde")
	_, status, body := readResponse(t, harness.clientBR)
	require.Equal(t, http.StatusTooManyRequests, status)
	assert.Equal(t, "first", string(body))
	attempts, _, _ := up.counters()
	assert.Equal(t, 1, attempts, "an oversized body is never replayed")
}

// TestReplayNoBody pins that a bodyless request is replayable without consuming
// the body budget.
func TestReplayNoBody(t *testing.T) {
	up := &fakeUpstream{script: scriptedFailover(http.StatusForbidden)}
	cfg := testProxyConfig()
	harness := newProxyHarness(t, cfg, []Trigger{statusTrigger(t, http.StatusForbidden)}, nil, up, ServerOptions{})

	harness.send(t, "GET http://example.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n")
	_, status, body := readResponse(t, harness.clientBR)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, "second", string(body))
	attempts, _, _ := up.counters()
	assert.Equal(t, 2, attempts)
}

// TestReplayPostFullyBuffered pins D10: any method is replayable while its
// body is fully buffered.
func TestReplayPostFullyBuffered(t *testing.T) {
	up := &fakeUpstream{script: scriptedFailover(http.StatusTooManyRequests)}
	cfg := testProxyConfig()
	harness := newProxyHarness(t, cfg, []Trigger{statusTrigger(t, http.StatusTooManyRequests)}, nil, up, ServerOptions{})

	harness.send(t, "POST http://example.com/up HTTP/1.1\r\nHost: example.com\r\n"+
		"Content-Length: 5\r\n\r\nhello")
	_, status, body := readResponse(t, harness.clientBR)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, "second", string(body))
	attempts, _, _ := up.counters()
	require.Equal(t, 2, attempts)
	assert.Equal(t, []byte("hello"), up.capturedBody(t, 0))
	assert.Equal(t, []byte("hello"), up.capturedBody(t, 1))
}

// TestReplayNonIdempotentLoudLog pins the loud replay line: method, host and
// attempt only — never the URL, query, body, cookies or headers (§9.2).
func TestReplayNonIdempotentLoudLog(t *testing.T) {
	up := &fakeUpstream{script: scriptedFailover(http.StatusTooManyRequests)}
	cfg := testProxyConfig()
	harness := newProxyHarness(t, cfg, []Trigger{statusTrigger(t, http.StatusTooManyRequests)}, nil, up, ServerOptions{})

	harness.send(t, "POST http://example.com/secret?token=abc HTTP/1.1\r\n"+
		"Host: example.com\r\n"+
		"Cookie: session=xyz\r\n"+
		"X-Secret: hidden\r\n"+
		"Content-Length: 10\r\n\r\nsecretbody")
	_, status, _ := readResponse(t, harness.clientBR)
	require.Equal(t, http.StatusOK, status)

	logs := harness.logs.String()
	assert.Contains(t, logs, "event=rotation_replay")
	assert.Contains(t, logs, "method=POST")
	assert.Contains(t, logs, "host=example.com")
	assert.Contains(t, logs, "attempt=2")
	for _, secret := range []string{"secretbody", "token=abc", "session=xyz", "X-Secret", "hidden", "/secret"} {
		assert.NotContains(t, logs, secret, "the replay line must not leak %q", secret)
	}
}

// TestReplayCommitAfterFirstByte pins the commit predicate directly and proves
// that a completion trigger (total_ms) is delivered without replay and logs
// the committed skip (§9.3).
func TestReplayCommitAfterFirstByte(t *testing.T) {
	start := time.Now()
	base := replayDecision{
		SilentSwap:   true,
		BodyBuffered: true,
		BytesWritten: 0,
		Retries:      0,
		MaxRetries:   3,
		Now:          start,
		Deadline:     start.Add(time.Minute),
	}
	assert.True(t, canReplay(base))
	committed := base
	committed.BytesWritten = 1
	assert.False(t, canReplay(committed), "the first client-visible byte commits the response")

	up := &fakeUpstream{script: func(int, *Head, []byte) fakeReply {
		time.Sleep(2 * time.Millisecond)
		return fakeReply{status: http.StatusOK, body: "slow"}
	}}
	cfg := testProxyConfig()
	totalTrigger := Trigger{Name: "total", When: mustExpr(t, config.RawExpr{TotalMSGT: new(1)})}
	harness := newProxyHarness(t, cfg, []Trigger{totalTrigger}, nil, up, ServerOptions{})

	harness.send(t, "GET http://example.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n")
	_, status, body := readResponse(t, harness.clientBR)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, "slow", string(body))
	attempts, _, _ := up.counters()
	assert.Equal(t, 1, attempts, "a completion trigger can never replay")
	require.Eventually(t, func() bool {
		return strings.Contains(harness.logs.String(), "event=rotation_replay_skipped") &&
			strings.Contains(harness.logs.String(), "reason=committed")
	}, time.Second, 10*time.Millisecond, "the committed skip is logged")
}

// TestReplayDeadlineExhausted pins that the retry deadline bounds replays even
// when retries remain.
func TestReplayDeadlineExhausted(t *testing.T) {
	clock := newManualClock(time.Unix(1_000, 0))
	up := &fakeUpstream{script: func(attempt int, _ *Head, _ []byte) fakeReply {
		if attempt == 0 {
			clock.Advance(2 * time.Minute)
			return fakeReply{status: http.StatusTooManyRequests, body: "first"}
		}
		return fakeReply{status: http.StatusOK, body: "second"}
	}}
	cfg := testProxyConfig()
	cfg.RetryDeadline = config.Duration{Duration: time.Minute}
	harness := newProxyHarness(t, cfg, []Trigger{statusTrigger(t, http.StatusTooManyRequests)}, nil, up,
		ServerOptions{Clock: clock})

	harness.send(t, "GET http://example.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n")
	_, status, body := readResponse(t, harness.clientBR)
	require.Equal(t, http.StatusTooManyRequests, status)
	assert.Equal(t, "first", string(body))
	attempts, _, _ := up.counters()
	assert.Equal(t, 1, attempts)
}

// TestReplayRetriesExhaustedReturnsLastResponse pins §9.4: the last complete
// response is returned unchanged. The retry half also pins the §9.7 handoff:
// the tunnel it uses is the one the rotation opened under the establishment
// lock, so it carries the exit the rotation installed.
func TestReplayRetriesExhaustedReturnsLastResponse(t *testing.T) {
	var enginePtr atomic.Pointer[Engine]
	var dialMu sync.Mutex
	dialTags := map[int]string{}
	up := &fakeUpstream{script: func(int, *Head, []byte) fakeReply {
		return fakeReply{status: http.StatusTooManyRequests, body: "nope"}
	}}
	up.dialErr = func(attempt int) error {
		if engine := enginePtr.Load(); engine != nil {
			dialMu.Lock()
			dialTags[attempt] = engineBoundTag(engine, 0)
			dialMu.Unlock()
		}
		return nil
	}
	cfg := testProxyConfig()
	cfg.MaxRetries = 1
	harness := newProxyHarness(t, cfg, []Trigger{statusTrigger(t, http.StatusTooManyRequests)}, nil, up, ServerOptions{})
	enginePtr.Store(harness.engine)

	harness.send(t, "GET http://example.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n")
	_, status, body := readResponse(t, harness.clientBR)
	require.Equal(t, http.StatusTooManyRequests, status)
	assert.Equal(t, "nope", string(body))
	attempts, _, _ := up.counters()
	assert.Equal(t, 2, attempts)
	assert.Contains(t, harness.logs.String(), "event=rotation_replay")

	calls, mappings := harness.core.recorded()
	require.GreaterOrEqual(t, calls, 2, "the retry rotation is the second override")
	require.GreaterOrEqual(t, len(mappings), 2)
	_, acquiredTag, _ := strings.Cut(mappings[0], "|")
	_, rotatedTag, _ := strings.Cut(mappings[1], "|")

	dialMu.Lock()
	firstTag, firstSeen := dialTags[0]
	retryTag, retrySeen := dialTags[1]
	dialMu.Unlock()
	require.True(t, firstSeen, "the first attempt dialled the tunnel")
	require.True(t, retrySeen, "the retry used the tunnel the rotation opened")
	assert.Equal(t, acquiredTag, firstTag, "the first tunnel used the acquired exit")
	assert.Equal(t, rotatedTag, retryTag,
		"the retry tunnel used the exit installed by the rotation")
	assert.NotEqual(t, firstTag, retryTag)
}

// TestReplayTransportFailure502 pins the transport-failure exhaustion path:
// nothing written, no response left to return → 502.
func TestReplayTransportFailure502(t *testing.T) {
	up := &fakeUpstream{
		script: scriptedFailover(http.StatusTooManyRequests),
		dialErr: func(attempt int) error {
			if attempt == 1 {
				return errors.New("dial refused")
			}
			return nil
		},
	}
	cfg := testProxyConfig()
	cfg.MaxRetries = 1
	harness := newProxyHarness(t, cfg, []Trigger{statusTrigger(t, http.StatusTooManyRequests)}, nil, up, ServerOptions{})

	harness.send(t, "GET http://example.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n")
	_, status, body := readResponse(t, harness.clientBR)
	require.Equal(t, http.StatusBadGateway, status)
	assert.NotEmpty(t, body)
	attempts, _, _ := up.counters()
	assert.Equal(t, 2, attempts)
	assert.Contains(t, harness.logs.String(), "event=rotation_transport_error")
}

// TestOpaqueRetryBeforeFirstServerByte pins §9.5: retained client bytes are
// replayed on a fresh tunnel while no server byte has been forwarded. The
// retry tunnel is the one the rotation opened under the establishment lock
// (§9.7), so its exit tag is the exit the rotation installed.
func TestOpaqueRetryBeforeFirstServerByte(t *testing.T) {
	var enginePtr atomic.Pointer[Engine]
	var dialMu sync.Mutex
	dialTags := map[int]string{}
	up := &fakeUpstream{}
	up.tunnel = func(attempt int, conn net.Conn, br *bufio.Reader, _ string) {
		if engine := enginePtr.Load(); engine != nil {
			dialMu.Lock()
			dialTags[attempt] = engineBoundTag(engine, 0)
			dialMu.Unlock()
		}
		buf := make([]byte, 5)
		if _, err := io.ReadFull(br, buf); err != nil {
			return
		}
		if attempt == 0 {
			// Transport failure before a single server byte.
			return
		}
		_, _ = conn.Write([]byte("world"))
	}
	cfg := testProxyConfig()
	cfg.MaxRetries = 2
	harness := newProxyHarness(t, cfg, nil, nil, up, ServerOptions{})
	enginePtr.Store(harness.engine)

	harness.send(t, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	_, status := readResponseHeadOnly(t, harness.clientBR)
	require.Equal(t, http.StatusOK, status)

	_, err := io.WriteString(harness.client, "hello")
	require.NoError(t, err)
	reply := make([]byte, 5)
	_, err = io.ReadFull(harness.clientBR, reply)
	require.NoError(t, err)
	assert.Equal(t, "world", string(reply))

	attempts, connects, _ := up.counters()
	assert.Equal(t, 2, attempts, "the tunnel was reopened")
	assert.Equal(t, 2, connects)
	calls, mappings := harness.core.recorded()
	assert.Equal(t, 2, calls, "the slot was rotated once")
	require.Len(t, mappings, 2)
	_, acquiredTag, _ := strings.Cut(mappings[0], "|")
	_, rotatedTag, _ := strings.Cut(mappings[1], "|")

	dialMu.Lock()
	firstTag, firstSeen := dialTags[0]
	retryTag, retrySeen := dialTags[1]
	dialMu.Unlock()
	require.True(t, firstSeen, "the first attempt dialled the tunnel")
	require.True(t, retrySeen, "the replay opened a fresh tunnel")
	assert.Equal(t, acquiredTag, firstTag, "the first tunnel used the acquired exit")
	assert.Equal(t, rotatedTag, retryTag,
		"the retry tunnel used the exit installed by the rotation")
	assert.NotEqual(t, firstTag, retryTag)
}

// TestOpaqueFirstChunkSurvivesConsecutiveRetries pins §9.5 for the whole retry
// loop: the retained client bytes are not dropped between attempts, so two
// transport failures before any server byte still replay the very first chunk
// on the third tunnel.
func TestOpaqueFirstChunkSurvivesConsecutiveRetries(t *testing.T) {
	up := &fakeUpstream{}
	up.tunnel = func(attempt int, conn net.Conn, br *bufio.Reader, _ string) {
		buf := make([]byte, 5)
		if _, err := io.ReadFull(br, buf); err != nil {
			return
		}
		if attempt < 2 {
			// Transport failure before a single server byte.
			return
		}
		_, _ = conn.Write([]byte("world"))
	}
	cfg := testProxyConfig()
	cfg.MaxRetries = 2
	harness := newProxyHarness(t, cfg, nil, nil, up, ServerOptions{})

	harness.send(t, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	_, status := readResponseHeadOnly(t, harness.clientBR)
	require.Equal(t, http.StatusOK, status)

	_, err := io.WriteString(harness.client, "hello")
	require.NoError(t, err)
	reply := make([]byte, 5)
	_, err = io.ReadFull(harness.clientBR, reply)
	require.NoError(t, err, "the retained chunk must survive every retry")
	assert.Equal(t, "world", string(reply))

	attempts, connects, _ := up.counters()
	assert.Equal(t, 3, attempts, "the tunnel was reopened twice")
	assert.Equal(t, 3, connects)
	calls, _ := harness.core.recorded()
	assert.Equal(t, 3, calls, "the slot was rotated twice")
}

// TestNoReplayAfterServerByte pins that once any server byte reached the
// client, the tunnel is no longer replayable.
func TestNoReplayAfterServerByte(t *testing.T) {
	up := &fakeUpstream{}
	up.tunnel = func(_ int, conn net.Conn, _ *bufio.Reader, _ string) {
		_, _ = conn.Write([]byte("world"))
	}
	cfg := testProxyConfig()
	cfg.MaxRetries = 2
	harness := newProxyHarness(t, cfg, nil, nil, up, ServerOptions{})

	harness.send(t, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	_, status := readResponseHeadOnly(t, harness.clientBR)
	require.Equal(t, http.StatusOK, status)
	buf := make([]byte, 5)
	_, err := io.ReadFull(harness.clientBR, buf)
	require.NoError(t, err)
	assert.Equal(t, "world", string(buf))

	attempts, _, _ := up.counters()
	assert.Equal(t, 1, attempts, "a committed tunnel is never reopened")
	calls, _ := harness.core.recorded()
	assert.Equal(t, 1, calls, "no rotation happened after the commit")
}

// TestOpaqueCommitDropsRetryBuffer pins the second half of §9.5: once any
// server byte reached the client the retention buffer is dropped and the
// tunnel stops being replayable, even though the client bytes that would
// otherwise satisfy the retry preconditions are still in the buffer.
func TestOpaqueCommitDropsRetryBuffer(t *testing.T) {
	up := &fakeUpstream{}
	up.tunnel = func(attempt int, conn net.Conn, br *bufio.Reader, _ string) {
		buf := make([]byte, 5)
		if _, err := io.ReadFull(br, buf); err != nil {
			return
		}
		if attempt > 0 {
			// A post-commit retry must never be entered; fail every retry so
			// the loop reaches its retry bound and the terminal EOF stays
			// observable.
			return
		}
		_, _ = conn.Write([]byte("w"))
		// Transport failure after exactly one server byte.
	}
	cfg := testProxyConfig()
	cfg.MaxRetries = 3
	harness := newProxyHarness(t, cfg, nil, nil, up, ServerOptions{})

	harness.send(t, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	_, status := readResponseHeadOnly(t, harness.clientBR)
	require.Equal(t, http.StatusOK, status)

	// The retained chunk makes the tunnel retry-eligible until the commit.
	_, err := io.WriteString(harness.client, "hello")
	require.NoError(t, err)
	one := make([]byte, 1)
	_, err = io.ReadFull(harness.clientBR, one)
	require.NoError(t, err)
	require.Equal(t, "w", string(one))

	// Terminal event: a committed tunnel closes the client instead of
	// retrying. A retry would keep the client open and add attempts.
	_ = harness.client.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = harness.clientBR.ReadByte()
	require.ErrorIs(t, err, io.EOF, "a committed tunnel must close the client, not retry")

	attempts, connects, _ := up.counters()
	assert.Equal(t, 1, attempts, "a committed tunnel is never reopened")
	assert.Equal(t, 1, connects)
	calls, _ := harness.core.recorded()
	assert.Equal(t, 1, calls, "no rotation happened after the commit")
}

// TestRotateReusesSameSlot is the engine-level R33 contract: the slot identity
// survives, the exit changes, the override is re-pointed once and the old node
// is parked by the built-in cycle.
func TestRotateReusesSameSlot(t *testing.T) {
	core := &engineFakeCore{}
	engine := engineNew(t, core, 1, time.Second)
	engine.Update(engineSelection(
		engineNode("pool-test-01", "key-a", 10),
		engineNode("pool-test-02", "key-b", 20),
	), nil, nil)

	slot := engineAcquire(t, engine, "session")
	oldTag := slot.OutboundTag
	oldEpoch := slot.epoch

	rotated, err := engine.Rotate(context.Background(), slot, "captcha")
	require.NoError(t, err)
	require.NotNil(t, rotated)
	assert.Equal(t, slot.Index, rotated.Index)
	assert.Equal(t, slot.User, rotated.User)
	assert.Equal(t, slot.Pass, rotated.Pass)
	assert.NotEqual(t, oldTag, rotated.OutboundTag)
	assert.NotEqual(t, oldEpoch, rotated.epoch, "a rotation is a fresh acquisition epoch")

	calls, mappings := core.recorded()
	assert.Equal(t, 2, calls, "exactly one extra override")
	assert.Equal(t, "rot_0|"+rotated.OutboundTag, mappings[1])

	index := -1
	snapshot := engine.snapshot.Load()
	require.NotNil(t, snapshot)
	for i, candidate := range snapshot.Candidates {
		if candidate.Tag == oldTag {
			index = i
		}
	}
	require.NotEqual(t, -1, index)
	assert.Equal(t, nodeCooling, engine.states[index].status,
		"the built-in cycle parks the old node")

	engine.Release(slot)
	assert.Equal(t, uint64(0), engine.counters.Releases.Load(),
		"a stale slot cannot release the rotated one")
	engine.Release(rotated)
	assert.Equal(t, uint64(1), engine.counters.Releases.Load())
}
