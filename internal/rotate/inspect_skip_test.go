package rotate

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"assay/internal/config"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// neverFires is a compiled trigger that carries no body predicate and cannot
// match any response: it pins that the skip is decided by the expression tree,
// not by the presence of a trigger.
func neverFires(t *testing.T) Trigger {
	t.Helper()
	return Trigger{Name: "never", When: mustExpr(t, config.RawExpr{StatusIn: []int{599}})}
}

// bodyPredicate is a compiled trigger whose verdict depends on the response
// body prefix.
func bodyPredicate(t *testing.T) Trigger {
	t.Helper()
	return Trigger{Name: "body", When: mustExpr(t, config.RawExpr{BodyContains: new("captcha")})}
}

// fixedReplyTunnel answers every CONNECT with one precomputed response. Unlike
// fakeUpstream.script it never rebuilds the reply, so a per-request allocation
// measurement observes the proxy and not the fixture.
func fixedReplyTunnel(reply []byte) func(int, net.Conn, *bufio.Reader, string) {
	return func(_ int, conn net.Conn, br *bufio.Reader, _ string) {
		if _, _, err := readRawHead(br); err != nil {
			return
		}
		_, _ = conn.Write(reply)
	}
}

// TestInspectLimitFollowsBodyPredicates pins the compile-time answer: only a
// tree with a body predicate asks for the window, however deeply the node is
// nested, and a body-blind trigger list never does.
func TestInspectLimitFollowsBodyPredicates(t *testing.T) {
	cfg := testProxyConfig()
	cfg.InspectBody = config.ByteSize{Bytes: 8}
	nested := Trigger{Name: "nested", When: mustExpr(t, config.RawExpr{All: []config.RawExpr{
		{StatusIn: []int{http.StatusForbidden}},
		{Not: &config.RawExpr{BodyContains: new("ok")}},
	}})}
	matches := Trigger{Name: "matches", When: mustExpr(t, config.RawExpr{BodyMatches: new(`captcha-[0-9]+`)})}
	cases := []struct {
		name        string
		triggers    []Trigger
		wantBody    int
		wantChunked int
	}{
		{name: "no triggers", wantBody: 0, wantChunked: 8},
		{name: "nil expression", triggers: []Trigger{{Name: "nil"}}, wantBody: 0, wantChunked: 8},
		{name: "status only", triggers: []Trigger{neverFires(t)}, wantBody: 0, wantChunked: 8},
		{name: "status plus body contains", triggers: []Trigger{neverFires(t), bodyPredicate(t)}, wantBody: 8, wantChunked: 8},
		{name: "body matches", triggers: []Trigger{matches}, wantBody: 8, wantChunked: 8},
		{name: "body nested under all and not", triggers: []Trigger{nested}, wantBody: 8, wantChunked: 8},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := NewServer(nil, cfg, tc.triggers, ServerOptions{})
			assert.Equal(t, tc.wantBody, server.inspectLimit(bodyFraming{mode: framingContentLength}))
			assert.Equal(t, tc.wantBody, server.inspectLimit(bodyFraming{mode: framingClose}))
			assert.Equal(t, tc.wantBody, server.inspectLimit(bodyFraming{mode: framingNone}))
			assert.Equal(t, tc.wantChunked, server.inspectLimit(bodyFraming{mode: framingChunked}),
				"chunked keeps its pre-commit framing validation budget")
		})
	}
}

// TestProxyNoBodyTriggerAllocatesNoInspectionWindow pins the allocation shape
// of the decision: a configuration whose triggers cannot read the body forwards
// a content-length response without materializing an inspection window, while a
// body predicate keeps the window (the positive control that fails for a naive
// "never inspect" implementation).
func TestProxyNoBodyTriggerAllocatesNoInspectionWindow(t *testing.T) {
	// The body must be larger than the 32 KiB copy buffer the remaining-body
	// relay uses when the destination cannot splice, so the relay's own
	// allocation is capped and cannot be mistaken for the inspection window.
	// The configured budget equals the body, which maximizes the window signal:
	// with a body predicate the whole body is materialized, without one nothing
	// proportional to the body may be.
	const bodySize = 512 << 10
	const requests = 16
	request := "GET http://example.com/big HTTP/1.1\r\nHost: example.com\r\n\r\n"
	perRequest := func(triggers []Trigger, size int) uint64 {
		reply := append(
			[]byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", size)),
			bytes.Repeat([]byte("x"), size)...,
		)
		up := &fakeUpstream{tunnel: fixedReplyTunnel(reply)}
		cfg := testProxyConfig()
		cfg.InspectBody = config.ByteSize{Bytes: bodySize}
		harness := newProxyHarness(t, cfg, triggers, nil, up, ServerOptions{})
		scratch := make([]byte, len(reply))
		// One warm-up request keeps lazily built session state out of the
		// measured window; every measured request is identical.
		harness.send(t, request)
		_, err := io.ReadFull(harness.clientBR, scratch)
		require.NoError(t, err)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		for range requests {
			harness.send(t, request)
			_, readErr := io.ReadFull(harness.clientBR, scratch)
			require.NoError(t, readErr)
		}
		runtime.ReadMemStats(&after)
		return (after.TotalAlloc - before.TotalAlloc) / requests
	}

	// The inspection window is sized from the inspected prefix, so its presence
	// shows up as an allocation that grows with the response body. The
	// remaining-body relay draws from a shared free list, so a window-less path
	// grows only by small per-request bookkeeping no matter how large the body
	// is.
	withoutBodySmall := perRequest([]Trigger{neverFires(t)}, 2)
	withoutBody := perRequest([]Trigger{neverFires(t)}, bodySize)
	withBody := perRequest([]Trigger{bodyPredicate(t)}, bodySize)
	t.Logf("no body predicate, 2 B body: %d allocated bytes per request", withoutBodySmall)
	t.Logf("no body predicate, 512 KiB body: %d allocated bytes per request", withoutBody)
	t.Logf("body predicate, 512 KiB body: %d allocated bytes per request", withBody)
	growth := int64(withoutBody) - int64(withoutBodySmall)
	assert.Less(t, growth, int64(96<<10),
		"a config that cannot read the body must not allocate an inspection window")

	// Positive control: the same response does materialize the window as soon as
	// one trigger reads the body, so a naive "never inspect" mutant fails here
	// instead of passing the growth assertion above.
	window := int64(withBody) - int64(withoutBody)
	assert.GreaterOrEqual(t, window, int64(256<<10),
		"a body predicate still materializes the configured inspection window")
}

// TestProxyNoBodyTriggerDeliversEachFramingByteIdentically pins the response
// equality contract for every framing: with no body predicate the forwarded
// bytes (head, framing, trailers, body) are identical to the origin's, both
// with no trigger list and with a trigger list that cannot read the body.
func TestProxyNoBodyTriggerDeliversEachFramingByteIdentically(t *testing.T) {
	payload := bytes.Repeat([]byte("0123456789abcdef"), 4096) // 64 KiB
	chunked := fmt.Sprintf("%x\r\n%s\r\n0\r\nX-Sum: 1\r\n\r\n", len(payload), payload)
	head := func(fields ...string) string {
		return "HTTP/1.1 200 OK\r\n" + strings.Join(fields, "") + "\r\n"
	}
	cases := []struct {
		name string
		up   *fakeUpstream
		want []byte
	}{
		{
			name: "content-length 64KiB",
			up: &fakeUpstream{tunnel: fixedReplyTunnel(append(
				[]byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", len(payload))),
				payload...))},
			want: append(
				[]byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", len(payload))),
				payload...),
		},
		{
			name: "chunked with trailer",
			up: &fakeUpstream{tunnel: fixedReplyTunnel([]byte(
				head("Transfer-Encoding: chunked\r\n") + chunked))},
			want: []byte(head("Transfer-Encoding: chunked\r\n") + chunked),
		},
		{
			name: "close delimited",
			up: &fakeUpstream{tunnel: fixedReplyTunnel([]byte(
				head() + "close-body"))},
			want: []byte(head() + "close-body"),
		},
		{
			name: "no body",
			up: &fakeUpstream{tunnel: fixedReplyTunnel([]byte(
				"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"))},
			want: []byte("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"),
		},
	}
	for _, tc := range cases {
		for _, triggerSet := range []struct {
			name     string
			triggers []Trigger
		}{
			{name: "no triggers"},
			{name: "status only", triggers: []Trigger{neverFires(t)}},
		} {
			t.Run(tc.name+"/"+triggerSet.name, func(t *testing.T) {
				harness := newProxyHarness(t, testProxyConfig(), triggerSet.triggers, nil, tc.up, ServerOptions{})
				harness.send(t, "GET http://example.com/body HTTP/1.1\r\nHost: example.com\r\n\r\n")
				_ = harness.client.SetReadDeadline(time.Now().Add(5 * time.Second))
				got := make([]byte, len(tc.want))
				_, err := io.ReadFull(harness.clientBR, got)
				require.NoError(t, err)
				assert.Equal(t, sha256.Sum256(tc.want), sha256.Sum256(got),
					"the response hash is unchanged")
				assert.Equal(t, tc.want, got, "the response bytes are unchanged")
			})
		}
	}
}

// TestProxyEarlyResponseNoBodyTriggerByteIdentical covers the Expect:
// 100-continue early-response call site: a final response that arrives before
// the request body is delivered byte-identically when no trigger reads the
// body.
func TestProxyEarlyResponseNoBodyTriggerByteIdentical(t *testing.T) {
	reply := []byte("HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nahead!!")
	up := &fakeUpstream{tunnel: fixedReplyTunnel(reply)}
	harness := newProxyHarness(t, testProxyConfig(), []Trigger{neverFires(t)}, nil, up, ServerOptions{})
	harness.send(t, "POST http://example.com/early HTTP/1.1\r\nHost: example.com\r\n"+
		"Expect: 100-continue\r\nContent-Length: 4\r\n\r\n")
	_ = harness.client.SetReadDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, len(reply))
	_, err := io.ReadFull(harness.clientBR, got)
	require.NoError(t, err)
	assert.Equal(t, sha256.Sum256(reply), sha256.Sum256(got), "the early response hash is unchanged")
	assert.Equal(t, reply, got, "the early response is relayed byte-identically")
}

// TestZeroInspectLimitLeavesOriginBodyUnread pins the zero-limit contract of
// both prefix readers: nothing is consumed, the caller streams the whole body,
// and a bodyless framing stays complete.
func TestZeroInspectLimitLeavesOriginBodyUnread(t *testing.T) {
	payload := bytes.Repeat([]byte("p"), 64<<10)
	chunkedPayload := []byte(fmt.Sprintf("%x\r\n%s\r\n0\r\n\r\n", len(payload), payload))
	t.Run("content length", func(t *testing.T) {
		br := bufio.NewReader(bytes.NewReader(payload))
		prefix, err := readResponsePrefix(br, bodyFraming{mode: framingContentLength, length: int64(len(payload))}, 0)
		require.NoError(t, err)
		assert.Nil(t, prefix.raw)
		assert.Nil(t, prefix.facts)
		assert.False(t, prefix.complete)
		assert.Zero(t, prefix.pending)
		rest := make([]byte, len(payload))
		_, err = io.ReadFull(br, rest)
		require.NoError(t, err)
		assert.Equal(t, payload, rest, "the zero limit consumes no origin byte")
	})
	t.Run("chunked", func(t *testing.T) {
		br := bufio.NewReader(bytes.NewReader(chunkedPayload))
		prefix, err := readResponsePrefix(br, bodyFraming{mode: framingChunked}, 0)
		require.NoError(t, err)
		assert.Nil(t, prefix.raw)
		assert.Nil(t, prefix.facts)
		var decoded bytes.Buffer
		require.NoError(t, copyChunkedDecoded(&decoded, br))
		assert.Equal(t, payload, decoded.Bytes(), "the zero limit consumes no origin byte")
	})
	t.Run("close", func(t *testing.T) {
		br := bufio.NewReader(bytes.NewReader(payload))
		prefix, err := readResponsePrefix(br, bodyFraming{mode: framingClose}, 0)
		require.NoError(t, err)
		assert.Nil(t, prefix.raw)
		assert.False(t, prefix.complete)
		rest, err := io.ReadAll(br)
		require.NoError(t, err)
		assert.Equal(t, payload, rest, "the zero limit consumes no origin byte")
	})
	t.Run("none", func(t *testing.T) {
		prefix, err := readResponsePrefix(
			bufio.NewReader(bytes.NewReader(nil)), bodyFraming{mode: framingNone}, 0)
		require.NoError(t, err)
		assert.True(t, prefix.complete,
			"a bodyless response is complete regardless of the inspection limit")
	})
	t.Run("mitm h2 prefix", func(t *testing.T) {
		reader := bytes.NewReader(payload)
		prefix, complete, err := readMITMPrefix(reader, 0)
		require.NoError(t, err)
		assert.Nil(t, prefix)
		assert.False(t, complete)
		assert.Equal(t, len(payload), reader.Len(), "the zero limit consumes no body byte")
	})
}

// TestProxyBodyTriggerFiresBeforeCommit is the over-skip guard for the plain
// path: a body predicate must still fire on a match (and replay) and must not
// fire on a non-match.
func TestProxyBodyTriggerFiresBeforeCommit(t *testing.T) {
	t.Run("match replays", func(t *testing.T) {
		up := &fakeUpstream{script: func(attempt int, _ *Head, _ []byte) fakeReply {
			if attempt == 0 {
				return fakeReply{status: http.StatusOK, body: "challenge captcha page"}
			}
			return fakeReply{status: http.StatusOK, body: "ok"}
		}}
		harness := newProxyHarness(t, testProxyConfig(), []Trigger{bodyPredicate(t)}, nil, up, ServerOptions{})
		harness.send(t, "GET http://example.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n")
		_ = harness.client.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, status, body := readResponse(t, harness.clientBR)
		require.Equal(t, http.StatusOK, status)
		assert.Equal(t, "ok", string(body))
		assert.Equal(t, uint64(1), harness.engine.counters.TriggerByName.Load("body"))
		attempts, _, _ := up.counters()
		assert.Equal(t, 2, attempts, "the matching body caused one replay")
		assert.Contains(t, harness.logs.String(), "event=rotation_replay transport=h1.1")
	})
	t.Run("no match delivers", func(t *testing.T) {
		up := &fakeUpstream{script: func(int, *Head, []byte) fakeReply {
			return fakeReply{status: http.StatusOK, body: "challenge page"}
		}}
		harness := newProxyHarness(t, testProxyConfig(), []Trigger{bodyPredicate(t)}, nil, up, ServerOptions{})
		harness.send(t, "GET http://example.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n")
		_ = harness.client.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, status, body := readResponse(t, harness.clientBR)
		require.Equal(t, http.StatusOK, status)
		assert.Equal(t, "challenge page", string(body))
		assert.Zero(t, harness.engine.counters.TriggerByName.Load("body"))
		attempts, _, _ := up.counters()
		assert.Equal(t, 1, attempts, "a non-matching body never replays")
	})
}

// TestMITMNoBodyTriggerDeliversBodyByteIdentically pins the MITM h1.1 response
// equality contract: with only a body-blind trigger configured, the 64 KiB
// origin response crosses the intercepted session byte for byte.
func TestMITMNoBodyTriggerDeliversBodyByteIdentically(t *testing.T) {
	payload := strings.Repeat("m", 64<<10)
	originConfig, roots, _ := newOriginTLS(t, []string{"mitm.test"}, []string{"http/1.1"})
	reply := fakeReply{status: http.StatusOK, body: payload}
	up := &fakeUpstream{tunnel: h1Tunnel(originConfig, nil,
		func(int, *Head, []byte) (fakeReply, bool) { return reply, true })}
	harness := newMITMHarness(t, testProxyConfig(), []Trigger{neverFires(t)}, up, roots)

	tlsConn := harness.dialMITM(t, []string{"http/1.1"})
	_, err := io.WriteString(tlsConn, "GET /big HTTP/1.1\r\nHost: mitm.test\r\n\r\n")
	require.NoError(t, err)
	_ = tlsConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	want := reply.raw()
	got := make([]byte, len(want))
	_, err = io.ReadFull(bufio.NewReader(tlsConn), got)
	require.NoError(t, err)
	assert.Equal(t, sha256.Sum256(want), sha256.Sum256(got), "the MITM response hash is unchanged")
	assert.Equal(t, want, got, "the MITM response bytes are unchanged")
}

// TestMITMBodyTriggerFiresBeforeCommit is the over-skip guard for the MITM
// path: a body predicate must still fire before the commit point.
func TestMITMBodyTriggerFiresBeforeCommit(t *testing.T) {
	originConfig, roots, _ := newOriginTLS(t, []string{"mitm.test"}, []string{"http/1.1"})
	up := &fakeUpstream{tunnel: h1Tunnel(originConfig, nil,
		func(attempt int, _ *Head, _ []byte) (fakeReply, bool) {
			if attempt == 0 {
				return fakeReply{status: http.StatusOK, body: "challenge captcha page"}, true
			}
			return fakeReply{status: http.StatusOK, body: "ok"}, true
		})}
	harness := newMITMHarness(t, testProxyConfig(), []Trigger{bodyPredicate(t)}, up, roots)
	harness.engine.Update(engineSelection(testNodes(2)...), nil, nil)

	tlsConn := harness.dialMITM(t, []string{"http/1.1"})
	_, err := io.WriteString(tlsConn, "GET /x HTTP/1.1\r\nHost: mitm.test\r\nConnection: close\r\n\r\n")
	require.NoError(t, err)
	_ = tlsConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, status, body := readResponse(t, bufio.NewReader(tlsConn))
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, "ok", string(body), "the matching body caused one replay")
	assert.Equal(t, uint64(1), harness.engine.counters.TriggerByName.Load("body"))
	attempts, _, _ := up.counters()
	assert.Equal(t, 2, attempts)
}

// TestMITMH2NoBodyTriggerDeliversBodyIntact pins the MITM h2 origin prefix path
// with a body-blind trigger: the 64 KiB origin body crosses the intercepted
// session unchanged.
func TestMITMH2NoBodyTriggerDeliversBodyIntact(t *testing.T) {
	payload := strings.Repeat("h", 64<<10)
	originConfig, roots, _ := newOriginTLS(t, []string{"mitm.test"}, []string{"h2"})
	up := &fakeUpstream{tunnel: h2Tunnel(originConfig, http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			_, _ = io.WriteString(w, payload)
		}))}
	harness := newMITMHarness(t, testProxyConfig(), []Trigger{neverFires(t)}, up, roots)

	tlsConn := harness.dialMITM(t, []string{"h2"})
	clientConn := newH2ClientConn(t, tlsConn)
	status, body := h2Request(t, clientConn, "/big")
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, payload, body, "the h2 origin body is relayed intact")
}
