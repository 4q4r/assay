package rotate

// /rotate endpoint tests (plan Task 5, design §4.7). Real loopback sockets
// with distinct 127.0.0.n client source addresses throughout: the close and
// keep-alive assertions must observe a server-side FIN, not a net.Pipe
// teardown (a deadline call on a pipe whose peer already closed fails with
// io.ErrClosedPipe).

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"assay/internal/model"
	"assay/internal/pool"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// endpointNodes is the endpoint fixture: four nodes at RTT order with
// country and city evidence, published one per slot.
func endpointNodes() []model.SelectedNode {
	return []model.SelectedNode{
		{Tag: "pool-de-01", Key: "de-01-key", Country: "DE", City: "Frankfurt", RTTMs: 10},
		{Tag: "pool-nl-01", Key: "nl-01-key", Country: "NL", City: "Amsterdam", RTTMs: 20},
		{Tag: "pool-fr-01", Key: "fr-01-key", Country: "FR", City: "Paris", RTTMs: 30},
		{Tag: "pool-pl-01", Key: "pl-01-key", Country: "PL", City: "Warsaw", RTTMs: 40},
	}
}

// endpointOptions are the endpoint harness knobs: the engine mode, the keys
// list, the proxy pair and the core failures that leave pins unapplied.
type endpointOptions struct {
	mode     Mode
	slots    int
	nodes    []model.SelectedNode
	keys     []RotateKey
	authUser string
	authPass string
	coreFail map[string]error
}

// endpointHarness drives the real mixed-port Server over a loopback TCP
// listener with a real engine, the fakeUpstream dial seam and the endpoint's
// option set. The client harness of Task 2 cannot express Keys, so the
// endpoint tests own their builder.
type endpointHarness struct {
	listener net.Listener
	server   *Server
	engine   *Engine
	core     *fakeCore
	up       *fakeUpstream
	logs     *safeLog
	addr     string
}

// newEndpointHarness binds the mixed listener on 127.0.0.1:0, publishes the
// fixture nodes one per slot and starts Serve.
func newEndpointHarness(t *testing.T, o endpointOptions) *endpointHarness {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("client source addresses need Linux loopback semantics")
	}
	if o.slots == 0 {
		o.slots = 4
	}
	if o.mode == "" {
		o.mode = ModePerIP
	}
	if o.nodes == nil {
		o.nodes = endpointNodes()
	}
	core := &fakeCore{}
	core.fail = o.coreFail
	engine := testEngineMode(t, core, o.slots, o.mode, newFakeClock())
	tags := make([]string, 0, len(o.nodes))
	for _, n := range o.nodes {
		tags = append(tags, n.Tag)
	}
	engine.Update(&model.Selection{Nodes: o.nodes}, nil, tags)
	logs := &safeLog{}
	up := &fakeUpstream{tcp: true}
	server := NewServer(engine, ServerOptions{
		LogOut:       logs,
		Dial:         up.dial,
		AuthUser:     o.authUser,
		AuthPassword: o.authPass,
		Keys:         o.keys,
	})
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = server.Serve(ctx, ctx, listener)
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
		drainCtx, drainCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer drainCancel()
		require.NoError(t, server.Drain(drainCtx))
	})
	return &endpointHarness{
		listener: listener,
		server:   server,
		engine:   engine,
		core:     core,
		up:       up,
		logs:     logs,
		addr:     listener.Addr().String(),
	}
}

// dialFrom connects to addr from the fixed client source 127.0.0.2.
func dialFrom(t *testing.T, addr string) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := (&net.Dialer{
		LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2)},
	}).DialContext(t.Context(), "tcp", addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	return conn, bufio.NewReader(conn)
}

// sendRaw writes one raw request head.
func sendRaw(t *testing.T, conn net.Conn, raw string) {
	t.Helper()
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := io.WriteString(conn, raw)
	require.NoError(t, err)
}

// readJSONResponse consumes one response and decodes its JSON body.
func readJSONResponse(t *testing.T, br *bufio.Reader) (*Head, int, map[string]any) {
	t.Helper()
	head, status, body := readResponse(t, br)
	var payload map[string]any
	require.NoError(t, json.Unmarshal(body, &payload), "body %q must be JSON", body)
	return head, status, payload
}

// readClosedAfterResponse asserts the server closed the connection after the
// response just consumed: the next read reports a FIN (io.EOF) and no bytes.
func readClosedAfterEndpointResponse(t *testing.T, conn net.Conn, br *bufio.Reader) {
	t.Helper()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(2*time.Second)))
	buf := make([]byte, 64)
	n, err := br.Read(buf)
	assert.Zero(t, n, "the server must close the connection without further bytes")
	require.Error(t, err, "the server must close the connection")
	assert.ErrorIs(t, err, io.EOF, "the close must be a FIN")
}

// readClosedAfterUnreadBody asserts the server ended the connection without
// answering anything for a request body the endpoint never read: the next
// read reports the end and no bytes. A close that leaves receive data unread
// is signalled to the peer as a reset on Linux, so both a FIN (io.EOF) and a
// reset count as the end; a timeout is neither and fails, because it would
// mean the session survived and is still parsing the body.
func readClosedAfterUnreadBody(t *testing.T, conn net.Conn, br *bufio.Reader) {
	t.Helper()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(2*time.Second)))
	buf := make([]byte, 64)
	n, err := br.Read(buf)
	assert.Zero(t, n, "nothing is answered for the leftover body")
	require.Error(t, err, "the connection must end after the answer")
	assert.True(t, errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET),
		"the end must be a FIN or a reset, never a timeout")
	t.Logf("connection end signal: %v", err)
}

// requireJSONError asserts one refusal's JSON error body.
func requireJSONError(t *testing.T, payload map[string]any, want string) {
	t.Helper()
	assert.Equal(t, false, payload["ok"], "every refusal reports ok=false")
	assert.Equal(t, want, payload["error"], "the refusal carries its reason")
}

// TestRotateRequiresKeyWhenKeysConfigured pins the key gate (O14): a missing
// key, a wrong key and the right key with a trailing space each answer 403
// forbidden, each refusal counts one auth failure, and every refusal closes
// the connection.
func TestRotateRequiresKeyWhenKeysConfigured(t *testing.T) {
	h := newEndpointHarness(t, endpointOptions{
		keys: []RotateKey{{Key: "secret-1"}},
	})

	conn, br := dialFrom(t, h.addr)
	sendGet(t, conn, "/rotate", h.addr)
	_, status, payload := readJSONResponse(t, br)
	require.Equal(t, http.StatusForbidden, status)
	requireJSONError(t, payload, "forbidden")
	readClosedAfterEndpointResponse(t, conn, br)

	conn2, br2 := dialFrom(t, h.addr)
	sendGet(t, conn2, "/rotate?key=wrong", h.addr)
	_, status2, payload2 := readJSONResponse(t, br2)
	require.Equal(t, http.StatusForbidden, status2)
	requireJSONError(t, payload2, "forbidden")
	readClosedAfterEndpointResponse(t, conn2, br2)

	conn3, br3 := dialFrom(t, h.addr)
	sendGet(t, conn3, "/rotate?key=secret-1%20", h.addr)
	_, status3, payload3 := readJSONResponse(t, br3)
	require.Equal(t, http.StatusForbidden, status3)
	requireJSONError(t, payload3, "forbidden")
	readClosedAfterEndpointResponse(t, conn3, br3)

	assert.EqualValues(t, 3, h.engine.Counters().AuthFailures,
		"each refused key attempt counts exactly one auth failure")
	assert.Empty(t, h.engine.LiveClients(), "no refused request reached the engine")
}

// TestRotateOpenWithoutKeysOnLoopback pins the open shape (design §4.7): a
// loopback listener without keys answers /rotate with no key parameter.
func TestRotateOpenWithoutKeysOnLoopback(t *testing.T) {
	h := newEndpointHarness(t, endpointOptions{})

	conn, br := dialFrom(t, h.addr)
	sendGet(t, conn, "/rotate", h.addr)
	_, status, payload := readJSONResponse(t, br)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, true, payload["ok"])
	assert.Equal(t, "per-ip", payload["mode"])
	assert.Equal(t, "127.0.0.2", payload["client"])
}

// TestRotateKeyFilterSetsRequesterPool pins the key pool effect (design
// §4.6): a successful DE-key rotate gives the requester a DE exit and sets
// the key's filter as the requester's pool.
func TestRotateKeyFilterSetsRequesterPool(t *testing.T) {
	h := newEndpointHarness(t, endpointOptions{
		keys: []RotateKey{{
			Key: "de-key",
			Pool: &pool.Selector{
				Service:   pool.ServiceAll,
				Countries: []string{"DE"},
			},
		}},
	})

	conn, br := dialFrom(t, h.addr)
	sendGet(t, conn, "/rotate?key=de-key", h.addr)
	_, status, payload := readJSONResponse(t, br)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, true, payload["ok"])

	clients := h.engine.LiveClients()
	require.Len(t, clients, 1, "the rotate created the requester's record")
	client := clients[0]
	assert.Equal(t, "127.0.0.2", client.Client)
	assert.Equal(t, "all/DE", client.Pool, "the key's filter is the requester's pool")
	assert.Equal(t, "pool-de-01", client.Node, "the exit is a DE node of the fixture")
	assert.Equal(t, "DE", client.Country)
	assert.EqualValues(t, 1, client.Rotations)
}

// TestRotateLocalTargetOnly pins the absolute-form classification (design
// §4.7): an absolute-form /rotate on another authority is an ordinary proxy
// request and is forwarded upstream, never answered locally.
func TestRotateLocalTargetOnly(t *testing.T) {
	h := newEndpointHarness(t, endpointOptions{
		keys: []RotateKey{{Key: "secret-1"}},
	})

	conn, br := dialFrom(t, h.addr)
	sendGet(t, conn, "http://forwarded.example/rotate?key=secret-1", "forwarded.example")
	_, status, body := readResponse(t, br)
	require.Equal(t, http.StatusOK, status, "the forward completed against the upstream")
	assert.Equal(t, "ok", string(body))

	attempts, _, headCount := h.up.counters()
	require.Equal(t, 1, attempts, "the request was forwarded upstream exactly once")
	require.Equal(t, 1, headCount, "the upstream recorded the forwarded head")
	forwarded := h.up.capturedHead(t)
	assert.Equal(t, "GET /rotate?key=secret-1 HTTP/1.1", forwarded.Line,
		"the upstream received the origin-form forward of the /rotate target")
	host, ok := headFieldValue(forwarded.Fields, "Host")
	require.True(t, ok)
	assert.Equal(t, "forwarded.example", host)
	// The forward is an ordinary per-ip hit: it creates the requester's
	// record on the engine's global pool. The key's filter must never have
	// reached the engine — the request was forwarded, not rotated.
	clients := h.engine.LiveClients()
	require.Len(t, clients, 1)
	assert.Equal(t, "all", clients[0].Pool, "the forwarded request carries no key effect")
	t.Logf("upstream record of the forward: %q with Host %q", forwarded.Line, host)
}

// TestRotateAbsoluteFormLocalAuthority pins the local absolute form (design
// §4.7): an absolute-form /rotate whose authority equals the local address
// of the connection is answered locally, with no upstream dial.
func TestRotateAbsoluteFormLocalAuthority(t *testing.T) {
	h := newEndpointHarness(t, endpointOptions{
		keys: []RotateKey{{Key: "secret-1"}},
	})

	conn, br := dialFrom(t, h.addr)
	sendGet(t, conn, "http://"+h.addr+"/rotate?key=secret-1", h.addr)
	_, status, payload := readJSONResponse(t, br)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, true, payload["ok"])

	attempts, _, _ := h.up.counters()
	assert.Zero(t, attempts, "a local /rotate never dials the upstream")
}

// TestRotateMalformedHostKeeps400 pins the origin-form Host rule (design
// §4.7): a malformed Host keeps today's 400 from the ordinary request path.
func TestRotateMalformedHostKeeps400(t *testing.T) {
	h := newEndpointHarness(t, endpointOptions{
		keys: []RotateKey{{Key: "secret-1"}},
	})

	conn, br := dialFrom(t, h.addr)
	sendRaw(t, conn, "GET /rotate?key=secret-1 HTTP/1.1\r\nHost: not a valid host\r\n\r\n")
	_, status, _ := readResponse(t, br)
	require.Equal(t, http.StatusBadRequest, status)
	readClosedAfterEndpointResponse(t, conn, br)
}

// TestRotateMissingHostClosesSilently pins the origin-form Host rule (design
// §4.7): a missing Host keeps today's silent close, exactly as for an
// ordinary request.
func TestRotateMissingHostClosesSilently(t *testing.T) {
	h := newEndpointHarness(t, endpointOptions{
		keys: []RotateKey{{Key: "secret-1"}},
	})

	conn, br := dialFrom(t, h.addr)
	sendRaw(t, conn, "GET /rotate?key=secret-1 HTTP/1.1\r\n\r\n")
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(2*time.Second)))
	buf := make([]byte, 64)
	n, err := br.Read(buf)
	assert.Zero(t, n, "no answer is written for a missing Host")
	require.ErrorIs(t, err, io.EOF, "the session closes without a response")
}

// TestRotateMethodNotGet405 pins the method gate (design §4.7): POST answers
// 405, a CONNECT-shaped /rotate never reaches the engine and keeps today's
// malformed-CONNECT answer.
func TestRotateMethodNotGet405(t *testing.T) {
	h := newEndpointHarness(t, endpointOptions{
		keys: []RotateKey{{Key: "secret-1"}},
	})

	conn, br := dialFrom(t, h.addr)
	sendRaw(t, conn, "POST /rotate HTTP/1.1\r\nHost: "+h.addr+"\r\nContent-Length: 0\r\n\r\n")
	_, status, payload := readJSONResponse(t, br)
	require.Equal(t, http.StatusMethodNotAllowed, status)
	requireJSONError(t, payload, "method not allowed")
	readClosedAfterEndpointResponse(t, conn, br)

	conn2, br2 := dialFrom(t, h.addr)
	sendRaw(t, conn2, "CONNECT /rotate HTTP/1.1\r\nHost: /rotate\r\n\r\n")
	_, status2, _ := readResponse(t, br2)
	require.Equal(t, http.StatusBadRequest, status2, "CONNECT is never a rotate request")
	readClosedAfterEndpointResponse(t, conn2, br2)

	assert.Empty(t, h.engine.LiveClients(), "neither attempt reached the engine")
	attempts, _, _ := h.up.counters()
	assert.Zero(t, attempts, "neither attempt dialled the upstream")
}

// TestRotateNotReady503 pins the readiness gate (design §4.7): while the
// pins are not applied the answer is 503 not ready with Retry-After.
func TestRotateNotReady503(t *testing.T) {
	h := newEndpointHarness(t, endpointOptions{
		keys: []RotateKey{{Key: "secret-1"}},
		coreFail: map[string]error{
			"rot_0->pool-de-01": errors.New("core: refused"),
		},
	})
	require.False(t, h.engine.PinsApplied(), "the failed pin leaves the generation unpinned")

	conn, br := dialFrom(t, h.addr)
	sendGet(t, conn, "/rotate?key=secret-1", h.addr)
	head, status, payload := readJSONResponse(t, br)
	require.Equal(t, http.StatusServiceUnavailable, status)
	requireJSONError(t, payload, "not ready")
	retry, ok := headFieldValue(head.Fields, "Retry-After")
	require.True(t, ok, "the not-ready answer carries Retry-After")
	assert.Equal(t, "1", retry)
	readClosedAfterEndpointResponse(t, conn, br)
}

// TestRotatePerHitMode409 pins the per-hit refusal (design §4.1, call 10):
// /rotate answers 409 in per-hit mode, after the key gate.
func TestRotatePerHitMode409(t *testing.T) {
	h := newEndpointHarness(t, endpointOptions{
		mode: ModePerHit,
		keys: []RotateKey{{Key: "secret-1"}},
	})

	conn, br := dialFrom(t, h.addr)
	sendGet(t, conn, "/rotate?key=secret-1", h.addr)
	_, status, payload := readJSONResponse(t, br)
	require.Equal(t, http.StatusConflict, status)
	requireJSONError(t, payload, "per-hit mode rotates on every hit")
	readClosedAfterEndpointResponse(t, conn, br)
}

// TestRotateKeyBeforeMode pins the answer order of /rotate (final review A
// F-4): with keys configured, a missing or wrong key answers 403 before the
// mode check — only a valid key reaches the per-hit 409.
func TestRotateKeyBeforeMode(t *testing.T) {
	h := newEndpointHarness(t, endpointOptions{
		mode: ModePerHit,
		keys: []RotateKey{{Key: "secret-1"}},
	})

	conn, br := dialFrom(t, h.addr)
	sendGet(t, conn, "/rotate", h.addr)
	_, status, payload := readJSONResponse(t, br)
	require.Equal(t, http.StatusForbidden, status, "a missing key is refused before the mode check")
	requireJSONError(t, payload, "forbidden")
	readClosedAfterEndpointResponse(t, conn, br)

	conn2, br2 := dialFrom(t, h.addr)
	sendGet(t, conn2, "/rotate?key=wrong", h.addr)
	_, status2, payload2 := readJSONResponse(t, br2)
	require.Equal(t, http.StatusForbidden, status2, "a wrong key is refused before the mode check")
	requireJSONError(t, payload2, "forbidden")
	readClosedAfterEndpointResponse(t, conn2, br2)

	conn3, br3 := dialFrom(t, h.addr)
	sendGet(t, conn3, "/rotate?key=secret-1", h.addr)
	_, status3, payload3 := readJSONResponse(t, br3)
	require.Equal(t, http.StatusConflict, status3, "only the right key reaches the per-hit refusal")
	requireJSONError(t, payload3, "per-hit mode rotates on every hit")
	readClosedAfterEndpointResponse(t, conn3, br3)

	assert.EqualValues(t, 2, h.engine.Counters().AuthFailures,
		"each refused key attempt counts exactly one auth failure")
	assert.Empty(t, h.engine.LiveClients(), "no refused request reached the engine")
}

// TestRotatePoolEmpty503 pins the empty-pool refusal (design §4.7): an empty
// pool fails closed with 503 pool empty and Retry-After.
func TestRotatePoolEmpty503(t *testing.T) {
	h := newEndpointHarness(t, endpointOptions{
		keys: []RotateKey{{
			Key: "xx-key",
			Pool: &pool.Selector{
				Service:   pool.ServiceAll,
				Countries: []string{"XX"},
			},
		}},
	})

	conn, br := dialFrom(t, h.addr)
	sendGet(t, conn, "/rotate?key=xx-key", h.addr)
	head, status, payload := readJSONResponse(t, br)
	require.Equal(t, http.StatusServiceUnavailable, status)
	requireJSONError(t, payload, "pool empty")
	retry, ok := headFieldValue(head.Fields, "Retry-After")
	require.True(t, ok, "the pool-empty answer carries Retry-After")
	assert.Equal(t, "1", retry)
	readClosedAfterEndpointResponse(t, conn, br)
	assert.Empty(t, h.engine.LiveClients(), "an empty pool removes the record it created")
}

// TestRotateResponseShape pins the success reply byte for byte (design
// §4.7): the exact one-line JSON, and client empty in common.
func TestRotateResponseShape(t *testing.T) {
	h := newEndpointHarness(t, endpointOptions{})

	conn, br := dialFrom(t, h.addr)
	sendGet(t, conn, "/rotate", h.addr)
	head, status, body := readResponse(t, br)
	require.Equal(t, http.StatusOK, status)
	contentType, ok := headFieldValue(head.Fields, "Content-Type")
	require.True(t, ok, "the success answer carries Content-Type")
	assert.Equal(t, "application/json", contentType)
	require.Equal(t, //nolint:testifylint // the exact wire bytes, field order included, are the contract
		`{"ok":true,"mode":"per-ip","client":"127.0.0.2","node":"pool-de-01","country":"DE","city":"Frankfurt","shared":false,"rotations":1}`+"\n",
		string(body),
		"the reply is the exact one-line JSON of design §4.7")
	t.Logf("produced per-ip reply: %s", strings.TrimSuffix(string(body), "\n"))

	common := newEndpointHarness(t, endpointOptions{mode: ModeCommon})
	conn2, br2 := dialFrom(t, common.addr)
	sendGet(t, conn2, "/rotate", common.addr)
	_, status2, body2 := readResponse(t, br2)
	require.Equal(t, http.StatusOK, status2)
	require.Equal(t, //nolint:testifylint // the exact wire bytes, field order included, are the contract
		`{"ok":true,"mode":"common","client":"","node":"pool-nl-01","country":"NL","city":"Amsterdam","shared":false,"rotations":1}`+"\n",
		string(body2),
		"the common reply carries the shared exit and an empty client")
}

// TestRotateTargetAndKeyNeverLogged pins the log rule (design §4.7, call 17):
// on success, 403, 405, 409 and the internal 500 the log carries neither the
// key in any form nor the /rotate target, while the internal outcome still
// logs the engine's error text (review m1).
func TestRotateTargetAndKeyNeverLogged(t *testing.T) {
	const (
		endpointKey       = "pl@in-key"
		endpointKeyEscape = "pl%40in-key"
	)
	h := newEndpointHarness(t, endpointOptions{
		keys: []RotateKey{{Key: endpointKey}},
	})

	conn, br := dialFrom(t, h.addr)
	sendGet(t, conn, "/rotate?key="+endpointKey, h.addr)
	_, status, _ := readResponse(t, br)
	require.Equal(t, http.StatusOK, status)

	conn2, br2 := dialFrom(t, h.addr)
	sendGet(t, conn2, "/rotate?key=wrong", h.addr)
	_, status2, _ := readResponse(t, br2)
	require.Equal(t, http.StatusForbidden, status2)

	conn3, br3 := dialFrom(t, h.addr)
	sendRaw(t, conn3, "POST /rotate HTTP/1.1\r\nHost: "+h.addr+"\r\nContent-Length: 0\r\n\r\n")
	_, status3, _ := readResponse(t, br3)
	require.Equal(t, http.StatusMethodNotAllowed, status3)

	perHit := newEndpointHarness(t, endpointOptions{
		mode: ModePerHit,
		keys: []RotateKey{{Key: endpointKey}},
	})
	conn4, br4 := dialFrom(t, perHit.addr)
	sendGet(t, conn4, "/rotate?key="+endpointKey, perHit.addr)
	_, status4, _ := readResponse(t, br4)
	require.Equal(t, http.StatusConflict, status4)

	// The internal outcome (review m1): a pin the core refuses answers 500,
	// reached on the third rotate of TestRotateEngineError500's setup — the
	// requester owns a slot and the move needs a pin no free slot holds.
	engineError := newEndpointHarness(t, endpointOptions{
		slots: 2,
		keys:  []RotateKey{{Key: endpointKey}},
		coreFail: map[string]error{
			"rot_0->pool-fr-01": errors.New("core: refused"),
		},
	})
	conn5, br5 := dialFrom(t, engineError.addr)
	sendGet(t, conn5, "/rotate?key="+endpointKey, engineError.addr)
	_, status5, _ := readResponse(t, br5)
	require.Equal(t, http.StatusOK, status5)
	sendGet(t, conn5, "/rotate?key="+endpointKey, engineError.addr)
	_, status6, _ := readResponse(t, br5)
	require.Equal(t, http.StatusOK, status6)
	sendGet(t, conn5, "/rotate?key="+endpointKey, engineError.addr)
	_, status7, _ := readResponse(t, br5)
	require.Equal(t, http.StatusInternalServerError, status7)

	assert.Contains(t, engineError.logs.String(), "rotate: exit is not ready",
		"the internal outcome logs the engine's error text")
	for _, log := range []string{h.logs.String(), perHit.logs.String(), engineError.logs.String()} {
		assert.NotContains(t, log, endpointKey, "the raw key never reaches the log")
		assert.NotContains(t, log, endpointKeyEscape, "the escaped key never reaches the log")
		assert.NotContains(t, log, "/rotate", "the request target never reaches the log")
	}
}

// TestRotateSuccessKeepsTheConnection pins the success keep-alive (call 31):
// a 200 on an HTTP/1.1 connection without Connection: close is followed by a
// second request on the same connection.
func TestRotateSuccessKeepsTheConnection(t *testing.T) {
	h := newEndpointHarness(t, endpointOptions{})

	conn, br := dialFrom(t, h.addr)
	sendGet(t, conn, "/rotate", h.addr)
	head, status, _ := readResponse(t, br)
	require.Equal(t, http.StatusOK, status)
	connection, ok := headFieldValue(head.Fields, "Connection")
	require.True(t, ok, "the success answer carries an explicit Connection field")
	assert.Equal(t, "keep-alive", connection)

	sendGet(t, conn, "/rotate", h.addr)
	_, status2, payload2 := readJSONResponse(t, br)
	require.Equal(t, http.StatusOK, status2, "the session loop went on after the first 200")
	assert.Equal(t, true, payload2["ok"])

	clients := h.engine.LiveClients()
	require.Len(t, clients, 1)
	assert.EqualValues(t, 2, clients[0].Rotations, "both rotates were engine calls")
}

// TestRotateRequestWithBodyClosesTheConnection pins the body rule (review
// M1): a /rotate whose head advertises a body is still rotated and answered
// 200 — the rotation itself is valid — but the answer carries
// Connection: close and the session ends after it, so the body the endpoint
// never reads can never be parsed as the next request on the connection.
func TestRotateRequestWithBodyClosesTheConnection(t *testing.T) {
	h := newEndpointHarness(t, endpointOptions{})

	tests := []struct {
		name string
		raw  string
	}{
		{
			name: "content length body",
			raw:  "GET /rotate HTTP/1.1\r\nHost: " + h.addr + "\r\nContent-Length: 5\r\n\r\nhello",
		},
		{
			name: "chunked body",
			raw:  "GET /rotate HTTP/1.1\r\nHost: " + h.addr + "\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn, br := dialFrom(t, h.addr)
			sendRaw(t, conn, tt.raw)
			head, status, payload := readJSONResponse(t, br)
			require.Equal(t, http.StatusOK, status, "the answer is the normal 200 line")
			assert.Equal(t, true, payload["ok"])
			connection, ok := headFieldValue(head.Fields, "Connection")
			require.True(t, ok, "the answer carries an explicit Connection field")
			assert.Equal(t, "close", connection, "a body-carrying request is answered with Connection: close")
			readClosedAfterUnreadBody(t, conn, br)

			attempts, _, _ := h.up.counters()
			assert.Zero(t, attempts, "no upstream dial happens for a local rotate with a body")
		})
	}
}

// TestRotateBodyShapedAsRequestIsNotExecuted pins the smuggle half of the
// body rule (review M1): a request body that is itself a complete request is
// never executed — the endpoint answers once and ends the connection, and
// the body's own request line never reaches the upstream.
func TestRotateBodyShapedAsRequestIsNotExecuted(t *testing.T) {
	h := newEndpointHarness(t, endpointOptions{})

	smuggled := "GET http://example.invalid/ HTTP/1.1\r\nHost: example.invalid\r\n\r\n"
	conn, br := dialFrom(t, h.addr)
	sendRaw(t, conn, "GET /rotate HTTP/1.1\r\nHost: "+h.addr+"\r\nContent-Length: "+
		strconv.Itoa(len(smuggled))+"\r\n\r\n"+smuggled)
	head, status, payload := readJSONResponse(t, br)
	require.Equal(t, http.StatusOK, status, "exactly one status line is answered: the rotate's own 200")
	assert.Equal(t, true, payload["ok"])
	connection, ok := headFieldValue(head.Fields, "Connection")
	require.True(t, ok)
	assert.Equal(t, "close", connection)
	readClosedAfterUnreadBody(t, conn, br)

	attempts, _, _ := h.up.counters()
	assert.Zero(t, attempts, "the body is never executed as a second proxied request")
}

// TestProxyAuthRotateDoesNotGrantProxyAccess pins the access separation
// (design §4.8, review focus 4): /rotate is answered without the proxy pair
// and a proxy request that follows on the same connection without the pair
// still gets 407.
func TestProxyAuthRotateDoesNotGrantProxyAccess(t *testing.T) {
	h := newEndpointHarness(t, endpointOptions{
		keys:     []RotateKey{{Key: "secret-1"}},
		authUser: "proxy-user",
		authPass: "proxy-pass",
	})

	conn, br := dialFrom(t, h.addr)
	sendGet(t, conn, "/rotate?key=secret-1", h.addr)
	_, status, payload := readJSONResponse(t, br)
	require.Equal(t, http.StatusOK, status, "/rotate neither requires nor grants the pair")
	assert.Equal(t, true, payload["ok"])

	sendGet(t, conn, "http://example.com/hello", "example.com")
	head, status2, _ := readResponse(t, br)
	require.Equal(t, http.StatusProxyAuthRequired, status2,
		"the proxy request without the pair is refused after a successful /rotate")
	challenge, ok := headFieldValue(head.Fields, "Proxy-Authenticate")
	require.True(t, ok)
	assert.Equal(t, `Basic realm="assay-rotate"`, challenge)
	readClosedAfterEndpointResponse(t, conn, br)

	attempts, _, _ := h.up.counters()
	assert.Zero(t, attempts, "nothing was dialled upstream: /rotate locally, the proxy refused")
}

// TestRotateEngineError500 pins the residual error mapping (design §4.7): an
// engine error that is neither the empty pool nor the not-ready gate answers
// 500 internal. The rotation pin failure is that error: the requester's move
// needs a pin and the core refuses it.
func TestRotateEngineError500(t *testing.T) {
	h := newEndpointHarness(t, endpointOptions{
		slots: 2,
		coreFail: map[string]error{
			"rot_0->pool-fr-01": errors.New("core: refused"),
		},
	})

	conn, br := dialFrom(t, h.addr)
	// One connection, three rotates: the first assigns the requester's first
	// exit, the second moves to the spare, the third needs a pin for a node
	// no free slot holds — and the failed pin answers 500 and closes.
	sendGet(t, conn, "/rotate", h.addr)
	_, status, _ := readResponse(t, br)
	require.Equal(t, http.StatusOK, status)

	sendGet(t, conn, "/rotate", h.addr)
	_, status2, _ := readResponse(t, br)
	require.Equal(t, http.StatusOK, status2)

	sendGet(t, conn, "/rotate", h.addr)
	_, status3, payload3 := readJSONResponse(t, br)
	require.Equal(t, http.StatusInternalServerError, status3)
	requireJSONError(t, payload3, "internal")
	readClosedAfterEndpointResponse(t, conn, br)
}

// TestSameAuthorityNormalization pins the authority comparison helper: IPs
// unmapped and rendered as text, names lower-cased, a missing port taken as
// 80, a non-TCP local address never matching.
func TestSameAuthorityNormalization(t *testing.T) {
	local := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 18080}
	assert.True(t, sameAuthority("127.0.0.1:18080", local))
	assert.False(t, sameAuthority("127.0.0.1", local),
		"a missing authority port means 80, not the listener's port")
	assert.True(t, sameAuthority("127.0.0.1", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 80}),
		"a missing authority port is taken as 80")
	assert.False(t, sameAuthority("127.0.0.1:80", local), "a different port never matches")
	assert.False(t, sameAuthority("example.com:18080", local), "a name never matches an IP address")
	assert.False(t, sameAuthority("EXAMPLE.com:80", &net.TCPAddr{IP: net.IPv4(93, 184, 216, 34), Port: 80}),
		"a name never matches an IP address, in any case")
	assert.Equal(t, "example.com", authorityHostText("EXAMPLE.com"), "names normalize lower-cased")

	v6 := &net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 80}
	assert.True(t, sameAuthority("[2001:db8::1]:80", v6))
	assert.True(t, sameAuthority("[2001:db8::1]", v6), "a bracketed literal without a port is 80")

	mapped := &net.TCPAddr{IP: net.ParseIP("::ffff:127.0.0.1"), Port: 18080}
	assert.True(t, sameAuthority("127.0.0.1:18080", mapped), "the local IP is compared unmapped")

	assert.False(t, sameAuthority("127.0.0.1:18080", &net.UnixAddr{Name: "/tmp/s"}), "a non-TCP address never matches")
}

// TestSplitTargetPathClassification pins the target classifier: origin-form
// targets carry no authority, absolute-form http targets carry their request
// URI and authority, everything else is not a rotate target.
func TestSplitTargetPathClassification(t *testing.T) {
	path, authority, ok := splitTargetPath("/rotate?key=K")
	assert.True(t, ok)
	assert.Equal(t, "/rotate?key=K", path)
	assert.Empty(t, authority, "an origin-form target carries no authority")

	path, authority, ok = splitTargetPath("http://127.0.0.1:18080/rotate?key=K")
	assert.True(t, ok)
	assert.Equal(t, "/rotate?key=K", path)
	assert.Equal(t, "127.0.0.1:18080", authority)

	path, authority, ok = splitTargetPath("http://example.com")
	assert.True(t, ok)
	assert.Equal(t, "/", path, "an absolute URL without a path is the root")
	assert.Equal(t, "example.com", authority)

	_, _, ok = splitTargetPath("https://example.com/rotate")
	assert.False(t, ok, "a non-http scheme is an ordinary request")
	_, _, ok = splitTargetPath("example.com/rotate")
	assert.False(t, ok, "a bare authority form is an ordinary request")
	_, _, ok = splitTargetPath("not a target")
	assert.False(t, ok, "an unparseable target is an ordinary request")
}

// TestRotateKeyMatchesCombinesAfterTheLoop pins the key comparison (design
// §4.7): every configured key is compared in constant time and the results
// are combined only after the loop; the key is verbatim, never trimmed or
// case-folded.
func TestRotateKeyMatchesCombinesAfterTheLoop(t *testing.T) {
	keys := []RotateKey{
		{Key: "first"},
		{Key: "second", Pool: &pool.Selector{Service: pool.ServiceAll, Countries: []string{"DE"}}},
		{Key: "third"},
	}

	sel, ok := rotateKeyMatches(keys, "second")
	require.True(t, ok)
	require.NotNil(t, sel)
	assert.Equal(t, []string{"DE"}, sel.Countries, "the matched key's filter is returned")

	sel, ok = rotateKeyMatches(keys, "first")
	require.True(t, ok)
	assert.Nil(t, sel, "a key without a filter selects the engine's pool")

	_, ok = rotateKeyMatches(keys, "SECOND")
	assert.False(t, ok, "the key is case-sensitive")
	_, ok = rotateKeyMatches(keys, " second")
	assert.False(t, ok, "the key is never trimmed")
	_, ok = rotateKeyMatches(keys, "")
	assert.False(t, ok, "an empty presentation matches nothing")
}

// TestRotateJSONWriterPinsTheWire pins the JSON status writer: fixed fields,
// one-line body, Connection: close by default and the caller's Connection
// field winning when extra carries one.
func TestRotateJSONWriterPinsTheWire(t *testing.T) {
	var out strings.Builder
	err := (&Server{}).writeJSONStatus(&out, http.StatusForbidden, "Forbidden", nil, rotateError{Error: "forbidden"})
	require.NoError(t, err)
	require.Equal(t,
		"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: 33\r\nConnection: close\r\n\r\n"+
			`{"ok":false,"error":"forbidden"}`+"\n",
		out.String(),
		"the refusal wire form is fixed")

	out.Reset()
	extra := []HeaderField{{Name: "Connection", Value: "keep-alive"}}
	err = (&Server{}).writeJSONStatus(&out, http.StatusOK, "OK", extra, rotateReply{OK: true, Mode: ModePerIP})
	require.NoError(t, err)
	assert.Contains(t, out.String(), "Connection: keep-alive\r\n", "the caller's Connection field wins")
	assert.NotContains(t, out.String(), "Connection: close", "no default close beside the caller's field")
}
