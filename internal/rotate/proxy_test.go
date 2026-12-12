package rotate

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"assay/internal/config"
	"assay/internal/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeReply is one scripted origin response. rawBody is written verbatim after
// the fields (used for chunked framing); body is sent with Content-Length.
type fakeReply struct {
	status  int
	fields  []HeaderField
	body    string
	rawBody string
	chunked bool
}

func (r fakeReply) raw() []byte {
	status := r.status
	if status == 0 {
		status = http.StatusOK
	}
	var b strings.Builder
	fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", status, http.StatusText(status))
	for _, field := range r.fields {
		fmt.Fprintf(&b, "%s: %s\r\n", field.Name, field.Value)
	}
	switch {
	case r.chunked:
		b.WriteString("Transfer-Encoding: chunked\r\n\r\n")
		b.WriteString(r.rawBody)
	case r.rawBody != "":
		b.WriteString("\r\n")
		b.WriteString(r.rawBody)
	default:
		fmt.Fprintf(&b, "Content-Length: %d\r\n\r\n", len(r.body))
		b.WriteString(r.body)
	}
	return []byte(b.String())
}

// fakeUpstream is the in-rot HTTP proxy as a Dial seam: every Dial is one
// fresh upstream tunnel, exactly like the production path.
type fakeUpstream struct {
	mu       sync.Mutex
	dials    []string
	connect  []*Head
	heads    []*Head
	bodies   [][]byte
	attempts int
	script   func(attempt int, head *Head, body []byte) fakeReply
	tunnel   func(attempt int, conn net.Conn, br *bufio.Reader, target string)
	dialErr  func(attempt int) error
}

func (f *fakeUpstream) dial(_ context.Context, network, address string) (net.Conn, error) {
	f.mu.Lock()
	attempt := f.attempts
	f.attempts++
	f.dials = append(f.dials, network+"|"+address)
	dialErr := f.dialErr
	f.mu.Unlock()
	if dialErr != nil {
		if err := dialErr(attempt); err != nil {
			return nil, err
		}
	}
	proxySide, upstreamSide := net.Pipe()
	go f.serve(upstreamSide, attempt)
	return proxySide, nil
}

func (f *fakeUpstream) serve(conn net.Conn, attempt int) {
	defer func() { _ = conn.Close() }()
	br := bufio.NewReader(conn)
	_, connectHead, err := readRawHead(br)
	if err != nil {
		return
	}
	f.mu.Lock()
	f.connect = append(f.connect, connectHead)
	tunnel := f.tunnel
	f.mu.Unlock()

	if _, err = conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
		return
	}
	if tunnel != nil {
		tunnel(attempt, conn, br, connectHead.Line)
		return
	}

	_, head, err := readRawHead(br)
	if err != nil {
		return
	}
	framing, err := requestFraming(head)
	if err != nil {
		return
	}
	body, err := readRawBody(br, framing)
	if err != nil {
		return
	}
	f.mu.Lock()
	f.heads = append(f.heads, head)
	f.bodies = append(f.bodies, body)
	script := f.script
	f.mu.Unlock()

	reply := fakeReply{status: http.StatusOK, body: "ok"}
	if script != nil {
		reply = script(attempt, head, body)
	}
	_, _ = conn.Write(reply.raw())
}

func (f *fakeUpstream) counters() (int, int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.attempts, len(f.connect), len(f.heads)
}

func (f *fakeUpstream) lastConnect(t *testing.T) *Head {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	require.NotEmpty(t, f.connect)
	return f.connect[len(f.connect)-1]
}

func (f *fakeUpstream) capturedHead(t *testing.T) *Head {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	require.NotEmpty(t, f.heads)
	return f.heads[0]
}

func (f *fakeUpstream) capturedBody(t *testing.T, index int) []byte {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	require.Greater(t, len(f.bodies), index)
	return append([]byte(nil), f.bodies[index]...)
}

// readRawBody consumes exactly one request body per its framing and returns
// the bytes as received (chunk framing included).
func readRawBody(br *bufio.Reader, framing bodyFraming) ([]byte, error) {
	var buf bytes.Buffer
	switch framing.mode {
	case framingNone:
		return nil, nil
	case framingContentLength:
		if framing.length == 0 {
			return nil, nil
		}
		body := make([]byte, framing.length)
		if _, err := io.ReadFull(br, body); err != nil {
			return nil, err
		}
		return body, nil
	case framingChunked:
		if err := copyChunked(&buf, br); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	case framingClose:
		if _, err := io.Copy(&buf, br); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	}
	return nil, fmt.Errorf("readRawBody: unknown framing mode %d", framing.mode)
}

type safeLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *safeLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *safeLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

type proxyHarness struct {
	client   net.Conn
	clientBR *bufio.Reader
	engine   *Engine
	core     *engineFakeCore
	upstream *fakeUpstream
	logs     *safeLog
}

func testNodes(count int) []model.SelectedNode {
	nodes := make([]model.SelectedNode, 0, count)
	for i := range count {
		nodes = append(nodes, engineNode(fmt.Sprintf("pool-test-%02d", i+1), fmt.Sprintf("key-%d", i), float64(10*(i+1))))
	}
	return nodes
}

// testProxyConfig is the baseline [rotate] block for handler tests; individual
// tests override only what they pin.
func testProxyConfig() config.RotateConfig {
	return config.RotateConfig{
		Slots:             2,
		MaxConns:          8,
		InternalPort:      10812,
		AcquireTimeout:    config.Duration{Duration: time.Second},
		DialTimeout:       config.Duration{Duration: 2 * time.Second},
		HandshakeTimeout:  config.Duration{Duration: 5 * time.Second},
		IdleTimeout:       config.Duration{Duration: 5 * time.Second},
		SilentSwap:        true,
		MaxRetries:        3,
		RetryDeadline:     config.Duration{Duration: time.Minute},
		MaxReplayBody:     config.ByteSize{Bytes: 1 << 20},
		InspectBody:       config.ByteSize{Bytes: 64 << 10},
		OpaqueRetryBuffer: config.ByteSize{Bytes: 16 << 10},
	}
}

func newProxyHarness(
	t *testing.T,
	cfg config.RotateConfig,
	triggers []Trigger,
	nodes []model.SelectedNode,
	up *fakeUpstream,
	opts ServerOptions,
) *proxyHarness {
	t.Helper()
	slots := cfg.Slots
	if slots == 0 {
		slots = 2
	}
	core := &engineFakeCore{}
	engine := engineNew(t, core, slots, time.Second)
	if nodes == nil {
		nodes = testNodes(slots)
	}
	engine.Update(engineSelection(nodes...), nil, nil)

	logs := &safeLog{}
	opts.LogOut = logs
	opts.Dial = up.dial
	server := NewServer(engine, cfg, triggers, opts)

	serverConn, clientConn := net.Pipe()
	harness := &proxyHarness{
		client:   clientConn,
		clientBR: bufio.NewReader(clientConn),
		engine:   engine,
		core:     core,
		upstream: up,
		logs:     logs,
	}
	go server.ServeHTTP(context.Background(), serverConn)
	t.Cleanup(func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
	})
	return harness
}

func (h *proxyHarness) send(t *testing.T, raw string) {
	t.Helper()
	_ = h.client.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := io.WriteString(h.client, raw)
	require.NoError(t, err)
}

// readResponse reads one full response: the parsed head, status and the
// Content-Length/chunked/close body. Chunked bodies are decoded for assertions.
func readResponse(t *testing.T, br *bufio.Reader) (*Head, int, []byte) {
	t.Helper()
	_, head, err := readRawHead(br)
	require.NoError(t, err)
	status, err := headStatus(head.Line)
	require.NoError(t, err)
	body := readDecodedBody(t, br, head, status)
	return head, status, body
}

func readDecodedBody(t *testing.T, br *bufio.Reader, head *Head, status int) []byte {
	t.Helper()
	framing, err := responseFraming(head, status, "GET")
	require.NoError(t, err)
	switch framing.mode {
	case framingNone:
		return nil
	case framingContentLength:
		body := make([]byte, framing.length)
		_, err := io.ReadFull(br, body)
		require.NoError(t, err)
		return body
	case framingChunked:
		var buf bytes.Buffer
		require.NoError(t, copyChunkedDecoded(&buf, br))
		return buf.Bytes()
	case framingClose:
		var buf bytes.Buffer
		_, err := io.Copy(&buf, br)
		require.NoError(t, err)
		return buf.Bytes()
	}
	return nil
}

func headFieldValue(fields []HeaderField, name string) (string, bool) {
	for _, field := range fields {
		if strings.EqualFold(field.Name, name) {
			return field.Value, true
		}
	}
	return "", false
}

func basicProxyAuth(t *testing.T, user, pass string) string {
	t.Helper()
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

// TestHTTPForwardKeepAlive pins the plain path: two requests on one client
// connection reuse one lazily acquired slot but open a fresh upstream CONNECT
// each, and the proxy keeps the client connection alive.
func TestHTTPForwardKeepAlive(t *testing.T) {
	up := &fakeUpstream{script: func(attempt int, _ *Head, _ []byte) fakeReply {
		return fakeReply{status: http.StatusOK, body: fmt.Sprintf("body-%d", attempt)}
	}}
	cfg := testProxyConfig()
	harness := newProxyHarness(t, cfg, nil, nil, up, ServerOptions{})

	harness.send(t, "GET http://example.com/hello HTTP/1.1\r\nHost: example.com\r\n\r\n")
	_, status, body := readResponse(t, harness.clientBR)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, "body-0", string(body))

	harness.send(t, "GET http://example.com/second HTTP/1.1\r\nHost: example.com\r\n\r\n")
	_, status, body = readResponse(t, harness.clientBR)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, "body-1", string(body))

	attempts, connects, _ := up.counters()
	assert.Equal(t, 2, attempts)
	assert.Equal(t, 2, connects, "each plain request opens its own upstream tunnel")
	assert.Equal(t, uint64(1), harness.engine.counters.Acquires.Load(),
		"the slot is acquired once per client connection")

	first := up.capturedHead(t)
	assert.Equal(t, "GET /hello HTTP/1.1", first.Line, "the upstream sees origin-form")
	host, ok := headFieldValue(first.Fields, "Host")
	require.True(t, ok)
	assert.Equal(t, "example.com", host)

	_ = harness.client.Close()
	require.Eventually(t, func() bool {
		return harness.engine.counters.Releases.Load() == 1
	}, time.Second, 10*time.Millisecond, "closing the session releases the slot")
}

// TestConnectTunnel pins the CONNECT path: an honest upstream 200 becomes the
// client's `200 Connection established`, then bytes relay both ways.
func TestConnectTunnel(t *testing.T) {
	up := &fakeUpstream{tunnel: func(_ int, conn net.Conn, br *bufio.Reader, _ string) {
		_, _ = io.Copy(conn, br)
	}}
	cfg := testProxyConfig()
	harness := newProxyHarness(t, cfg, nil, nil, up, ServerOptions{})

	harness.send(t, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	_, status := readResponseHeadOnly(t, harness.clientBR)
	require.Equal(t, http.StatusOK, status)

	_, err := io.WriteString(harness.client, "ping")
	require.NoError(t, err)
	echo := make([]byte, 4)
	_, err = io.ReadFull(harness.clientBR, echo)
	require.NoError(t, err)
	assert.Equal(t, "ping", string(echo))

	connect := up.lastConnect(t)
	assert.Equal(t, "CONNECT example.com:443 HTTP/1.1", connect.Line)
	auth, ok := headFieldValue(connect.Fields, "Proxy-Authorization")
	require.True(t, ok, "the upstream CONNECT carries the slot credentials")
	require.True(t, strings.HasPrefix(auth, "Basic "))
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(auth, "Basic "))
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(string(decoded), "rot-0:"), "slot user is the inbound account")
}

// TestNoForwardedHeaders pins that no forwarding header is synthesized.
func TestNoForwardedHeaders(t *testing.T) {
	up := &fakeUpstream{}
	cfg := testProxyConfig()
	harness := newProxyHarness(t, cfg, nil, nil, up, ServerOptions{})

	harness.send(t, "GET http://example.com/x HTTP/1.1\r\nHost: example.com\r\nX-Test: 1\r\n\r\n")
	_, status, _ := readResponse(t, harness.clientBR)
	require.Equal(t, http.StatusOK, status)

	head := up.capturedHead(t)
	for _, injected := range []string{"Via", "Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
		_, present := headFieldValue(head.Fields, injected)
		assert.False(t, present, "%s must never be added", injected)
	}
	host, ok := headFieldValue(head.Fields, "Host")
	require.True(t, ok)
	assert.Equal(t, "example.com", host)
}

// TestExhaustion503 pins the fast, fail-closed exhaustion answer: 503 with
// Retry-After, a short body, and no upstream dial at all.
func TestExhaustion503(t *testing.T) {
	up := &fakeUpstream{}
	cfg := testProxyConfig()
	harness := newProxyHarness(t, cfg, nil, []model.SelectedNode{}, up, ServerOptions{})

	harness.send(t, "GET http://example.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n")
	head, status, body := readResponse(t, harness.clientBR)
	require.Equal(t, http.StatusServiceUnavailable, status)
	retryAfter, ok := headFieldValue(head.Fields, "Retry-After")
	require.True(t, ok)
	assert.Equal(t, "1", retryAfter)
	assert.NotEmpty(t, body)
	attempts, _, _ := up.counters()
	assert.Zero(t, attempts, "exhaustion must never reach an upstream")
}

// TestHopByHopStrippedOnly pins that exactly the hop-by-hop set and the
// Connection-named fields are stripped from the forwarded head.
func TestHopByHopStrippedOnly(t *testing.T) {
	up := &fakeUpstream{}
	cfg := testProxyConfig()
	harness := newProxyHarness(t, cfg, nil, nil, up, ServerOptions{})

	harness.send(t, "GET http://example.com/x HTTP/1.1\r\n"+
		"Host: example.com\r\n"+
		"Connection: X-Hop\r\n"+
		"X-Hop: gone\r\n"+
		"Proxy-Connection: keep-alive\r\n"+
		"Keep-Alive: timeout=5\r\n"+
		"TE: trailers\r\n"+
		"Trailer: X-T\r\n"+
		"Upgrade: h2c\r\n"+
		"Proxy-Authorization: Basic Z2FyYmFnZQ==\r\n"+
		"X-Keep: yes\r\n\r\n")
	_, status, _ := readResponse(t, harness.clientBR)
	require.Equal(t, http.StatusOK, status)

	head := up.capturedHead(t)
	names := headFieldNames(head.Fields)
	assert.Equal(t, []string{"Host", "X-Keep"}, names,
		"only the fixed hop-by-hop set and Connection-named fields disappear")
}

// TestChunkedFramingByteEquality pins that chunk sizes and extensions are
// relayed verbatim and the framing header is preserved.
func TestChunkedFramingByteEquality(t *testing.T) {
	const rawChunks = "4;ext=1\r\nbody\r\n3\r\nend\r\n0\r\n\r\n"
	up := &fakeUpstream{script: func(int, *Head, []byte) fakeReply {
		return fakeReply{status: http.StatusOK, body: "ok"}
	}}
	cfg := testProxyConfig()
	harness := newProxyHarness(t, cfg, nil, nil, up, ServerOptions{})

	harness.send(t, "POST http://example.com/up HTTP/1.1\r\nHost: example.com\r\n"+
		"Transfer-Encoding: chunked\r\n\r\n"+rawChunks)
	_, status, _ := readResponse(t, harness.clientBR)
	require.Equal(t, http.StatusOK, status)

	head := up.capturedHead(t)
	te, ok := headFieldValue(head.Fields, "Transfer-Encoding")
	require.True(t, ok, "the chunked framing header must survive")
	assert.Equal(t, "chunked", te)
	assert.Equal(t, []byte(rawChunks), up.capturedBody(t, 0),
		"chunk sizes and extensions reach the origin byte for byte")
}

// TestProxyAuthorizationRequired pins the 407 challenge and that the client's
// credential is never forwarded upstream.
func TestProxyAuthorizationRequired(t *testing.T) {
	up := &fakeUpstream{}
	cfg := testProxyConfig()
	cfg.Username = "u"
	cfg.Password = "p"

	unauthenticated := newProxyHarness(t, cfg, nil, nil, up, ServerOptions{})
	unauthenticated.send(t, "GET http://example.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n")
	head, status := readResponseHeadOnly(t, unauthenticated.clientBR)
	require.Equal(t, http.StatusProxyAuthRequired, status)
	challenge, ok := headFieldValue(head.Fields, "Proxy-Authenticate")
	require.True(t, ok)
	assert.Equal(t, `Basic realm="assay"`, challenge)
	attempts, _, _ := up.counters()
	assert.Zero(t, attempts, "a rejected credential never reaches an upstream")

	authenticated := newProxyHarness(t, cfg, nil, nil, up, ServerOptions{})
	authenticated.send(t, "GET http://example.com/x HTTP/1.1\r\nHost: example.com\r\n"+
		"Proxy-Authorization: "+basicProxyAuth(t, "u", "p")+"\r\n\r\n")
	_, authenticatedStatus, _ := readResponse(t, authenticated.clientBR)
	require.Equal(t, http.StatusOK, authenticatedStatus)
	forwarded := up.capturedHead(t)
	_, present := headFieldValue(forwarded.Fields, "Proxy-Authorization")
	assert.False(t, present, "the client's proxy credential is never forwarded")
}

func readResponseHeadOnly(t *testing.T, br *bufio.Reader) (*Head, int) {
	t.Helper()
	_, head, err := readRawHead(br)
	require.NoError(t, err)
	status, err := headStatus(head.Line)
	require.NoError(t, err)
	return head, status
}

// TestHTTP2Preface505 pins the prior-knowledge h2 preface answer.
func TestHTTP2Preface505(t *testing.T) {
	up := &fakeUpstream{}
	cfg := testProxyConfig()
	harness := newProxyHarness(t, cfg, nil, nil, up, ServerOptions{})

	harness.send(t, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
	head, status := readResponseHeadOnly(t, harness.clientBR)
	require.Equal(t, http.StatusHTTPVersionNotSupported, status)
	_ = head
	_, _, attempts := up.counters()
	assert.Zero(t, attempts)
}

// TestFreshUpstreamTunnelPerRequest counts the upstream tunnels explicitly.
func TestFreshUpstreamTunnelPerRequest(t *testing.T) {
	up := &fakeUpstream{}
	cfg := testProxyConfig()
	harness := newProxyHarness(t, cfg, nil, nil, up, ServerOptions{})

	for i := range 2 {
		harness.send(t, fmt.Sprintf("GET http://example.com/%d HTTP/1.1\r\nHost: example.com\r\n\r\n", i))
		_, status, _ := readResponse(t, harness.clientBR)
		require.Equal(t, http.StatusOK, status)
	}

	attempts, connects, _ := up.counters()
	assert.Equal(t, 2, attempts)
	assert.Equal(t, 2, connects)
	up.mu.Lock()
	defer up.mu.Unlock()
	for i, connect := range up.connect {
		assert.Equal(t, "CONNECT example.com:80 HTTP/1.1", connect.Line, "connect %d", i)
	}
}
