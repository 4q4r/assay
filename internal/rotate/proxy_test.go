package rotate

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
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
	// tcp gives every Dial a buffered loopback socket instead of an unbuffered
	// net.Pipe. The steady-session tests need it: crypto/tls's closeNotify
	// writes the alert under its own 5 s write deadline, and on a pipe that
	// write blocks behind an origin response in flight until that deadline,
	// which outlives the test's observation window. A socket buffers the alert,
	// as it does in production.
	tcp bool
}

func (f *fakeUpstream) dial(ctx context.Context, network, address string) (net.Conn, error) {
	f.mu.Lock()
	attempt := f.attempts
	f.attempts++
	f.dials = append(f.dials, network+"|"+address)
	dialErr := f.dialErr
	tcp := f.tcp
	f.mu.Unlock()
	if dialErr != nil {
		if err := dialErr(attempt); err != nil {
			return nil, err
		}
	}
	var proxySide, upstreamSide net.Conn
	if tcp {
		var err error
		proxySide, upstreamSide, err = tcpConnPair(ctx)
		if err != nil {
			return nil, err
		}
	} else {
		proxySide, upstreamSide = net.Pipe()
	}
	go f.serve(upstreamSide, attempt)
	return proxySide, nil
}

// tcpConnPair returns the two ends of a loopback TCP connection.
func tcpConnPair(ctx context.Context) (net.Conn, net.Conn, error) {
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = listener.Close() }()
	type accepted struct {
		conn net.Conn
		err  error
	}
	ch := make(chan accepted, 1)
	go func() {
		conn, err := listener.Accept()
		ch <- accepted{conn: conn, err: err}
	}()
	client, err := (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
	if err != nil {
		return nil, nil, err
	}
	pair := <-ch
	if pair.err != nil {
		_ = client.Close()
		return nil, nil, pair.err
	}
	return client, pair.conn, nil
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
	server   *Server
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

// startProxyHandler runs one ServeHTTP session and reports when it returns.
// Every upstream-reader acquire and release runs on the handler goroutine: the
// CONNECT paths borrow in openTunnel and release in relayTunnel, the forward
// paths release before they return, and the rotation callback runs synchronously
// inside the handler. The free list is process-wide, so a handler that outlives
// its test can release a reader into the list while the next test measures it.
// Test cleanups therefore join their handlers before the test returns.
func startProxyHandler(server *Server, conn net.Conn) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		server.ServeHTTP(context.Background(), conn)
	}()
	return done
}

// joinProxyHandler fails the test when a proxy handler outlives its connection:
// the handler must be gone before the test stops being the only owner of the
// process-wide upstream reader free list.
func joinProxyHandler(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Errorf("the proxy handler did not return after its connection closed")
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
	if opts.Dial == nil {
		opts.Dial = up.dial
	}
	server := NewServer(engine, cfg, triggers, opts)

	serverConn, clientConn := net.Pipe()
	harness := &proxyHarness{
		client:   clientConn,
		clientBR: bufio.NewReader(clientConn),
		engine:   engine,
		core:     core,
		upstream: up,
		logs:     logs,
		server:   server,
	}
	handlerDone := startProxyHandler(server, serverConn)
	t.Cleanup(func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
		joinProxyHandler(t, handlerDone)
	})
	return harness
}

func (h *proxyHarness) send(t *testing.T, raw string) {
	t.Helper()
	_ = h.client.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := io.WriteString(h.client, raw)
	require.NoError(t, err)
}

// copyChunkedDecoded relays only the chunk data (framing removed). Tests use it
// to decode a scripted chunked response.
func copyChunkedDecoded(dst io.Writer, src *bufio.Reader) error {
	for {
		line, err := readChunkLine(src)
		if err != nil {
			return err
		}
		size, err := parseChunkSize(line)
		if err != nil {
			return err
		}
		if size == 0 {
			return copyTrailers(io.Discard, src)
		}
		if _, err = io.CopyN(dst, src, size); err != nil {
			return err
		}
		if err = requireChunkCRLF(src); err != nil {
			return err
		}
	}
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

// TestHeadFieldValueFirstDuplicateWins pins the pair of guarantees around
// duplicate fields: the parser keeps every value in wire order, while
// headFieldValue deliberately answers with the first one. The two values differ
// so a swapped or reordered result cannot pass.
func TestHeadFieldValueFirstDuplicateWins(t *testing.T) {
	head := mustReadHead(t, "GET / HTTP/1.1\r\nHost: first.example\r\nHost: second.example\r\n\r\n")
	require.Len(t, head.Fields, 2, "the parser retains every duplicate")
	assert.Equal(t, HeaderField{Name: "Host", Value: "first.example"}, head.Fields[0], "wire order is preserved")
	assert.Equal(t, HeaderField{Name: "Host", Value: "second.example"}, head.Fields[1], "wire order is preserved")
	value, ok := headFieldValue(head.Fields, "host")
	require.True(t, ok)
	assert.Equal(t, "first.example", value, "the consumer answers with the first value in wire order")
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

// TestHTTPSConnectIsOpaqueTunnel pins the interception removal: a CONNECT to
// port 443 is an opaque tunnel. Client bytes reach the upstream and upstream
// bytes reach the client byte for byte, no interception event is logged, and
// the state directory that used to receive the interception CA gets no ca.pem.
func TestHTTPSConnectIsOpaqueTunnel(t *testing.T) {
	stateDir := t.TempDir()
	clientBytes := make([]byte, 4096)
	for i := range clientBytes {
		clientBytes[i] = byte(i*7 + 3)
	}
	originBytes := make([]byte, 8192)
	for i := range originBytes {
		originBytes[i] = byte(i*13 + 11)
	}
	received := make(chan []byte, 1)
	up := &fakeUpstream{tunnel: func(_ int, conn net.Conn, br *bufio.Reader, _ string) {
		got := make([]byte, len(clientBytes))
		_, _ = io.ReadFull(br, got)
		received <- got
		_, _ = conn.Write(originBytes)
	}}
	harness := newProxyHarness(t, testProxyConfig(), nil, nil, up, ServerOptions{})
	// The interception CA was created in the engine's state directory. The
	// harness engine starts without one, so the test points it at an empty
	// directory before the first byte.
	harness.engine.cfg.StateFileDir = stateDir

	harness.send(t, "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n")
	_, status := readResponseHeadOnly(t, harness.clientBR)
	require.Equal(t, http.StatusOK, status)

	harness.send(t, string(clientBytes))
	_ = harness.client.SetReadDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, len(originBytes))
	_, err := io.ReadFull(harness.clientBR, got)
	require.NoError(t, err)
	assert.Equal(t, originBytes, got, "upstream bytes reach the client unchanged")

	select {
	case relayed := <-received:
		assert.Equal(t, clientBytes, relayed, "client bytes reach the upstream unchanged")
	case <-time.After(5 * time.Second):
		t.Fatal("the client bytes never reached the upstream")
	}

	assert.NotContains(t, harness.logs.String(), "event=intercept")
	entries, err := os.ReadDir(stateDir)
	require.NoError(t, err)
	assert.Empty(t, entries, "the state directory receives no ca.pem")
}

// wireRecorder tees every byte the proxy writes into the upstream tunnel, so a
// test can compare the CONNECT head on the wire with the exact bytes the
// previous per-request formatter produced.
type wireRecorder struct {
	net.Conn

	mu     sync.Mutex
	record bytes.Buffer
}

func (r *wireRecorder) Write(p []byte) (int, error) {
	r.mu.Lock()
	_, _ = r.record.Write(p)
	r.mu.Unlock()
	return r.Conn.Write(p)
}

func (r *wireRecorder) written() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.record.String()
}

// TestConnectHeadOnWireMatchesSlotBytes pins that the tunnel writes the slot's
// precomputed head verbatim: the bytes on the wire equal the legacy
// per-request fmt.Sprintf head for the same slot (§7.3). The engine's secret is
// chosen by the test, so the expected credentials are derived independently of
// the code under test.
func TestConnectHeadOnWireMatchesSlotBytes(t *testing.T) {
	secret := bytes.Repeat([]byte{0x5a}, slotSecretBytes)
	secretPath := filepath.Join(t.TempDir(), "rotate", "slot.secret")
	require.NoError(t, os.MkdirAll(filepath.Dir(secretPath), 0o700))
	require.NoError(t, os.WriteFile(secretPath, secret, 0o600))

	core := &engineFakeCore{}
	engine, err := New(EngineConfig{
		Slots:          1,
		MaxConns:       4,
		AcquireTimeout: time.Second,
		BalancerPrefix: "rot_",
		SecretFile:     secretPath,
	}, EngineDeps{Core: core})
	require.NoError(t, err)
	engine.Update(engineSelection(engineNode("pool-test-01", "key-0", 10)), nil, nil)
	slot := engineAcquire(t, engine, "wire-slot")
	require.Equal(t, "rot-0", slot.User)
	pass := slot.Pass
	require.Equal(t, deriveSlotPassword(secret, 0), pass, "the known secret derives the slot password")
	engine.Release(slot)

	cfg := testProxyConfig()
	cfg.Slots, cfg.MaxConns = 1, 4
	up := &fakeUpstream{tunnel: func(_ int, conn net.Conn, br *bufio.Reader, _ string) {
		_, _ = io.Copy(conn, br)
	}}
	dialed := make(chan *wireRecorder, 1)
	opts := ServerOptions{
		LogOut: &safeLog{},
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, dialErr := up.dial(ctx, network, address)
			if dialErr != nil {
				return nil, dialErr
			}
			recorder := &wireRecorder{Conn: conn}
			dialed <- recorder
			return recorder, nil
		},
	}
	server := NewServer(engine, cfg, nil, opts)
	serverConn, clientConn := net.Pipe()
	handlerDone := startProxyHandler(server, serverConn)
	defer func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
		joinProxyHandler(t, handlerDone)
	}()

	_, err = io.WriteString(clientConn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	require.NoError(t, err)
	_, status := readResponseHeadOnly(t, bufio.NewReader(clientConn))
	require.Equal(t, http.StatusOK, status)

	var recorder *wireRecorder
	select {
	case recorder = <-dialed:
	case <-time.After(5 * time.Second):
		t.Fatal("the tunnel dial never happened")
	}
	legacy := fmt.Sprintf("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic %s\r\n\r\n",
		base64.StdEncoding.EncodeToString([]byte("rot-0:"+pass)))
	assert.Equal(t, legacy, recorder.written(), "the tunnel head on the wire is byte-identical to the legacy formatter")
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

// TestPlainReplayEstablishmentFailure502FreesSlot pins the plain-path mapping
// of a failed replacement-tunnel establishment: the client receives the
// transport-failure answer (502, never the rotation 503), the dead slot is not
// retried, and the engine returns the slot index to the free pool.
func TestPlainReplayEstablishmentFailure502FreesSlot(t *testing.T) {
	up := &fakeUpstream{
		script: scriptedFailover(http.StatusTooManyRequests),
		dialErr: func(attempt int) error {
			if attempt == 1 {
				return errors.New("replay establishment refused")
			}
			return nil
		},
	}
	cfg := testProxyConfig()
	cfg.Slots = 1
	cfg.MaxRetries = 1
	// The rotation and its failed establishment cool two nodes; the third
	// stays selectable for the free-pool probe.
	harness := newProxyHarness(t, cfg,
		[]Trigger{statusTrigger(t, http.StatusTooManyRequests)}, testNodes(3), up, ServerOptions{})

	harness.send(t, "GET http://example.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n")
	_, status, body := readResponse(t, harness.clientBR)
	require.Equal(t, http.StatusBadGateway, status,
		"a failed establishment is an origin-connection failure, never a rotation 503")
	assert.Equal(t, "upstream connection failed\n", string(body))

	dials, connects, _ := up.counters()
	assert.Equal(t, 2, dials, "one session dial plus the failed replay dial, no retried dead slot")
	assert.Equal(t, 1, connects, "no request reaches the origin on the failed replay")
	assert.Equal(t, uint64(1), harness.engine.counters.OverrideFailures.Load(),
		"the failed replacement-tunnel establishment is counted")
	logs := harness.logs.String()
	assert.Contains(t, logs, "event=rotation_transport_error")
	assert.NotContains(t, logs, "event=rotation_failed reason=rotate")

	requireSlotReusable(t, harness.engine)
}

// requireSlotReusable proves a failed establishment returned its slot index to
// the free pool: the probe acquisition must succeed instead of waiting out the
// acquire timeout. The caller keeps at least one selectable candidate.
func requireSlotReusable(t *testing.T, engine *Engine) {
	t.Helper()
	slot, err := engine.Acquire(context.Background(), "probe")
	require.NoError(t, err, "the failed replay establishment must free its slot index")
	assert.NotEmpty(t, engineBoundTag(engine, slot.Index),
		"the probe acquisition is bound to an exit")
	engine.Release(slot)
}

// TestProxyHugeChunkSizeDoesNotPanic pins F1/R34: an origin chunk line of
// MaxInt64 must stream, never allocate the declared size.
func TestProxyHugeChunkSizeDoesNotPanic(t *testing.T) {
	up := &fakeUpstream{script: func(int, *Head, []byte) fakeReply {
		return fakeReply{
			status: http.StatusOK, chunked: true,
			rawBody: "7fffffffffffffff\r\nhello",
		}
	}}
	cfg := testProxyConfig()
	harness := newProxyHarness(t, cfg, nil, nil, up, ServerOptions{})

	harness.send(t, "GET http://example.com/huge HTTP/1.1\r\nHost: example.com\r\n\r\n")
	_ = harness.client.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, status, body := readResponse(t, harness.clientBR)
	require.Equal(t, http.StatusBadGateway, status,
		"an unterminated huge chunk is a transport failure, not a crash")
	assert.NotEmpty(t, body)

	// The daemon survives: a fresh connection on the same server still works.
	healthy := &fakeUpstream{script: func(int, *Head, []byte) fakeReply {
		return fakeReply{status: http.StatusOK, body: "alive"}
	}}
	second := newProxyHarness(t, cfg, nil, nil, healthy, ServerOptions{})
	second.send(t, "GET http://example.com/ok HTTP/1.1\r\nHost: example.com\r\n\r\n")
	_, secondStatus, secondBody := readResponse(t, second.clientBR)
	require.Equal(t, http.StatusOK, secondStatus)
	assert.Equal(t, "alive", string(secondBody))
}

// TestProxyChunkBeyondInspectBudgetRelaysVerbatim pins R34: a chunk larger than
// inspect_body relays byte-identically; only the budgeted prefix is materialized.
func TestProxyChunkBeyondInspectBudgetRelaysVerbatim(t *testing.T) {
	const data = "0123456789abcdef0123456789abcdef" // 32 bytes = 0x20
	originRaw := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" +
		"20\r\n" + data + "\r\n0\r\n\r\n"
	up := &fakeUpstream{script: func(int, *Head, []byte) fakeReply {
		return fakeReply{status: http.StatusOK, chunked: true, rawBody: "20\r\n" + data + "\r\n0\r\n\r\n"}
	}}
	cfg := testProxyConfig()
	cfg.InspectBody = config.ByteSize{Bytes: 8}
	harness := newProxyHarness(t, cfg, nil, nil, up, ServerOptions{})

	harness.send(t, "GET http://example.com/big HTTP/1.1\r\nHost: example.com\r\n\r\n")
	_ = harness.client.SetReadDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, len(originRaw))
	_, err := io.ReadFull(harness.clientBR, got)
	require.NoError(t, err)
	assert.Equal(t, originRaw, string(got), "the chunked stream is relayed byte for byte")
}

// TestProxyChunkSizeNearMaxInt64Rejected pins R40: a chunk size that cannot
// carry its own CRLF terminator is a framing protocol error, never an int64
// overflow that desyncs the relay. The first chunk leaves a one-byte budget
// remainder so the pre-fix pending arithmetic would overflow to MinInt64.
func TestProxyChunkSizeNearMaxInt64Rejected(t *testing.T) {
	up := &fakeUpstream{script: func(int, *Head, []byte) fakeReply {
		return fakeReply{
			status: http.StatusOK, chunked: true,
			rawBody: "3\r\nabc\r\n7fffffffffffffff\r\nZ",
		}
	}}
	cfg := testProxyConfig()
	cfg.InspectBody = config.ByteSize{Bytes: 4}
	harness := newProxyHarness(t, cfg, nil, nil, up, ServerOptions{})

	harness.send(t, "GET http://example.com/overflow HTTP/1.1\r\nHost: example.com\r\n\r\n")
	_ = harness.client.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, head, err := readRawHead(harness.clientBR)
	require.NoError(t, err)
	status, err := headStatus(head.Line)
	require.NoError(t, err)
	require.Equal(t, http.StatusBadGateway, status,
		"an overflowing chunk size on the response leg is a 502, not a desynced 200")
	require.Eventually(t, func() bool {
		return strings.Contains(harness.logs.String(), "event=rotation_upstream_protocol")
	}, time.Second, 10*time.Millisecond, "the upstream protocol error is logged")

	requestLeg := &fakeUpstream{}
	requestHarness := newProxyHarness(t, cfg, nil, nil, requestLeg, ServerOptions{})
	requestHarness.send(t, "POST http://example.com/up HTTP/1.1\r\nHost: example.com\r\n"+
		"Transfer-Encoding: chunked\r\n\r\n7fffffffffffffff\r\nZ")
	_ = requestHarness.client.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, requestStatus, _ := readResponse(t, requestHarness.clientBR)
	require.Equal(t, http.StatusBadRequest, requestStatus,
		"an overflowing chunk size on the request leg is a 400")

	// R45: an over-long client chunk line is client framing too, so the request
	// leg answers 400 rather than the generic 502 transport classification.
	// The response-leg 502 above is untouched: runAttempt checks the head
	// overflow before the generic framing branch.
	overLongHarness := newProxyHarness(t, cfg, nil, nil, &fakeUpstream{}, ServerOptions{})
	go func() {
		_ = overLongHarness.client.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.WriteString(overLongHarness.client,
			"POST http://example.com/long HTTP/1.1\r\nHost: example.com\r\n"+
				"Transfer-Encoding: chunked\r\n\r\n"+strings.Repeat("1", 20_000)+"\r\nZ")
	}()
	_ = overLongHarness.client.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, overLongStatus, _ := readResponse(t, overLongHarness.clientBR)
	require.Equal(t, http.StatusBadRequest, overLongStatus,
		"an over-long client chunk line is client framing (400), not a 502")
	assert.NotContains(t, overLongHarness.logs.String(), "event=rotation_transport_error",
		"an over-long chunk line is not a transport failure")
}

// TestProxyTrickleBodySurvivesHandshakeTimeout pins F3/R35: handshake_timeout
// covers client headers only, never the request body.
func TestProxyTrickleBodySurvivesHandshakeTimeout(t *testing.T) {
	body := "abcdefghijkl"
	up := &fakeUpstream{script: func(_ int, _ *Head, requestBody []byte) fakeReply {
		return fakeReply{status: http.StatusOK, body: string(requestBody)}
	}}
	cfg := testProxyConfig()
	cfg.HandshakeTimeout = config.Duration{Duration: 100 * time.Millisecond}
	cfg.IdleTimeout = config.Duration{Duration: 5 * time.Second}
	harness := newProxyHarness(t, cfg, nil, nil, up, ServerOptions{})

	harness.send(t, "POST http://example.com/up HTTP/1.1\r\nHost: example.com\r\n"+
		fmt.Sprintf("Content-Length: %d\r\n\r\n", len(body)))
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range len(body) {
			time.Sleep(20 * time.Millisecond)
			if _, err := io.WriteString(harness.client, string(body[i])); err != nil {
				return
			}
		}
	}()

	_ = harness.client.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, status, got := readResponse(t, harness.clientBR)
	<-done
	require.Equal(t, http.StatusOK, status,
		"a body trickled past handshake_timeout must not be cut")
	assert.Equal(t, body, string(got))
	assert.Equal(t, []byte(body), up.capturedBody(t, 0))
}

// TestProxyIdleBodyTimeoutCloses pins R35: a stalled body is an idle timeout,
// not a handshake timeout.
func TestProxyIdleBodyTimeoutCloses(t *testing.T) {
	up := &fakeUpstream{}
	cfg := testProxyConfig()
	cfg.HandshakeTimeout = config.Duration{Duration: 5 * time.Second}
	cfg.IdleTimeout = config.Duration{Duration: 100 * time.Millisecond}
	harness := newProxyHarness(t, cfg, nil, nil, up, ServerOptions{})

	harness.send(t, "POST http://example.com/up HTTP/1.1\r\nHost: example.com\r\nContent-Length: 12\r\n\r\nabc")
	start := time.Now()
	_ = harness.client.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, status, _ := readResponse(t, harness.clientBR)
	require.Equal(t, http.StatusBadGateway, status)
	assert.Less(t, time.Since(start), time.Second, "the idle timeout closes the stalled body quickly")
}

// TestProxyDuplicateContentLengthRejected pins F4/R36: differing duplicates are
// rejected on both legs; nothing is forwarded.
func TestProxyDuplicateContentLengthRejected(t *testing.T) {
	up := &fakeUpstream{}
	cfg := testProxyConfig()
	harness := newProxyHarness(t, cfg, nil, nil, up, ServerOptions{})

	harness.send(t, "POST http://example.com/up HTTP/1.1\r\nHost: example.com\r\n"+
		"Content-Length: 5\r\nContent-Length: 6\r\n\r\nhello")
	_, status, _ := readResponse(t, harness.clientBR)
	require.Equal(t, http.StatusBadRequest, status)
	attempts, _, _ := up.counters()
	assert.Zero(t, attempts, "a conflicting request never reaches an upstream")

	conflicting := &fakeUpstream{script: func(int, *Head, []byte) fakeReply {
		return fakeReply{
			status: http.StatusOK, rawBody: "hello",
			fields: []HeaderField{{Name: "Content-Length", Value: "5"}, {Name: "Content-Length", Value: "6"}},
		}
	}}
	responseHarness := newProxyHarness(t, cfg, nil, nil, conflicting, ServerOptions{})
	responseHarness.send(t, "GET http://example.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n")
	_ = responseHarness.client.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, responseStatus, responseBody := readResponse(t, responseHarness.clientBR)
	require.Equal(t, http.StatusBadGateway, responseStatus)
	assert.NotEqual(t, "hello", string(responseBody), "no partial origin response is forwarded")
	require.Eventually(t, func() bool {
		return strings.Contains(responseHarness.logs.String(), "event=rotation_upstream_protocol")
	}, time.Second, 10*time.Millisecond, "the upstream protocol error is logged")
}

// TestProxyUpgradeForwardedAnd101Relayed pins R37: Upgrade survives, one
// Connection: Upgrade is synthesized, and the 101 head is relayed verbatim.
func TestProxyUpgradeForwardedAnd101Relayed(t *testing.T) {
	up := &fakeUpstream{}
	up.tunnel = func(_ int, conn net.Conn, br *bufio.Reader, _ string) {
		_, head, err := readRawHead(br)
		if err != nil {
			return
		}
		up.mu.Lock()
		up.heads = append(up.heads, head)
		up.mu.Unlock()
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_, _ = io.Copy(conn, br)
	}
	cfg := testProxyConfig()
	harness := newProxyHarness(t, cfg, nil, nil, up, ServerOptions{})

	harness.send(t, "GET http://example.com/ws HTTP/1.1\r\nHost: example.com\r\n"+
		"Connection: Upgrade, X-Drop\r\nUpgrade: websocket\r\nX-Drop: gone\r\n\r\n")
	_ = harness.client.SetReadDeadline(time.Now().Add(5 * time.Second))
	raw, head, err := readRawHead(harness.clientBR)
	require.NoError(t, err)
	status, err := headStatus(head.Line)
	require.NoError(t, err)
	require.Equal(t, http.StatusSwitchingProtocols, status)
	assert.Equal(t, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
		string(raw), "the 101 head is relayed byte-identically")

	_, err = io.WriteString(harness.client, "ping")
	require.NoError(t, err)
	echo := make([]byte, 4)
	_, err = io.ReadFull(harness.clientBR, echo)
	require.NoError(t, err)
	assert.Equal(t, "ping", string(echo))

	forwarded := up.capturedHead(t)
	upgrade, ok := headFieldValue(forwarded.Fields, "Upgrade")
	require.True(t, ok, "Upgrade is forwarded when the request carries it")
	assert.Equal(t, "websocket", upgrade)
	connections := appendFieldValues(nil, forwarded.Fields, "Connection")
	require.Len(t, connections, 1, "exactly one synthesized Connection field")
	assert.Equal(t, "Upgrade", connections[0])
	_, dropped := headFieldValue(forwarded.Fields, "X-Drop")
	assert.False(t, dropped, "the client's other Connection tokens stay stripped")
}

// TestForwardedHeadByteIdentity pins the bytes the plain forwarding path
// emits. Every expected string below was captured from the previous Head-based
// writer (writeHead) in a clean checkout, so the test compares today's bytes
// against the previous implementation rather than against a reimplementation
// of it. The plain path's forwardedFields+writeForwardedHead must reproduce
// the same literals.
func TestForwardedHeadByteIdentity(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "ordered fields and casing",
			raw:  testHeadRaw,
			want: "GET /x?q=1 HTTP/1.1\r\nHost: example.com\r\nx-lower: a\r\nX-MiXeD: b\r\nAccept: */*\r\n\r\n",
		},
		{
			name: "absolute-form bench request",
			raw:  "GET http://origin.bench/bench HTTP/1.1\r\nHost: origin.bench\r\n\r\n",
			want: "GET http://origin.bench/bench HTTP/1.1\r\nHost: origin.bench\r\n\r\n",
		},
		{
			name: "upgrade token restores the pair at the end",
			raw: "GET /h2c HTTP/1.1\r\nHost: example.com\r\n" +
				"Connection: keep-alive, Upgrade\r\nUpgrade: h2c\r\nX-Drop: 1\r\n\r\n",
			want: "GET /h2c HTTP/1.1\r\nHost: example.com\r\nX-Drop: 1\r\n" +
				"Upgrade: h2c\r\nConnection: Upgrade\r\n\r\n",
		},
		{
			name: "bare upgrade is stripped",
			raw:  "GET /no-upgrade HTTP/1.1\r\nHost: example.com\r\nUpgrade: h2c\r\n\r\n",
			want: "GET /no-upgrade HTTP/1.1\r\nHost: example.com\r\n\r\n",
		},
		{
			name: "empty upgrade value is stripped",
			raw:  "GET /empty-upgrade HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: \r\n\r\n",
			want: "GET /empty-upgrade HTTP/1.1\r\nHost: example.com\r\n\r\n",
		},
		{
			name: "proxy authorization never reaches the origin",
			raw:  "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: Basic eA==\r\n\r\n",
			want: "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			head := mustReadHead(t, tc.raw)
			method, target, version, err := parseRequestLine(head.Line)
			require.NoError(t, err)

			var plain bytes.Buffer
			require.NoError(t, writeForwardedHead(&plain, method, target, version, forwardedFields(head.Fields)))
			assert.Equal(t, tc.want, plain.String())
		})
	}

	var empty bytes.Buffer
	require.NoError(t, writeForwardedHead(&empty, "GET", "/", "HTTP/1.1", nil))
	assert.Equal(t, "GET / HTTP/1.1\r\n\r\n", empty.String())

	failing := writerFunc(func([]byte) (int, error) { return 0, errTestWrite })
	require.ErrorIs(t, writeForwardedHead(failing, "GET", "/", "HTTP/1.1", nil), errTestWrite,
		"the writer's error reaches the caller unchanged")
}

// TestProxyUpgradeSynthesisRequiresConnectionToken pins R41: a bare Upgrade
// field without the client's Connection: upgrade token is stripped entirely,
// and no Connection: Upgrade is synthesized.
func TestProxyUpgradeSynthesisRequiresConnectionToken(t *testing.T) {
	up := &fakeUpstream{script: func(int, *Head, []byte) fakeReply {
		return fakeReply{status: http.StatusOK, body: "ok"}
	}}
	cfg := testProxyConfig()
	harness := newProxyHarness(t, cfg, nil, nil, up, ServerOptions{})

	harness.send(t, "GET http://example.com/h2c HTTP/1.1\r\nHost: example.com\r\n"+
		"Connection: keep-alive\r\nUpgrade: h2c\r\n\r\n")
	_ = harness.client.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, status, body := readResponse(t, harness.clientBR)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, "ok", string(body))

	forwarded := up.capturedHead(t)
	_, hasUpgrade := headFieldValue(forwarded.Fields, "Upgrade")
	assert.False(t, hasUpgrade, "Upgrade without the Connection token is stripped")
	assert.Empty(t, appendFieldValues(nil, forwarded.Fields, "Connection"), "no Connection: Upgrade is synthesized")
}

// TestProxyEarly101BecomesTunnel pins R42: a 101 that arrives before the
// Expect: 100-continue body is final for HTTP but the connection becomes an
// opaque tunnel, never a closed upstream.
func TestProxyEarly101BecomesTunnel(t *testing.T) {
	up := &fakeUpstream{}
	up.tunnel = func(_ int, conn net.Conn, br *bufio.Reader, _ string) {
		_, head, err := readRawHead(br)
		if err != nil {
			return
		}
		up.mu.Lock()
		up.heads = append(up.heads, head)
		up.mu.Unlock()
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_, _ = io.Copy(conn, br)
	}
	cfg := testProxyConfig()
	harness := newProxyHarness(t, cfg, nil, nil, up, ServerOptions{})

	harness.send(t, "POST http://example.com/ws HTTP/1.1\r\nHost: example.com\r\n"+
		"Connection: Upgrade\r\nUpgrade: websocket\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\n")
	_ = harness.client.SetReadDeadline(time.Now().Add(5 * time.Second))
	raw, head, err := readRawHead(harness.clientBR)
	require.NoError(t, err)
	assert.Equal(t, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
		string(raw), "the early 101 head is relayed byte-identically")
	status, err := headStatus(head.Line)
	require.NoError(t, err)
	require.Equal(t, http.StatusSwitchingProtocols, status)

	_, err = io.WriteString(harness.client, "ping")
	require.NoError(t, err, "a 101 must not close the client connection")
	echo := make([]byte, 4)
	_, err = io.ReadFull(harness.clientBR, echo)
	require.NoError(t, err, "a 101 must not close the upstream connection")
	assert.Equal(t, "ping", string(echo))

	forwarded := up.capturedHead(t)
	connections := appendFieldValues(nil, forwarded.Fields, "Connection")
	require.Len(t, connections, 1)
	assert.Equal(t, "Upgrade", connections[0])
}

// TestTunnelIdleDeadlineRefreshedByActivity pins F2/R35: idle_timeout is
// per-operation, so an active tunnel never hits it.
func TestTunnelIdleDeadlineRefreshedByActivity(t *testing.T) {
	up := &fakeUpstream{tunnel: func(_ int, conn net.Conn, br *bufio.Reader, _ string) {
		_, _ = io.Copy(conn, br)
	}}
	cfg := testProxyConfig()
	cfg.IdleTimeout = config.Duration{Duration: 300 * time.Millisecond}
	harness := newProxyHarness(t, cfg, nil, nil, up, ServerOptions{})

	harness.send(t, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	_, status := readResponseHeadOnly(t, harness.clientBR)
	require.Equal(t, http.StatusOK, status)

	for i := range 12 {
		_ = harness.client.SetWriteDeadline(time.Now().Add(time.Second))
		if _, err := io.WriteString(harness.client, "x"); err != nil {
			t.Fatalf("iteration %d: client write failed: %v", i, err)
		}
		time.Sleep(40 * time.Millisecond)
		_ = harness.client.SetReadDeadline(time.Now().Add(time.Second))
		one := make([]byte, 1)
		if _, err := io.ReadFull(harness.clientBR, one); err != nil {
			t.Fatalf("iteration %d: idle deadline killed an active tunnel: %v", i, err)
		}
	}
}

// TestTunnelStalledCutAtIdle pins R35: no bytes in either direction closes the
// tunnel at idle_timeout.
func TestTunnelStalledCutAtIdle(t *testing.T) {
	up := &fakeUpstream{tunnel: func(_ int, conn net.Conn, br *bufio.Reader, _ string) {
		_, _ = io.Copy(conn, br)
	}}
	cfg := testProxyConfig()
	cfg.IdleTimeout = config.Duration{Duration: 100 * time.Millisecond}
	harness := newProxyHarness(t, cfg, nil, nil, up, ServerOptions{})

	harness.send(t, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	_, status := readResponseHeadOnly(t, harness.clientBR)
	require.Equal(t, http.StatusOK, status)

	start := time.Now()
	_ = harness.client.SetReadDeadline(time.Now().Add(2 * time.Second))
	one := make([]byte, 1)
	_, err := harness.clientBR.Read(one)
	require.Error(t, err, "a stalled tunnel is closed")
	assert.Less(t, time.Since(start), time.Second)
}

// TestTunnelMaxAgeCapsActivity pins R35: max_session_age is an absolute cap on
// a tunnel, even while bytes keep flowing.
func TestTunnelMaxAgeCapsActivity(t *testing.T) {
	up := &fakeUpstream{tunnel: func(_ int, conn net.Conn, br *bufio.Reader, _ string) {
		_, _ = io.Copy(conn, br)
	}}
	cfg := testProxyConfig()
	cfg.IdleTimeout = config.Duration{Duration: 5 * time.Second}
	cfg.MaxSessionAge = config.Duration{Duration: 200 * time.Millisecond}
	harness := newProxyHarness(t, cfg, nil, nil, up, ServerOptions{})

	harness.send(t, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	_, status := readResponseHeadOnly(t, harness.clientBR)
	require.Equal(t, http.StatusOK, status)

	start := time.Now()
	deadline := start.Add(2 * time.Second)
	for {
		_ = harness.client.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
		if _, err := io.WriteString(harness.client, "x"); err != nil {
			break
		}
		time.Sleep(30 * time.Millisecond)
		_ = harness.client.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		one := make([]byte, 1)
		if _, err := io.ReadFull(harness.clientBR, one); err != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("max_session_age never capped the tunnel")
		}
	}
	assert.Less(t, time.Since(start), time.Second, "the cap fires near max_session_age")
}

// TestSafeServeRecoversPanic pins R34: a handler panic is logged and confined
// to its connection; the accept loop survives.
func TestSafeServeRecoversPanic(t *testing.T) {
	logs := &safeLog{}
	server := NewServer(nil, testProxyConfig(), nil, ServerOptions{LogOut: logs})

	server.safeServe(func() {
		panic("boom")
	})
	require.Contains(t, logs.String(), "event=rotation_panic")
	assert.Contains(t, logs.String(), "boom")
	assert.Contains(t, logs.String(), "goroutine", "the stack is recorded")
}

// memoryConn is a writable in-memory tunnel end for relay unit tests.
type memoryConn struct {
	mu      sync.Mutex
	written bytes.Buffer
	closed  bool
}

func (c *memoryConn) Read([]byte) (int, error) { return 0, io.EOF }

func (c *memoryConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, io.ErrClosedPipe
	}
	return c.written.Write(p)
}

func (c *memoryConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	return nil
}

func (c *memoryConn) LocalAddr() net.Addr              { return nil }
func (c *memoryConn) RemoteAddr() net.Addr             { return nil }
func (c *memoryConn) SetDeadline(time.Time) error      { return nil }
func (c *memoryConn) SetReadDeadline(time.Time) error  { return nil }
func (c *memoryConn) SetWriteDeadline(time.Time) error { return nil }
func (c *memoryConn) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.written.String()
}

// blockingConn blocks its first Write until Close, simulating an upstream that
// dies mid-chunk.
type blockingConn struct {
	started   chan struct{}
	unblock   chan struct{}
	startOnce sync.Once
	closeOnce sync.Once
}

func newBlockingConn() *blockingConn {
	return &blockingConn{started: make(chan struct{}), unblock: make(chan struct{})}
}

func (c *blockingConn) Read([]byte) (int, error) { return 0, io.EOF }

func (c *blockingConn) Write([]byte) (int, error) {
	c.startOnce.Do(func() { close(c.started) })
	<-c.unblock
	return 0, io.ErrClosedPipe
}

func (c *blockingConn) Close() error {
	c.closeOnce.Do(func() { close(c.unblock) })
	return nil
}

func (c *blockingConn) LocalAddr() net.Addr              { return nil }
func (c *blockingConn) RemoteAddr() net.Addr             { return nil }
func (c *blockingConn) SetDeadline(time.Time) error      { return nil }
func (c *blockingConn) SetReadDeadline(time.Time) error  { return nil }
func (c *blockingConn) SetWriteDeadline(time.Time) error { return nil }

// TestTunnelRelayReattachKeepsInFlightChunk pins F5: a chunk caught by a tunnel
// rewrite is retained before the write and redelivered on the fresh tunnel.
func TestTunnelRelayReattachKeepsInFlightChunk(t *testing.T) {
	state := &tunnelState{limit: 1024}
	stale := newBlockingConn()
	relay := newTunnelRelay(stale, state)

	result := make(chan error, 1)
	go func() {
		result <- relay.write([]byte("hello"))
	}()
	<-stale.started

	if old := relay.detach(); old == nil {
		t.Fatal("the stale tunnel was not detached")
	}
	_ = stale.Close()

	fresh := &memoryConn{}
	require.NoError(t, relay.reattach(fresh))

	select {
	case err := <-result:
		require.NoError(t, err, "a chunk caught by a rewrite is redelivered, not dropped")
	case <-time.After(2 * time.Second):
		t.Fatal("the in-flight write never finished")
	}
	assert.GreaterOrEqual(t, strings.Count(fresh.String(), "hello"), 1,
		"the retained chunk reaches the fresh tunnel")
}

// TestRelayUpgradeDeadlines pins R37/R35: an upgraded tunnel refreshes idle on
// activity and is cut once it stalls.
func TestRelayUpgradeDeadlines(t *testing.T) {
	up := &fakeUpstream{}
	up.tunnel = func(_ int, conn net.Conn, br *bufio.Reader, _ string) {
		if _, _, err := readRawHead(br); err != nil {
			return
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_, _ = io.Copy(conn, br)
	}
	cfg := testProxyConfig()
	cfg.IdleTimeout = config.Duration{Duration: 300 * time.Millisecond}
	harness := newProxyHarness(t, cfg, nil, nil, up, ServerOptions{})

	harness.send(t, "GET http://example.com/ws HTTP/1.1\r\nHost: example.com\r\n"+
		"Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	_ = harness.client.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, head, err := readRawHead(harness.clientBR)
	require.NoError(t, err)
	status, err := headStatus(head.Line)
	require.NoError(t, err)
	require.Equal(t, http.StatusSwitchingProtocols, status)

	for i := range 10 {
		_ = harness.client.SetWriteDeadline(time.Now().Add(time.Second))
		if _, err = io.WriteString(harness.client, "p"); err != nil {
			t.Fatalf("iteration %d: upgraded write failed: %v", i, err)
		}
		time.Sleep(40 * time.Millisecond)
		_ = harness.client.SetReadDeadline(time.Now().Add(time.Second))
		one := make([]byte, 1)
		if _, err = io.ReadFull(harness.clientBR, one); err != nil {
			t.Fatalf("iteration %d: idle deadline killed an active upgrade: %v", i, err)
		}
	}

	_ = harness.client.SetReadDeadline(time.Now().Add(2 * time.Second))
	one := make([]byte, 1)
	_, err = harness.clientBR.Read(one)
	require.Error(t, err, "a stalled upgraded tunnel is closed at idle")
}

// TestProxyCountersRequestsTriggersRetriesSkipped pins R39: the §16.2 proxy
// counters increment at the request, trigger, retry and committed-skip sites.
func TestProxyCountersRequestsTriggersRetriesSkipped(t *testing.T) {
	up := &fakeUpstream{script: scriptedFailover(http.StatusTooManyRequests)}
	cfg := testProxyConfig()
	harness := newProxyHarness(t, cfg, []Trigger{statusTrigger(t, http.StatusTooManyRequests)}, nil, up, ServerOptions{})

	harness.send(t, "GET http://example.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n")
	_, status, _ := readResponse(t, harness.clientBR)
	require.Equal(t, http.StatusOK, status)

	counters := &harness.engine.counters
	assert.Equal(t, uint64(1), counters.Requests.Load(), "rotation_requests_total")
	assert.Equal(t, uint64(1), counters.Triggers.Load(), "rotation_triggers_total")
	assert.Equal(t, uint64(1), counters.TriggerByName.Load("status"), "rotation_triggers_total{trigger}")
	assert.Equal(t, uint64(1), counters.Retries.Load(), "rotation_retries_total")
	assert.Equal(t, uint64(0), counters.ReplaySkipped.Load())

	skipped := &fakeUpstream{script: func(int, *Head, []byte) fakeReply {
		time.Sleep(5 * time.Millisecond)
		return fakeReply{status: http.StatusOK, body: "slow"}
	}}
	totalTrigger := Trigger{Name: "total", When: mustExpr(t, config.RawExpr{TotalMSGT: new(1)})}
	skipHarness := newProxyHarness(t, cfg, []Trigger{totalTrigger}, nil, skipped, ServerOptions{})
	skipHarness.send(t, "GET http://example.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n")
	_, skipStatus, _ := readResponse(t, skipHarness.clientBR)
	require.Equal(t, http.StatusOK, skipStatus)
	require.Eventually(t, func() bool {
		return strings.Contains(skipHarness.logs.String(), "reason=committed")
	}, time.Second, 10*time.Millisecond)

	skipCounters := &skipHarness.engine.counters
	assert.Equal(t, uint64(1), skipCounters.Requests.Load())
	assert.Equal(t, uint64(1), skipCounters.Triggers.Load())
	assert.Equal(t, uint64(1), skipCounters.TriggerByName.Load("total"))
	assert.Equal(t, uint64(0), skipCounters.Retries.Load())
	assert.Equal(t, uint64(1), skipCounters.ReplaySkipped.Load(), "rotation_replay_skipped_total")
	assert.Equal(t, uint64(1), skipCounters.SkipByReason.Load("committed"),
		"rotation_replay_skipped_total{reason}")
}

// TestPlainSessionRotatesAtRequestBoundary pins the plain HTTP row of the
// §12.2 boundary matrix: a control rotate marks the session, the request that
// follows re-points the held slot onto the next exit before it dials, and the
// response already in flight is delivered unchanged.
func TestPlainSessionRotatesAtRequestBoundary(t *testing.T) {
	up := &fakeUpstream{script: func(attempt int, _ *Head, _ []byte) fakeReply {
		return fakeReply{status: http.StatusOK, body: fmt.Sprintf("body-%d", attempt)}
	}}
	cfg := testProxyConfig()
	harness := newProxyHarness(t, cfg, nil, nil, up, ServerOptions{})

	harness.send(t, "GET http://example.com/first HTTP/1.1\r\nHost: example.com\r\n\r\n")
	_, status, body := readResponse(t, harness.clientBR)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, "body-0", string(body), "the in-flight response is never interrupted")

	calls, mappings := harness.core.recorded()
	require.Equal(t, 1, calls)
	firstTag := strings.TrimPrefix(mappings[0], engineBalancerPrefix(0))
	slotIndex := harness.engine.LiveSlots()[0].Index

	assert.Equal(t, uint64(1), harness.engine.RequestRotation())

	harness.send(t, "GET http://example.com/second HTTP/1.1\r\nHost: example.com\r\n\r\n")
	_, status, body = readResponse(t, harness.clientBR)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, "body-1", string(body))

	calls, mappings = harness.core.recorded()
	require.Equal(t, 2, calls, "the boundary re-point applies exactly one override")
	secondTag := strings.TrimPrefix(mappings[1], engineBalancerPrefix(0))
	assert.NotEqual(t, firstTag, secondTag, "the second request opens under the new exit")
	assert.Equal(t, slotIndex, harness.engine.LiveSlots()[0].Index, "the slot index stays, the exit moves")
	_ = harness.client.Close()
}

// engineBalancerPrefix is the fake core's mapping prefix for one slot.
func engineBalancerPrefix(index int) string { return fmt.Sprintf("rot_%d|", index) }

// TestPlainSessionRotateBumpWithoutSlot pins the no-slot clause: when the
// boundary cannot rotate (no next node), the session ends up holding no slot
// and the lazy acquire selects from the current pool without an error.
func TestPlainSessionRotateBumpWithoutSlot(t *testing.T) {
	up := &fakeUpstream{script: func(attempt int, _ *Head, _ []byte) fakeReply {
		return fakeReply{status: http.StatusOK, body: fmt.Sprintf("body-%d", attempt)}
	}}
	cfg := testProxyConfig()
	harness := newProxyHarness(t, cfg, nil, nil, up, ServerOptions{})
	// Only one node: the boundary rotation has nowhere to go.
	nodes := testNodes(1)
	harness.engine.Update(engineSelection(nodes...), nil, nil)

	harness.send(t, "GET http://example.com/first HTTP/1.1\r\nHost: example.com\r\n\r\n")
	_, status, body := readResponse(t, harness.clientBR)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, "body-0", string(body))

	assert.Equal(t, uint64(1), harness.engine.RequestRotation())

	harness.send(t, "GET http://example.com/second HTTP/1.1\r\nHost: example.com\r\n\r\n")
	_, status, body = readResponse(t, harness.clientBR)
	require.Equal(t, http.StatusOK, status, "a failed boundary rotation is recovered by the lazy acquire")
	assert.Equal(t, "body-1", string(body))
	assert.Contains(t, harness.logs.String(), "event=rotation_failed reason=rotate")

	_, mappings := harness.core.recorded()
	require.Len(t, mappings, 2)
	assert.Equal(t, strings.SplitN(mappings[0], "|", 2)[1], strings.SplitN(mappings[1], "|", 2)[1],
		"the current pool serves the recovered acquire")
	_ = harness.client.Close()
}

// TestOpaqueConnectCountedSkipped pins the CONNECT row: the session is marked
// opaque before the tunnel relay, so a rotate arriving while it is open skips
// it (marked = active - opaque), and the tunnel bytes still flow.
func TestOpaqueConnectCountedSkipped(t *testing.T) {
	up := &fakeUpstream{tunnel: func(_ int, conn net.Conn, br *bufio.Reader, _ string) {
		_, _ = io.Copy(conn, br)
	}}
	cfg := testProxyConfig()
	harness := newProxyHarness(t, cfg, nil, nil, up, ServerOptions{})

	harness.send(t, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	_, status := readResponseHeadOnly(t, harness.clientBR)
	require.Equal(t, http.StatusOK, status)

	registry := harness.server.Sessions()
	require.Eventually(t, func() bool {
		_, opaque := registry.Counts()
		return opaque == 1
	}, time.Second, 5*time.Millisecond, "the tunnel session is marked opaque before the relay")

	assert.Equal(t, uint64(1), harness.engine.RequestRotation())
	active, opaque := registry.Counts()
	assert.Equal(t, 1, active)
	assert.Equal(t, 1, opaque)
	assert.Zero(t, active-opaque, "an opaque tunnel is counted skipped, never marked")

	_, err := io.WriteString(harness.client, "ping")
	require.NoError(t, err)
	echo := make([]byte, 4)
	_, err = io.ReadFull(harness.clientBR, echo)
	require.NoError(t, err)
	assert.Equal(t, "ping", string(echo), "a rotate never interrupts an open tunnel")
}

// TestUpgrade101MarkedOpaque pins the plain 101 row: the session is marked
// opaque before the upgrade relay and stays usable across a rotate.
func TestUpgrade101MarkedOpaque(t *testing.T) {
	up := &fakeUpstream{}
	up.tunnel = func(_ int, conn net.Conn, br *bufio.Reader, _ string) {
		_, head, err := readRawHead(br)
		if err != nil {
			return
		}
		up.mu.Lock()
		up.heads = append(up.heads, head)
		up.mu.Unlock()
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_, _ = io.Copy(conn, br)
	}
	cfg := testProxyConfig()
	harness := newProxyHarness(t, cfg, nil, nil, up, ServerOptions{})

	harness.send(t, "GET http://example.com/ws HTTP/1.1\r\nHost: example.com\r\n"+
		"Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	_ = harness.client.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, head, err := readRawHead(harness.clientBR)
	require.NoError(t, err)
	status, err := headStatus(head.Line)
	require.NoError(t, err)
	require.Equal(t, http.StatusSwitchingProtocols, status)

	registry := harness.server.Sessions()
	active, opaque := registry.Counts()
	require.Equal(t, 1, active)
	require.Equal(t, 1, opaque, "a 101 tunnel is opaque before the relay")

	assert.Equal(t, uint64(1), harness.engine.RequestRotation())
	_, err = io.WriteString(harness.client, "ping")
	require.NoError(t, err)
	echo := make([]byte, 4)
	_, err = io.ReadFull(harness.clientBR, echo)
	require.NoError(t, err)
	assert.Equal(t, "ping", string(echo))
}
