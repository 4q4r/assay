package rotate

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"assay/internal/config"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// controlFixture runs one control server on a temp socket with a real engine
// and proxy server behind it.
type controlFixture struct {
	engine  *Engine
	server  *Server
	control *ControlServer
	cfg     config.RotateConfig
	logs    *safeLog
	token   string
}

// shortSocketDir returns a short-lived directory with a short absolute path:
// unix socket addresses are limited to ~104 bytes, and os.TempDir() is a
// tmpfs with a tight per-user quota on this host. GOTMPDIR (always set for
// the test gates) is short and disk-backed; the probe falls back to the build
// cache parent and then the system temp.
//
//nolint:usetesting // t.TempDir() nests the long test name under TMPDIR and overflows the unix socket path limit.
func shortSocketDir(t *testing.T) string {
	t.Helper()
	base := os.Getenv("GOTMPDIR")
	if base == "" {
		if cache := os.Getenv("GOCACHE"); cache != "" {
			base = filepath.Dir(cache)
		}
	}
	dir, err := os.MkdirTemp(base, "assay-ctl-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// controlTestConfig is the baseline [rotate] block with control paths rooted in
// one temp dir, so no test can touch a real socket or token.
func controlTestConfig(t *testing.T) config.RotateConfig {
	t.Helper()
	dir := shortSocketDir(t)
	cfg := testProxyConfig()
	cfg.Control = config.RotateControlConfig{
		Socket:    filepath.Join(dir, "control", "rotate.sock"),
		TokenFile: filepath.Join(dir, "token", "rotate.token"),
	}
	return cfg
}

// newControlFixture builds engine + proxy server + started control server.
func newControlFixture(t *testing.T) *controlFixture {
	t.Helper()
	cfg := controlTestConfig(t)
	core := &engineFakeCore{}
	engine := engineNew(t, core, 2, time.Second)
	engine.Update(engineSelection(testNodes(2)...), nil, nil)
	logs := &safeLog{}
	server := NewServer(engine, cfg, nil, ServerOptions{LogOut: logs})
	control, err := NewControlServer(server, cfg, []string{"cycle", "probe"}, logs)
	require.NoError(t, err)
	require.NoError(t, control.Start(context.Background()))
	t.Cleanup(func() { _ = control.Close() })
	raw, err := os.ReadFile(cfg.Control.TokenFile)
	require.NoError(t, err)
	return &controlFixture{
		engine:  engine,
		server:  server,
		control: control,
		cfg:     cfg,
		logs:    logs,
		token:   strings.TrimSpace(string(raw)),
	}
}

// controlTestTimeout bounds client-side waits in these tests. It is a safety
// net, not the remedy for a slow daemon: every reply is read as one frame, so
// a correct exchange never waits for the peer's close. The wait stays bounded
// so a real hang fails the test instead of stalling the CI job.
const controlTestTimeout = 30 * time.Second

// exchange sends one raw control body over the control socket and returns the
// one reply frame. The caller decides whether a reply is expected at all.
func exchange(t *testing.T, socket, raw string) ([]byte, error) {
	t.Helper()
	dialer := &net.Dialer{Timeout: controlTestTimeout}
	conn, err := dialer.DialContext(context.Background(), "unix", socket)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	return exchangeConn(t, conn, raw)
}

// exchangeConn performs one control round trip on conn: it bounds the wait,
// writes the body and returns the one newline-terminated reply frame. It never
// waits for the peer's close: on Windows a Read that is pending when the peer
// closes can miss the close even though it already happened, and then block
// until its deadline, while a later Read returns 0, io.EOF at once
// (golang/go#83125).
func exchangeConn(t *testing.T, conn net.Conn, raw string) ([]byte, error) {
	t.Helper()
	if err := conn.SetDeadline(time.Now().Add(controlTestTimeout)); err != nil {
		return nil, err
	}
	if _, err := io.WriteString(conn, raw); err != nil {
		return nil, err
	}
	return bufio.NewReader(conn).ReadBytes('\n')
}

// callInto sends one JSON request and decodes the single JSON reply into out.
func callInto(t *testing.T, socket, raw string, out any) {
	t.Helper()
	reply, err := exchange(t, socket, raw)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(bytesTrimLine(reply), out), "reply: %s", reply)
}

// call sends one JSON request and decodes the single JSON reply as a map.
func call(t *testing.T, socket, raw string) map[string]any {
	t.Helper()
	var decoded map[string]any
	callInto(t, socket, raw, &decoded)
	return decoded
}

// bytesTrimLine strips the framing newline the protocol adds.
func bytesTrimLine(raw []byte) []byte {
	return []byte(strings.TrimSuffix(strings.TrimSpace(string(raw)), "\n"))
}

// tokenRequest builds one request body carrying the fixture token.
func tokenRequest(t *testing.T, token, verb string) string {
	t.Helper()
	raw, err := json.Marshal(map[string]string{"token": token, "verb": verb})
	require.NoError(t, err)
	return string(raw) + "\n"
}

// startControlPeer answers one control connection on a temp unix socket with
// the stable malformed reply. With closeAfterReply it closes the connection
// after writing; the returned channel reports that the peer finished, so a test
// can post its next Read only after the close already happened.
func startControlPeer(t *testing.T, closeAfterReply bool) (string, <-chan struct{}) {
	t.Helper()
	socket := filepath.Join(shortSocketDir(t), "peer.sock")
	var listenConfig net.ListenConfig
	listener, err := listenConfig.Listen(context.Background(), "unix", socket)
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	done := make(chan struct{})
	accepted := make(chan net.Conn, 1)
	go func() {
		defer close(done)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		accepted <- conn
		_, _ = bufio.NewReader(conn).ReadBytes('\n')
		_, _ = io.WriteString(conn, `{"error":"malformed"}`+"\n")
		if closeAfterReply {
			_ = conn.Close()
		}
	}()
	t.Cleanup(func() {
		select {
		case conn := <-accepted:
			_ = conn.Close()
		default:
		}
	})
	return socket, done
}

// TestExchangeReadsReplyWithoutPeerClose pins the harness contract that one
// reply comes back without observing the peer's close. On Windows a Read that
// is pending when the peer closes can miss the close even though it already
// happened: io.ReadAll then returns the complete reply together with a deadline
// timeout, which is exactly how the control tests failed on the windows-latest
// -race leg (golang/go#83125). Both peers here answer and stay open, modelling
// a close the client's Read never saw.
func TestExchangeReadsReplyWithoutPeerClose(t *testing.T) {
	request := tokenRequest(t, "token", "status")
	// The conn-level core, against a pipe peer that never closes.
	client, peer := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = peer.Close()
	})
	go func() {
		_, _ = bufio.NewReader(peer).ReadBytes('\n')
		_, _ = io.WriteString(peer, `{"error":"malformed"}`+"\n")
	}()
	reply, err := exchangeConn(t, client, request)
	require.NoError(t, err, "the reply is complete; the peer's close is not part of it")
	assert.JSONEq(t, `{"error":"malformed"}`, string(reply))

	// The real entry point, over the dial and the shared deadline.
	socket, _ := startControlPeer(t, false)
	reply, err = exchange(t, socket, request)
	require.NoError(t, err, "the reply is complete; the peer's close is not part of it")
	assert.JSONEq(t, `{"error":"malformed"}`, string(reply))
}

// TestExchangeConnSeesReplyThenPeerClose pins the lifecycle the EOF drain used
// to assert: after the reply frame, a later Read observes the peer's close as
// io.EOF. The peer closes first and the test waits for it, because a Read
// pending while the close lands can miss it; once the close has happened, the
// next Read returns 0, io.EOF at once (golang/go#83125).
func TestExchangeConnSeesReplyThenPeerClose(t *testing.T) {
	socket, done := startControlPeer(t, true)
	dialer := &net.Dialer{Timeout: controlTestTimeout}
	conn, err := dialer.DialContext(context.Background(), "unix", socket)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	reply, err := exchangeConn(t, conn, tokenRequest(t, "token", "status"))
	require.NoError(t, err)
	assert.JSONEq(t, `{"error":"malformed"}`, string(reply))
	<-done
	var extra [1]byte
	n, err := conn.Read(extra[:])
	assert.Zero(t, n)
	require.ErrorIs(t, err, io.EOF, "the reply frame is followed by the peer's close")
}

// TestControlMissingToken pins the token gate: no token field is unauthorized,
// and the reply never echoes anything but the stable code.
func TestControlMissingToken(t *testing.T) {
	fixture := newControlFixture(t)
	reply := call(t, fixture.control.SocketPath(), `{"verb":"status"}`+"\n")
	assert.Equal(t, "unauthorized", reply["error"])
	assert.Len(t, reply, 1)
}

// TestControlWrongToken pins the constant-time comparison path: a wrong token
// of the same length, a short token and a long token are all unauthorized.
func TestControlWrongToken(t *testing.T) {
	fixture := newControlFixture(t)
	cases := []string{
		strings.Repeat("0", len(fixture.token)),
		"short",
		fixture.token + "extra",
	}
	for _, wrong := range cases {
		reply := call(t, fixture.control.SocketPath(), tokenRequest(t, wrong, "status"))
		assert.Equal(t, "unauthorized", reply["error"])
	}
	assert.NotContains(t, fixture.logs.String(), fixture.token,
		"the token never reaches the control log")
}

// TestControlOversizedToken pins the bounded read: a body over 4 KiB is
// rejected as oversized instead of being buffered.
func TestControlOversizedToken(t *testing.T) {
	fixture := newControlFixture(t)
	body := strings.Repeat("a", (4<<10)+17)
	reply, err := exchange(t, fixture.control.SocketPath(), body)
	require.NoError(t, err)
	assert.Contains(t, string(reply), `"oversized"`)
}

// TestControlMalformedJSON pins the framing errors: invalid JSON and a missing
// verb are both malformed, and neither is echoed back.
func TestControlMalformedJSON(t *testing.T) {
	fixture := newControlFixture(t)
	for _, raw := range []string{
		"not json at all\n",
		tokenRequest(t, fixture.token, ""),
	} {
		reply := call(t, fixture.control.SocketPath(), raw)
		assert.Equal(t, "malformed", reply["error"], "body: %q", raw)
	}
}

// TestControlPermissions pins the filesystem contract: socket 0600 with its
// parent 0700, token file 0600 holding 32 random bytes as lowercase hex. POSIX
// modes do not exist on Windows (it reports 0666/0777), so only the mode
// assertions are gated; the socket type and token shape hold on every OS.
func TestControlPermissions(t *testing.T) {
	fixture := newControlFixture(t)
	socketInfo, err := os.Stat(fixture.control.SocketPath())
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		assert.Equal(t, os.FileMode(0o600), socketInfo.Mode().Perm())
	}
	assert.NotZero(t, socketInfo.Mode()&os.ModeSocket, "the bound path is a unix socket")

	dirInfo, err := os.Stat(filepath.Dir(fixture.control.SocketPath()))
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		assert.Equal(t, os.FileMode(0o700), dirInfo.Mode().Perm())
	}

	tokenInfo, err := os.Stat(fixture.cfg.Control.TokenFile)
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		assert.Equal(t, os.FileMode(0o600), tokenInfo.Mode().Perm())
	}
	assert.Len(t, fixture.token, controlTokenHexLen)
	assert.True(t, validControlToken(fixture.token))
}

// TestControlTCPAddressRefusedAtLoad pins the "no TCP" rule: a URL or an
// address instead of an absolute .sock path is a load-time error and creates
// no token.
func TestControlTCPAddressRefusedAtLoad(t *testing.T) {
	cfg := testProxyConfig()
	for _, socket := range []string{
		"tcp://127.0.0.1:9099",
		"127.0.0.1:9099",
		"control.sock",
		filepath.Join(t.TempDir(), "control.socket"),
	} {
		dir := t.TempDir()
		cfg.Control = config.RotateControlConfig{
			Socket:    socket,
			TokenFile: filepath.Join(dir, "token"),
		}
		server := NewServer(nil, testProxyConfig(), nil, ServerOptions{})
		control, err := NewControlServer(server, cfg, nil, nil)
		require.Error(t, err, "socket %q must be refused", socket)
		require.Nil(t, control)
		_, statErr := os.Stat(cfg.Control.TokenFile)
		assert.True(t, os.IsNotExist(statErr), "a refused socket creates no token")
	}
}

// TestControlStaleSocketUnlinkedOnlyWhenNotLive pins startup ownership: a live
// daemon refuses the second start, a refused socket is taken over, and a
// regular file at the path is never deleted.
func TestControlStaleSocketUnlinkedOnlyWhenNotLive(t *testing.T) {
	t.Run("live socket refuses startup", func(t *testing.T) {
		fixture := newControlFixture(t)
		second, err := NewControlServer(fixture.server, fixture.cfg, nil, nil)
		require.NoError(t, err)
		err = second.Start(context.Background())
		require.ErrorIs(t, err, errControlAlreadyLive)
	})

	t.Run("refused socket is taken over", func(t *testing.T) {
		cfg := controlTestConfig(t)
		socket := cfg.Control.Socket
		require.NoError(t, os.MkdirAll(filepath.Dir(socket), 0o700))
		listenConfig := &net.ListenConfig{}
		stale, err := listenConfig.Listen(context.Background(), "unix", socket)
		require.NoError(t, err)
		unixListener, ok := stale.(*net.UnixListener)
		require.True(t, ok)
		unixListener.SetUnlinkOnClose(false)
		require.NoError(t, stale.Close())
		_, err = os.Stat(socket)
		require.NoError(t, err, "the crash leaves a stale socket behind")

		server := NewServer(nil, cfg, nil, ServerOptions{})
		control, err := NewControlServer(server, cfg, nil, nil)
		require.NoError(t, err)
		require.NoError(t, control.Start(context.Background()))
		t.Cleanup(func() { _ = control.Close() })
		assert.Equal(t, socket, control.SocketPath())
	})

	t.Run("regular file is never deleted", func(t *testing.T) {
		cfg := controlTestConfig(t)
		socket := cfg.Control.Socket
		require.NoError(t, os.MkdirAll(filepath.Dir(socket), 0o700))
		require.NoError(t, os.WriteFile(socket, []byte("keep me"), 0o600))

		server := NewServer(nil, cfg, nil, ServerOptions{})
		control, err := NewControlServer(server, cfg, nil, nil)
		require.NoError(t, err)
		require.Error(t, control.Start(context.Background()))
		raw, readErr := os.ReadFile(socket)
		require.NoError(t, readErr)
		assert.Equal(t, "keep me", string(raw))
	})
}

// TestControlStartAfterCloseFails pins the Start/Close ordering: a server
// closed before it ever started refuses to bind, reports the closed state and
// leaves no socket behind.
func TestControlStartAfterCloseFails(t *testing.T) {
	cfg := controlTestConfig(t)
	control, err := NewControlServer(nil, cfg, nil, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = control.Close() })
	require.NoError(t, control.Close())

	err = control.Start(context.Background())
	require.ErrorIs(t, err, errControlClosed)
	_, statErr := os.Lstat(control.SocketPath())
	assert.True(t, os.IsNotExist(statErr), "the discarded listener's socket is unlinked")
}

// TestControlCloseDoesNotUnlinkForeignSocket pins Close ownership: an instance
// that lost Start to a live daemon and then closes must leave the live
// daemon's socket alone.
func TestControlCloseDoesNotUnlinkForeignSocket(t *testing.T) {
	fixture := newControlFixture(t)
	second, err := NewControlServer(fixture.server, fixture.cfg, nil, nil)
	require.NoError(t, err)
	require.ErrorIs(t, second.Start(context.Background()), errControlAlreadyLive)
	require.NoError(t, second.Close())

	info, err := os.Lstat(fixture.control.SocketPath())
	require.NoError(t, err, "the live daemon's socket survives the failed instance")
	assert.NotZero(t, info.Mode()&os.ModeSocket)
	reply := call(t, fixture.control.SocketPath(), tokenRequest(t, fixture.token, "status"))
	assert.Equal(t, "ready", reply["readiness"], "the live socket still dials")
}

// TestControlCloseBeforeStartLeavesPath pins the never-started case: Close has
// no claim on a path this instance never bound.
func TestControlCloseBeforeStartLeavesPath(t *testing.T) {
	cfg := controlTestConfig(t)
	socket := cfg.Control.Socket
	require.NoError(t, os.MkdirAll(filepath.Dir(socket), 0o700))
	require.NoError(t, os.WriteFile(socket, []byte("keep me"), 0o600))

	control, err := NewControlServer(nil, cfg, nil, nil)
	require.NoError(t, err)
	require.NoError(t, control.Close())

	raw, err := os.ReadFile(socket)
	require.NoError(t, err)
	assert.Equal(t, "keep me", string(raw), "Close never unlinks a path it did not bind")
}

// TestRotateNowNonBlocking pins the rotate contract: a session parked mid
// response is not interrupted, and the reply returns while its origin is still
// blocked.
func TestRotateNowNonBlocking(t *testing.T) {
	cfg := controlTestConfig(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	up := &fakeUpstream{}
	up.tunnel = func(_ int, conn net.Conn, br *bufio.Reader, _ string) {
		if _, _, err := readRawHead(br); err != nil {
			return
		}
		close(entered)
		<-release
		_, _ = conn.Write(fakeReply{status: 200, body: "body-ok"}.raw())
	}
	harness := newProxyHarness(t, cfg, nil, nil, up, ServerOptions{})
	control, err := NewControlServer(harness.server, cfg, nil, harness.logs)
	require.NoError(t, err)
	require.NoError(t, control.Start(context.Background()))
	t.Cleanup(func() { _ = control.Close() })
	rawToken, err := os.ReadFile(cfg.Control.TokenFile)
	require.NoError(t, err)
	token := strings.TrimSpace(string(rawToken))

	harness.send(t, "GET http://example.com/park HTTP/1.1\r\nHost: example.com\r\n\r\n")
	select {
	case <-entered:
	case <-time.After(controlTestTimeout):
		t.Fatal("the origin never received the request")
	}

	type reply struct {
		body []byte
		err  error
	}
	rotateRequest := tokenRequest(t, token, "rotate")
	replied := make(chan reply, 1)
	go func() {
		raw, callErr := exchange(t, control.SocketPath(), rotateRequest)
		replied <- reply{body: raw, err: callErr}
	}()
	// This bound is the assertion itself: a non-blocking rotate replies while
	// the origin is still parked, so the timeout case below must stay unreached.
	select {
	case outcome := <-replied:
		require.NoError(t, outcome.err)
		var decoded struct {
			Marked  int `json:"marked"`
			Skipped int `json:"skipped"`
		}
		require.NoError(t, json.Unmarshal(bytesTrimLine(outcome.body), &decoded))
		assert.Equal(t, 1, decoded.Marked)
		assert.Zero(t, decoded.Skipped)
	case <-time.After(2 * time.Second):
		t.Fatal("rotate blocked on the parked session")
	}

	close(release)
	_, status, body := readResponse(t, harness.clientBR)
	assert.Equal(t, 200, status)
	assert.Equal(t, "body-ok", string(body), "the in-flight response is delivered unchanged")
}

// TestRotateNowCountsMarkedAndOpaque pins the accounting: a plain parked
// session is marked, an open opaque CONNECT tunnel is skipped, and the tunnel
// survives the rotate.
func TestRotateNowCountsMarkedAndOpaque(t *testing.T) {
	cfg := controlTestConfig(t)
	up := &fakeUpstream{}
	up.tunnel = func(_ int, conn net.Conn, br *bufio.Reader, _ string) {
		_, _ = io.Copy(conn, br)
	}
	plainUp := &fakeUpstream{script: func(_ int, _ *Head, _ []byte) fakeReply {
		return fakeReply{status: 200, body: "plain"}
	}}
	harness := newProxyHarness(t, cfg, nil, nil, plainUp, ServerOptions{})
	control, err := NewControlServer(harness.server, cfg, nil, harness.logs)
	require.NoError(t, err)
	require.NoError(t, control.Start(context.Background()))
	t.Cleanup(func() { _ = control.Close() })
	rawToken, err := os.ReadFile(cfg.Control.TokenFile)
	require.NoError(t, err)
	token := strings.TrimSpace(string(rawToken))

	// Plain session: one keep-alive response, then parked reading the next head.
	harness.send(t, "GET http://example.com/plain HTTP/1.1\r\nHost: example.com\r\n\r\n")
	_, status, body := readResponse(t, harness.clientBR)
	require.Equal(t, 200, status)
	require.Equal(t, "plain", string(body))

	// Opaque session on a second client connection.
	tunnelUp := &fakeUpstream{}
	tunnelUp.tunnel = up.tunnel
	harness.server.dial = tunnelUp.dial
	serverConn, clientConn := net.Pipe()
	handlerDone := startProxyHandler(harness.server, serverConn)
	t.Cleanup(func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
		joinProxyHandler(t, handlerDone)
	})
	clientBR := bufio.NewReader(clientConn)
	_, err = io.WriteString(clientConn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	require.NoError(t, err)
	_, connectStatus := readResponseHeadOnly(t, clientBR)
	require.Equal(t, 200, connectStatus)

	registry := harness.server.Sessions()
	require.Eventually(t, func() bool {
		active, opaque := registry.Counts()
		return active == 2 && opaque == 1
	}, controlTestTimeout, 5*time.Millisecond, "both sessions are registered, the tunnel is opaque")

	var reply struct {
		Marked  int    `json:"marked"`
		Skipped int    `json:"skipped"`
		Epoch   uint64 `json:"epoch"`
	}
	callInto(t, control.SocketPath(), tokenRequest(t, token, "rotate"), &reply)
	assert.Equal(t, 1, reply.Marked, "the plain session is marked")
	assert.Equal(t, 1, reply.Skipped, "the opaque tunnel is skipped")
	assert.Equal(t, uint64(1), reply.Epoch)

	_, err = io.WriteString(clientConn, "ping")
	require.NoError(t, err)
	echo := make([]byte, 4)
	_, err = io.ReadFull(clientBR, echo)
	require.NoError(t, err)
	assert.Equal(t, "ping", string(echo), "the tunnel keeps flowing after the rotate")
}

// TestStatusJSONShape pins the live object: snake_case keys with the full
// documented set, no token, no password, and empty slices instead of null.
func TestStatusJSONShape(t *testing.T) {
	fixture := newControlFixture(t)
	slot, err := fixture.engine.Acquire(context.Background(), "status-shape")
	require.NoError(t, err)
	t.Cleanup(func() { fixture.engine.Release(slot) })

	raw, err := exchange(t, fixture.control.SocketPath(), tokenRequest(t, fixture.token, "status"))
	require.NoError(t, err)
	body := bytesTrimLine(raw)

	var decoded map[string]any
	require.NoError(t, json.Unmarshal(body, &decoded))
	for _, key := range []string{
		"readiness", "listener", "quic", "pool", "sessions", "slots",
		"rotation_epoch", "gates", "next_return", "policies", "counters", "mimicry",
	} {
		assert.Contains(t, decoded, key)
	}
	assert.Equal(t, "ready", decoded["readiness"])
	assert.Equal(t, []any{}, decoded["gates"])
	assert.Nil(t, decoded["next_return"])
	assert.Equal(t, []any{"cycle", "probe"}, decoded["policies"])

	pools, ok := decoded["pool"].(map[string]any)
	require.True(t, ok)
	for _, key := range []string{"available", "in_use", "cooling", "removed"} {
		assert.Contains(t, pools, key)
	}
	sessions, ok := decoded["sessions"].(map[string]any)
	require.True(t, ok)
	assert.Contains(t, sessions, "active")
	assert.Contains(t, sessions, "opaque")
	slots, ok := decoded["slots"].([]any)
	require.True(t, ok)
	require.Len(t, slots, 1)
	entry, ok := slots[0].(map[string]any)
	require.True(t, ok)
	for _, key := range []string{"index", "tag", "key"} {
		assert.Contains(t, entry, key)
	}
	counters, ok := decoded["counters"].(map[string]any)
	require.True(t, ok)
	assert.Contains(t, counters, "requests")
	var typed struct {
		Mimicry struct {
			InternalCapture uint64 `json:"internal_capture"`
			InternalProfile uint64 `json:"internal_profile"`
		} `json:"mimicry"`
	}
	require.NoError(t, json.Unmarshal(body, &typed))
	assert.Zero(t, typed.Mimicry.InternalCapture)
	assert.Zero(t, typed.Mimicry.InternalProfile)

	assert.NotContains(t, string(body), fixture.token)
	assert.NotContains(t, string(body), "password")
	assert.NotContains(t, string(body), slot.Pass)
}

// panicConn is a net.Conn whose first read panics: it drives the per-connection
// recover in ControlServer.handle without a production panic seam.
type panicConn struct{ net.Conn }

func (panicConn) Read([]byte) (int, error)    { panic("test: control connection read panic") }
func (panicConn) SetDeadline(time.Time) error { return nil }

// TestControlHandlerPanicIsolated pins per-connection panic isolation: a panic
// inside one connection's handler is logged and confined, and the next request
// is served by the same control server.
func TestControlHandlerPanicIsolated(t *testing.T) {
	logs := &safeLog{}
	cfg := controlTestConfig(t)
	control, err := NewControlServer(nil, cfg, nil, logs)
	require.NoError(t, err)
	require.NoError(t, control.Start(context.Background()))
	t.Cleanup(func() { _ = control.Close() })
	rawToken, err := os.ReadFile(cfg.Control.TokenFile)
	require.NoError(t, err)
	token := strings.TrimSpace(string(rawToken))

	control.handle(panicConn{})
	require.Contains(t, logs.String(), "event=rotation_control_panic")

	reply := call(t, control.SocketPath(), tokenRequest(t, token, "status"))
	assert.Equal(t, "ready", reply["readiness"], "the server survived the panicking connection")
}

// TestControlRotateWithoutEngineRepliesUnavailable pins the stable reply for a
// server assembled without an engine: rotate answers the documented error
// instead of panicking into a closed connection, and status keeps working.
func TestControlRotateWithoutEngineRepliesUnavailable(t *testing.T) {
	logs := &safeLog{}
	cfg := controlTestConfig(t)
	control, err := NewControlServer(nil, cfg, nil, logs)
	require.NoError(t, err)
	require.NoError(t, control.Start(context.Background()))
	t.Cleanup(func() { _ = control.Close() })
	rawToken, err := os.ReadFile(cfg.Control.TokenFile)
	require.NoError(t, err)
	token := strings.TrimSpace(string(rawToken))

	reply := call(t, control.SocketPath(), tokenRequest(t, token, "rotate"))
	assert.Equal(t, "unavailable", reply["error"])
	assert.Len(t, reply, 1)
	assert.NotContains(t, logs.String(), "event=rotation_control_panic")

	status := call(t, control.SocketPath(), tokenRequest(t, token, "status"))
	assert.Equal(t, "ready", status["readiness"], "status still tolerates a missing engine")
}
