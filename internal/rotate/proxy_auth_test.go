package rotate

// Proxy-authentication tests (plan Task 3 part B, design §4.8). Real
// loopback sockets throughout: the closed-after-407 assertions must observe
// a server-side FIN, not a net.Pipe teardown (a deadline call on a pipe
// whose peer already closed fails with io.ErrClosedPipe).

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"assay/internal/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// authFixture drives the real mixed-port Server over a loopback TCP listener
// with a real engine, the fakeUpstream dial seam and a configurable proxy
// pair (ServerOptions.AuthUser/AuthPassword). An empty user configures no
// pair.
type authFixture struct {
	listener net.Listener
	server   *Server
	engine   *Engine
	core     *fakeCore
	upstream *fakeUpstream
	logs     *safeLog
}

func newAuthFixture(t *testing.T, up *fakeUpstream, user, pass string) *authFixture {
	t.Helper()
	core := &fakeCore{}
	engine := testEngine(t, core, 2)
	nodes := testNodes(2)
	tags := make([]string, 0, len(nodes))
	for _, n := range nodes {
		tags = append(tags, n.Tag)
	}
	engine.Update(&model.Selection{Nodes: nodes}, nil, tags)
	require.NoError(t, engine.ReapplyPins(context.Background()))
	logs := &safeLog{}
	server := NewServer(engine, ServerOptions{LogOut: logs, AuthUser: user, AuthPassword: pass})
	if up != nil {
		server.SetDialForTest(up.dial)
	}
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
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
	})
	return &authFixture{listener: listener, server: server, engine: engine, core: core, upstream: up, logs: logs}
}

func dialAuth(t *testing.T, f *authFixture) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", f.listener.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	return conn, bufio.NewReader(conn)
}

// proxyAuthField renders the value of a client Proxy-Authorization: Basic
// field for user:pass.
func proxyAuthField(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

// readClosedAfterResponse asserts the server closed the connection after the
// response just consumed: the next read reports a FIN (io.EOF) and no bytes.
func readClosedAfterResponse(t *testing.T, conn net.Conn, br *bufio.Reader) {
	t.Helper()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(2*time.Second)))
	buf := make([]byte, 64)
	n, err := br.Read(buf)
	assert.Zero(t, n, "the server must close the connection without further bytes")
	require.Error(t, err, "the server must close the connection")
	assert.ErrorIs(t, err, io.EOF, "the close must be a FIN")
}

// requireChallenge reads one response and asserts it is the 407 challenge:
// the status line, the Proxy-Authenticate realm field and the close marker.
func requireChallenge(t *testing.T, br *bufio.Reader) *Head {
	t.Helper()
	head, status, _ := readResponse(t, br)
	require.Equal(t, http.StatusProxyAuthRequired, status)
	challenge, ok := headFieldValue(head.Fields, "Proxy-Authenticate")
	require.True(t, ok, "the 407 must carry the Proxy-Authenticate challenge")
	assert.Equal(t, `Basic realm="assay-rotate"`, challenge)
	return head
}

// TestProxyAuthRequiredBeforeAnyDial pins the challenge gate (design §4.8):
// with a pair configured, a plain request and a CONNECT without credentials
// are answered 407 Proxy Authentication Required with the challenge field,
// the connection closes, and nothing is dialled upstream.
func TestProxyAuthRequiredBeforeAnyDial(t *testing.T) {
	t.Run("plain request", func(t *testing.T) {
		up := &fakeUpstream{tcp: true, script: func(int, *Head, []byte) fakeReply {
			return fakeReply{status: http.StatusOK, body: "should-never-happen"}
		}}
		f := newAuthFixture(t, up, "proxy-user", "proxy-pass")
		conn, br := dialAuth(t, f)
		sendGet(t, conn, "http://example.com/hello", "example.com")
		requireChallenge(t, br)
		readClosedAfterResponse(t, conn, br)
		assert.Zero(t, f.engine.Counters().AuthFailures,
			"a challenge without credentials is never counted as a failure")
		attempts, _, _ := up.counters()
		assert.Zero(t, attempts, "no upstream dial may run before the pair is presented")
	})

	t.Run("CONNECT request", func(t *testing.T) {
		up := &fakeUpstream{tcp: true, tunnel: func(_ int, conn net.Conn, _ *bufio.Reader, _ string) {
			_, _ = io.Copy(conn, conn)
		}}
		f := newAuthFixture(t, up, "proxy-user", "proxy-pass")
		conn, br := dialAuth(t, f)
		_, err := io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
		require.NoError(t, err)
		requireChallenge(t, br)
		readClosedAfterResponse(t, conn, br)
		assert.Zero(t, f.engine.Counters().AuthFailures,
			"a challenge without credentials is never counted as a failure")
		attempts, connects, _ := up.counters()
		assert.Zero(t, attempts, "no upstream dial may run before the pair is presented")
		assert.Zero(t, connects, "CONNECT must not tunnel before the pair is presented")
	})
}

// TestProxyAuthValidOnceAuthorizesTheConnection pins the connection-scoped
// authorization: the pair presented on the first request authorizes the
// connection for the rest of its life — a second request on the same
// connection without the field is proxied without a new challenge.
func TestProxyAuthValidOnceAuthorizesTheConnection(t *testing.T) {
	up := &fakeUpstream{tcp: true, script: func(attempt int, _ *Head, _ []byte) fakeReply {
		return fakeReply{status: http.StatusOK, body: fmt.Sprintf("body-%d", attempt)}
	}}
	f := newAuthFixture(t, up, "proxy-user", "proxy-pass")
	conn, br := dialAuth(t, f)

	first := "GET http://example.com/first HTTP/1.1\r\nHost: example.com\r\n" +
		"Proxy-Authorization: " + proxyAuthField("proxy-user", "proxy-pass") + "\r\n\r\n"
	_, err := io.WriteString(conn, first)
	require.NoError(t, err)
	_, status, body := readResponse(t, br)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, "body-0", string(body))

	sendGet(t, conn, "http://example.com/second", "example.com")
	_, status, body = readResponse(t, br)
	require.Equal(t, http.StatusOK, status, "the second request must be proxied without credentials")
	assert.Equal(t, "body-1", string(body))

	attempts, _, _ := up.counters()
	assert.Equal(t, 2, attempts, "both requests were proxied upstream")
	assert.Zero(t, f.engine.Counters().AuthFailures, "a valid pair is never counted as a failure")
}

// assertWrongPairRefused drives one refused request with the presented pair
// user:pass and asserts the refusal, the count and the value-free log.
func assertWrongPairRefused(t *testing.T, user, pass string) {
	t.Helper()
	up := &fakeUpstream{tcp: true}
	f := newAuthFixture(t, up, "proxy-user", "proxy-pass")
	conn, br := dialAuth(t, f)
	req := "GET http://example.com/hello HTTP/1.1\r\nHost: example.com\r\n" +
		"Proxy-Authorization: " + proxyAuthField(user, pass) + "\r\n\r\n"
	_, err := io.WriteString(conn, req)
	require.NoError(t, err)
	requireChallenge(t, br)
	readClosedAfterResponse(t, conn, br)
	assert.Equal(t, uint64(1), f.engine.Counters().AuthFailures,
		"one refused request with wrong credentials counts one auth failure")
	// The log must never carry the credentials in any form: the decoded
	// values of the presented and the configured pair (an access log must not
	// reveal the real secret either), their standard-base64 tokens, and the
	// wire form "Basic <token>" — a debug line printing the presented
	// Proxy-Authorization value would otherwise pass every decoded check.
	presentedToken := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	configuredToken := base64.StdEncoding.EncodeToString([]byte("proxy-user:proxy-pass"))
	logs := f.logs.String()
	assert.Contains(t, logs, "event=rotation_auth_failed proto=http")
	assert.NotContains(t, logs, user, "the presented username must never be logged")
	assert.NotContains(t, logs, pass, "the presented password must never be logged")
	assert.NotContains(t, logs, presentedToken, "the presented base64 token must never be logged")
	assert.NotContains(t, logs, "Basic "+presentedToken,
		"the presented wire form must never be logged")
	assert.NotContains(t, logs, "proxy-user", "the configured username must never be logged")
	assert.NotContains(t, logs, "proxy-pass", "the configured password must never be logged")
	assert.NotContains(t, logs, configuredToken, "the configured base64 token must never be logged")
	assert.NotContains(t, logs, "Basic "+configuredToken,
		"the configured wire form must never be logged")
	attempts, _, _ := up.counters()
	assert.Zero(t, attempts, "refused credentials never dial upstream")
}

// TestProxyAuthWrongPairClosesTheConnection pins the wrong-credential path:
// a presented but wrong pair is refused with the same 407, the connection
// closes, one auth failure is counted per refused request, the presented
// value never reaches the log, and the right pair written afterwards on the
// same connection is never answered.
func TestProxyAuthWrongPairClosesTheConnection(t *testing.T) {
	t.Run("wrong password", func(t *testing.T) {
		assertWrongPairRefused(t, "proxy-user", "wrong-pass")
	})
	t.Run("wrong username", func(t *testing.T) {
		assertWrongPairRefused(t, "wrong-user", "proxy-pass")
	})
	t.Run("the right pair afterwards is never answered", func(t *testing.T) {
		up := &fakeUpstream{tcp: true}
		f := newAuthFixture(t, up, "proxy-user", "proxy-pass")
		conn, br := dialAuth(t, f)
		wrong := "GET http://example.com/hello HTTP/1.1\r\nHost: example.com\r\n" +
			"Proxy-Authorization: " + proxyAuthField("wrong-user", "wrong-pass") + "\r\n\r\n"
		_, err := io.WriteString(conn, wrong)
		require.NoError(t, err)
		requireChallenge(t, br)
		readClosedAfterResponse(t, conn, br)

		// The right pair, written after the server closed. A write on a
		// closed socket may fail locally; that is not the assertion. The
		// assertion is that no response bytes ever arrive for it.
		_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
		right := "GET http://example.com/hello HTTP/1.1\r\nHost: example.com\r\n" +
			"Proxy-Authorization: " + proxyAuthField("proxy-user", "proxy-pass") + "\r\n\r\n"
		_, _ = io.WriteString(conn, right)
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 512)
		n, _ := conn.Read(buf)
		assert.Zero(t, n, "the connection must never answer after it was closed")

		attempts, _, _ := up.counters()
		assert.Zero(t, attempts, "nothing is dialled for refused credentials")
		assert.Equal(t, uint64(1), f.engine.Counters().AuthFailures,
			"only the refused request is counted")
	})
}

// TestProxyAuthAbsentWithoutPair pins the no-pair contract (design §4.8):
// without a pair configured, a request without credentials is proxied
// exactly as before.
func TestProxyAuthAbsentWithoutPair(t *testing.T) {
	up := &fakeUpstream{tcp: true, script: func(int, *Head, []byte) fakeReply {
		return fakeReply{status: http.StatusOK, body: "ok"}
	}}
	f := newAuthFixture(t, up, "", "")
	conn, br := dialAuth(t, f)
	sendGet(t, conn, "http://example.com/hello", "example.com")
	_, status, body := readResponse(t, br)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, "ok", string(body))
	assert.Zero(t, f.engine.Counters().AuthFailures,
		"a challenge-less open proxy never counts auth failures")
}
