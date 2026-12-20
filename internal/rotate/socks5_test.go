package rotate

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"assay/internal/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// socksFixture drives the real mixed-port Server over a loopback TCP listener
// with a real engine and the fakeUpstream dial seam. Real sockets, not pipes:
// the closed-with-nothing-written assertions must observe a server-side close
// (a FIN) rather than racing a pipe teardown.
type socksFixture struct {
	listener net.Listener
	server   *Server
	engine   *Engine
	core     *fakeCore
	upstream *fakeUpstream
}

func newSOCKSFixture(t *testing.T, slots int, nodes []model.SelectedNode, up *fakeUpstream) *socksFixture {
	t.Helper()
	core := &fakeCore{}
	engine := testEngine(t, core, slots)
	if nodes == nil && slots > 0 {
		nodes = testNodes(slots)
	}
	if len(nodes) > 0 {
		tags := make([]string, 0, len(nodes))
		for _, n := range nodes {
			tags = append(tags, n.Tag)
		}
		engine.Update(&model.Selection{Nodes: nodes}, nil, tags)
		require.NoError(t, engine.ReapplyPins(context.Background()))
	}
	server := NewServer(engine, ServerOptions{LogOut: &safeLog{}})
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
	return &socksFixture{listener: listener, server: server, engine: engine, core: core, upstream: up}
}

func dialSOCKS(t *testing.T, f *socksFixture) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", f.listener.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	return conn, bufio.NewReader(conn)
}

// readClosedWithNothingWritten asserts the server closed the connection
// without writing a single byte to it. A read deadline is NOT a close: a
// server that neither writes nor closes must fail this helper loudly.
func readClosedWithNothingWritten(t *testing.T, conn net.Conn) {
	t.Helper()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(1*time.Second)))
	buf := make([]byte, 64)
	n, readErr := conn.Read(buf)
	assert.Zero(t, n, "the connection must close with nothing written")
	if isTimeoutError(readErr) {
		t.Fatalf("the read deadline expired: the server did not close the connection (a timeout is not a close)")
	}
	require.Error(t, readErr, "the server must close the connection")
	assert.True(t,
		errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF),
		"the server must close the connection with a FIN, got %v", readErr)
}

func socksHandshake(t *testing.T, conn net.Conn, br *bufio.Reader) {
	t.Helper()
	_, err := conn.Write([]byte{0x05, 0x01, 0x00})
	require.NoError(t, err)
	reply := make([]byte, 2)
	_, err = io.ReadFull(br, reply)
	require.NoError(t, err)
	require.Equal(t, []byte{0x05, 0x00}, reply)
}

func socksConnectRequest(domain string, port int) []byte {
	req := make([]byte, 0, len(domain)+7)
	req = append(req, 0x05, socks5CmdConnect, 0x00, socks5AtypDomain, byte(len(domain)))
	req = append(req, domain...)
	req = append(req, byte(port>>8), byte(port&0xff))
	return req
}

// TestMixedPortSniff pins protocol detection on the mixed listener: the first
// bytes route to SOCKS5 or HTTP; a first byte that is neither SOCKS5 nor an
// HTTP request start, and an HTTP request line without a usable Host, close
// with nothing written (design §4.1); a request line with a malformed Host
// authority is answered with 400 (round 3).
func TestMixedPortSniff(t *testing.T) {
	up := &fakeUpstream{tcp: true, script: func(int, *Head, []byte) fakeReply {
		return fakeReply{status: 200, body: "ok"}
	}}
	f := newSOCKSFixture(t, 2, nil, up)

	t.Run("socks5 handshake goes to socks5", func(t *testing.T) {
		conn, br := dialSOCKS(t, f)
		_, err := conn.Write([]byte{0x05, 0x01, 0x00})
		require.NoError(t, err)
		reply := make([]byte, 2)
		_, err = io.ReadFull(br, reply)
		require.NoError(t, err)
		assert.Equal(t, []byte{socks5Version, socks5MethodNoAuth}, reply, "the SOCKS5 server answers the method negotiation")
	})

	t.Run("http connect goes to http", func(t *testing.T) {
		conn, br := dialSOCKS(t, f)
		_, err := io.WriteString(conn, "CONNECT host.example:443 HTTP/1.1\r\nHost: host.example:443\r\n\r\n")
		require.NoError(t, err)
		_, head, err := readRawHead(br)
		require.NoError(t, err)
		assert.Equal(t, "HTTP/1.1 200 Connection Established", head.Line, "an HTTP CONNECT reaches the HTTP proxy path")
	})

	t.Run("plain http goes to http", func(t *testing.T) {
		conn, br := dialSOCKS(t, f)
		_, err := io.WriteString(conn, "GET http://host.example/ HTTP/1.1\r\nHost: host.example\r\n\r\n")
		require.NoError(t, err)
		_, head, err := readRawHead(br)
		require.NoError(t, err)
		require.NoError(t, err)
		assert.Equal(t, "HTTP/1.1 200 OK", head.Line, "an absolute-form request reaches the HTTP proxy path")
		body := readDecodedBody(t, br, head, 200)
		assert.Equal(t, "ok", string(body))
	})

	t.Run("origin form with host header routes", func(t *testing.T) {
		conn, br := dialSOCKS(t, f)
		_, err := io.WriteString(conn, "GET /path HTTP/1.1\r\nHost: origin.example\r\n\r\n")
		require.NoError(t, err)
		_, head, err := readRawHead(br)
		require.NoError(t, err)
		assert.Equal(t, "HTTP/1.1 200 OK", head.Line, "an origin-form request with a usable Host header is routed, not closed")
		body := readDecodedBody(t, br, head, 200)
		assert.Equal(t, "ok", string(body))
		connect := up.lastConnect(t)
		assert.Equal(t, "CONNECT origin.example:80 HTTP/1.1", connect.Line,
			"the upstream tunnel targets the Host header destination with the default port")
	})

	t.Run("tls record closes with nothing written", func(t *testing.T) {
		conn, _ := dialSOCKS(t, f)
		// A TLS ClientHello-shaped first byte with CRLF-terminated garbage:
		// neither 0x05 nor an HTTP method byte.
		_, err := conn.Write([]byte{0x16, 0x03, 0x01, 0x00, 0x2c, '\r', '\n', '\r', '\n'})
		require.NoError(t, err)
		readClosedWithNothingWritten(t, conn)
	})

	t.Run("bare request without host closes with nothing written", func(t *testing.T) {
		conn, _ := dialSOCKS(t, f)
		// The request line parses, but this origin-form request carries no
		// Host header: without a usable Host it is not a routable proxy
		// request and closes silently (design §4.1). A request line with a
		// malformed Host authority is answered with 400 instead (round 3).
		_, err := io.WriteString(conn, "GET / HTTP/1.1\r\n\r\n")
		require.NoError(t, err)
		readClosedWithNothingWritten(t, conn)
	})
}

// TestOriginFormHostRejected pins RFC 9112 §3.2's invalid-Host rule: an
// origin-form request whose Host authority is malformed is answered by the
// proxy itself with 400 Bad Request, and no upstream tunnel is opened.
func TestOriginFormHostRejected(t *testing.T) {
	up := &fakeUpstream{tcp: true, script: func(int, *Head, []byte) fakeReply {
		return fakeReply{status: 200, body: "ok"}
	}}
	f := newSOCKSFixture(t, 2, nil, up)
	cases := []struct{ name, host string }{
		{"several colons", "a:b:c"},
		{"embedded space", "bad host name"},
		{"url in the header", "http://evil.example"},
		{"empty value", ""},
		{"bare unbracketed ipv6", "::1"},
		{"unbalanced bracket", "[::1"},
		{"path in host", "evil.example/path"},
		{"port out of range", "origin.example:70000"},
		{"non numeric port", "origin.example:http"},
		{"empty port", "origin.example:"},
		{"control character in value", "bad\x01name"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before, _, _ := up.counters()
			conn, br := dialSOCKS(t, f)
			_, err := io.WriteString(conn, "GET /path HTTP/1.1\r\nHost: "+tc.host+"\r\n\r\n")
			require.NoError(t, err)
			_, head, err := readRawHead(br)
			require.NoError(t, err, "the proxy must answer the client itself")
			assert.Equal(t, "HTTP/1.1 400 Bad Request", head.Line, "a malformed Host authority must be rejected with 400")
			after, _, _ := up.counters()
			assert.Equal(t, before, after, "no upstream tunnel may be opened for a malformed Host")
		})
	}
}

// TestOriginFormHostAccepted pins the valid authority shapes the validator
// must keep routing (beyond the plain name already covered by the sniff
// subtest): bracketed IPv6 with and without a port, a name with a port, and
// the default port 80 when the header carries no port.
func TestOriginFormHostAccepted(t *testing.T) {
	up := &fakeUpstream{tcp: true, script: func(int, *Head, []byte) fakeReply {
		return fakeReply{status: 200, body: "ok"}
	}}
	f := newSOCKSFixture(t, 2, nil, up)
	cases := []struct{ name, host, wantTarget string }{
		{"bracketed ipv6 with port", "[2001:db8::1]:8443", "CONNECT [2001:db8::1]:8443 HTTP/1.1"},
		{"bracketed ipv6 without port", "[::1]", "CONNECT [::1]:80 HTTP/1.1"},
		{"name with port", "origin.example:8080", "CONNECT origin.example:8080 HTTP/1.1"},
		{"default port when absent", "absent-port.example", "CONNECT absent-port.example:80 HTTP/1.1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before, _, _ := up.counters()
			conn, br := dialSOCKS(t, f)
			_, err := io.WriteString(conn, "GET /path HTTP/1.1\r\nHost: "+tc.host+"\r\n\r\n")
			require.NoError(t, err)
			_, head, err := readRawHead(br)
			require.NoError(t, err)
			assert.Equal(t, "HTTP/1.1 200 OK", head.Line, "a valid authority must route")
			connect := up.lastConnect(t)
			assert.Equal(t, tc.wantTarget, connect.Line, "the upstream tunnel targets the Host authority")
			after, _, _ := up.counters()
			assert.Equal(t, before+1, after, "exactly one upstream tunnel is opened")
		})
	}
}

// TestSOCKS5NoAuthOnly pins the method negotiation: the server offers method
// 00 (no authentication) only.
func TestSOCKS5NoAuthOnly(t *testing.T) {
	f := newSOCKSFixture(t, 1, nil, &fakeUpstream{tcp: true})
	conn, br := dialSOCKS(t, f)
	_, err := conn.Write([]byte{0x05, 0x01, 0x00})
	require.NoError(t, err)
	reply := make([]byte, 2)
	_, err = io.ReadFull(br, reply)
	require.NoError(t, err)
	assert.Equal(t, []byte{socks5Version, socks5MethodNoAuth}, reply, "the server must offer method 00 only")
}

// TestSOCKS5RefusesUsernamePassword pins the refusal: a client offering only
// username/password (02) gets "no acceptable methods" (05 FF).
func TestSOCKS5RefusesUsernamePassword(t *testing.T) {
	f := newSOCKSFixture(t, 1, nil, &fakeUpstream{tcp: true})
	conn, br := dialSOCKS(t, f)
	_, err := conn.Write([]byte{0x05, 0x01, 0x02})
	require.NoError(t, err)
	reply := make([]byte, 2)
	_, err = io.ReadFull(br, reply)
	require.NoError(t, err)
	assert.Equal(t, []byte{socks5Version, socks5MethodNoAccept}, reply, "username/password must be refused with 05 FF")
	// The server closes after the refusal.
	_, err = br.ReadByte()
	assert.True(t, errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF), "the connection must close after the refusal, got %v", err)
}

// TestSOCKS5RejectsBIND pins the command gate: BIND (cmd 02) is refused with
// command not supported (07).
func TestSOCKS5RejectsBIND(t *testing.T) {
	f := newSOCKSFixture(t, 1, nil, &fakeUpstream{tcp: true})
	conn, br := dialSOCKS(t, f)
	socksHandshake(t, conn, br)
	_, err := conn.Write([]byte{0x05, socks5CmdBind, 0x00, socks5AtypIPv4, 127, 0, 0, 1, 0x1f, 0x90})
	require.NoError(t, err)
	reply := make([]byte, 10)
	_, err = io.ReadFull(br, reply)
	require.NoError(t, err)
	assert.Equal(t, []byte{socks5Version, socks5ReplyCmdNotSup, 0x00, socks5AtypIPv4, 0, 0, 0, 0, 0, 0}, reply,
		"BIND must be refused with reply 05 07 00 01")
}

// TestSOCKS5AddressTypes pins all three address types: IPv4, IPv6 and domain
// CONNECTs reach the upstream CONNECT with the same host:port.
func TestSOCKS5AddressTypes(t *testing.T) {
	cases := []struct {
		name       string
		request    []byte
		wantTarget string
	}{
		{
			name: "ipv4",
			request: []byte{
				0x05, socks5CmdConnect, 0x00, socks5AtypIPv4, 1, 2, 3, 4, 0x01, 0xbb,
			},
			wantTarget: "CONNECT 1.2.3.4:443 HTTP/1.1",
		},
		{
			name: "domain",
			request: append(append([]byte{
				0x05, socks5CmdConnect, 0x00, socks5AtypDomain, byte(len("domain.example")),
			}, "domain.example"...), 0x01, 0xbb),
			wantTarget: "CONNECT domain.example:443 HTTP/1.1",
		},
		{
			name: "ipv6",
			request: []byte{
				0x05, socks5CmdConnect, 0x00, socks5AtypIPv6,
				0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x01, 0xbb,
			},
			wantTarget: "CONNECT [2001:db8::1]:443 HTTP/1.1",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			up := &fakeUpstream{tcp: true}
			f := newSOCKSFixture(t, 1, nil, up)
			conn, br := dialSOCKS(t, f)
			socksHandshake(t, conn, br)
			_, err := conn.Write(tc.request)
			require.NoError(t, err)
			reply := make([]byte, 10)
			_, err = io.ReadFull(br, reply)
			require.NoError(t, err)
			require.EqualValues(t, socks5ReplyOK, reply[1])
			connect := up.lastConnect(t)
			assert.Equal(t, tc.wantTarget, connect.Line,
				"the upstream CONNECT must carry the same host:port the client addressed")
		})
	}
}

// TestSOCKS5ConnectRelaysBytes pins the data path: payload is relayed
// byte-identically from the client through the upstream and back.
func TestSOCKS5ConnectRelaysBytes(t *testing.T) {
	payload := []byte("hello-relay-bytes")
	up := &fakeUpstream{tcp: true, tunnel: func(_ int, upstream net.Conn, br *bufio.Reader, _ string) {
		buf := make([]byte, len(payload))
		read, err := io.ReadFull(br, buf)
		if err != nil {
			return
		}
		_, _ = upstream.Write(buf[:read])
	}}
	f := newSOCKSFixture(t, 1, nil, up)
	conn, br := dialSOCKS(t, f)
	socksHandshake(t, conn, br)
	_, err := conn.Write(socksConnectRequest("host.example", 9999))
	require.NoError(t, err)
	reply := make([]byte, 10)
	_, err = io.ReadFull(br, reply)
	require.NoError(t, err)
	require.EqualValues(t, socks5ReplyOK, reply[1])

	_, err = conn.Write(payload)
	require.NoError(t, err)
	echo := make([]byte, len(payload))
	_, err = io.ReadFull(br, echo)
	require.NoError(t, err)
	assert.Equal(t, payload, echo, "payload must survive the round trip byte-identically")
}

// TestSOCKS5FailsClosedWhenNoSlot pins fail-closed: an engine with no pinned
// slot answers the CONNECT with the SOCKS5 general failure reply (05 01 00 01).
func TestSOCKS5FailsClosedWhenNoSlot(t *testing.T) {
	f := newSOCKSFixture(t, 2, []model.SelectedNode{}, &fakeUpstream{tcp: true})
	conn, br := dialSOCKS(t, f)
	socksHandshake(t, conn, br)
	_, err := conn.Write(socksConnectRequest("host.example", 443))
	require.NoError(t, err)
	reply := make([]byte, 10)
	_, err = io.ReadFull(br, reply)
	require.NoError(t, err)
	assert.Equal(t, []byte{socks5Version, socks5ReplyFail, 0x00, socks5AtypIPv4, 0, 0, 0, 0, 0, 0}, reply,
		"an empty pool must fail the CONNECT closed with reply 05 01 00 01")
	assert.EqualValues(t, 1, f.engine.Counters().PoolEmpty, "a truly empty ring is counted once")
}

// TestSOCKS5ConnectStageFailureFailsAfterThree pins Review Focus 5's SOCKS5
// half: three failed connect-stage attempts end the hit with the SOCKS5
// failure reply, no slot is evicted, and the dial budget is respected.
func TestSOCKS5ConnectStageFailureFailsAfterThree(t *testing.T) {
	up := &fakeUpstream{tcp: true, dialErr: func(int) error {
		return errors.New("dial refused")
	}}
	f := newSOCKSFixture(t, 3, nil, up)
	conn, br := dialSOCKS(t, f)
	socksHandshake(t, conn, br)
	_, err := conn.Write(socksConnectRequest("host.example", 443))
	require.NoError(t, err)
	reply := make([]byte, 10)
	_, err = io.ReadFull(br, reply)
	require.NoError(t, err)
	assert.EqualValues(t, socks5ReplyFail, reply[1], "three failed connect-stage attempts must end with the 0x01 failure reply")
	assert.Equal(t, 3, up.attempts, "exactly maxAttempts upstream dials may run")
	for _, s := range f.engine.LiveSlots() {
		assert.True(t, s.Pinned, "connect-stage failures never evict a slot")
	}
}
