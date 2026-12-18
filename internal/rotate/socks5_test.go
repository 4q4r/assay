package rotate

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"

	"assay/internal/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mixedProxyHarness(t *testing.T, nodes []model.SelectedNode, up *fakeUpstream) *proxyHarness {
	t.Helper()
	cfg := testProxyConfig()
	tags := make([]string, 0, len(nodes))
	for _, node := range nodes {
		tags = append(tags, node.Tag)
	}
	core := &engineFakeCore{live: tags}
	secret := engineSecretPath(t)
	engine, err := New(EngineConfig{
		Slots:          len(nodes),
		AcquireTimeout: time.Second,
		BalancerPrefix: "rot_",
		SecretFile:     secret,
	}, EngineDeps{Core: core, Clock: realClock{}, LogOut: &safeLog{}})
	require.NoError(t, err)
	geo := map[string]*model.GeoRecord{}
	engine.Update(&model.Selection{Nodes: nodes}, geo, tags)

	server := NewServer(engine, cfg, nil, ServerOptions{
		Clock: realClock{},
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			return up.dial(ctx, network, address)
		},
	})
	client, serverConn := net.Pipe()
	done := startProxyHandler(server, serverConn)
	t.Cleanup(func() {
		_ = client.Close()
		_ = serverConn.Close()
		joinProxyHandler(t, done)
	})
	return &proxyHarness{
		client:   client,
		clientBR: bufio.NewReader(client),
		engine:   engine,
		core:     core,
		upstream: up,
		server:   server,
	}
}

func readSOCKS5Reply(t *testing.T, r io.Reader) (byte, byte, byte, string, int) { //nolint:unparam // keeps full SOCKS5 reply shape
	t.Helper()
	head := make([]byte, 4)
	_, err := io.ReadFull(r, head)
	require.NoError(t, err)
	ver, rep, atyp := head[0], head[1], head[3]
	var host string
	switch atyp {
	case 0x01:
		raw := make([]byte, 4)
		_, err = io.ReadFull(r, raw)
		require.NoError(t, err)
		host = net.IP(raw).String()
	case 0x03:
		l := make([]byte, 1)
		_, err = io.ReadFull(r, l)
		require.NoError(t, err)
		raw := make([]byte, l[0])
		_, err = io.ReadFull(r, raw)
		require.NoError(t, err)
		host = string(raw)
	case 0x04:
		raw := make([]byte, 16)
		_, err = io.ReadFull(r, raw)
		require.NoError(t, err)
		host = net.IP(raw).String()
	default:
		t.Fatalf("unknown atyp 0x%02x", atyp)
	}
	p := make([]byte, 2)
	_, err = io.ReadFull(r, p)
	require.NoError(t, err)
	portNum := int(binary.BigEndian.Uint16(p))
	addr := net.JoinHostPort(host, strconv.Itoa(portNum))
	return ver, rep, atyp, addr, portNum
}

func socks5Greeting(t *testing.T, conn net.Conn, methods ...byte) (byte, byte) {
	t.Helper()
	msg := append([]byte{0x05, byte(len(methods))}, methods...)
	_, err := conn.Write(msg)
	require.NoError(t, err)
	reply := make([]byte, 2)
	_, err = io.ReadFull(conn, reply)
	require.NoError(t, err)
	return reply[0], reply[1]
}

func socks5ConnectRequest(host string, port int) []byte {
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
	req = append(req, host...)
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(port))
	return append(req, p[:]...)
}

func readHTTPStatus(t *testing.T, br *bufio.Reader) int {
	t.Helper()
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	require.NoError(t, err)
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestMixedPortSniff(t *testing.T) {
	t.Run("socks5 greeting routes to socks5", func(t *testing.T) {
		up := &fakeUpstream{}
		h := mixedProxyHarness(t, testNodes(1), up)
		ver, method := socks5Greeting(t, h.client, 0x00)
		assert.EqualValues(t, 0x05, ver)
		assert.EqualValues(t, 0x00, method)
	})

	t.Run("connect routes to http", func(t *testing.T) {
		up := &fakeUpstream{}
		h := mixedProxyHarness(t, testNodes(1), up)
		_, err := io.WriteString(h.client, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
		require.NoError(t, err)
		assert.Equal(t, 200, readHTTPStatus(t, h.clientBR))
	})

	t.Run("absolute-form get routes to http", func(t *testing.T) {
		up := &fakeUpstream{script: func(_ int, _ *Head, _ []byte) fakeReply { return fakeReply{status: 200, body: "ok"} }}
		h := mixedProxyHarness(t, testNodes(1), up)
		_, err := io.WriteString(h.client, "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
		require.NoError(t, err)
		assert.Equal(t, 200, readHTTPStatus(t, h.clientBR))
	})

	t.Run("tls record is closed with no bytes", func(t *testing.T) {
		up := &fakeUpstream{}
		h := mixedProxyHarness(t, testNodes(1), up)
		_, err := h.client.Write([]byte{0x16, 0x03, 0x01, 0x00, 0x01})
		if err != nil {
			// macOS net.Pipe can return io.ErrClosedPipe when the server closes first.
			require.ErrorIs(t, err, io.ErrClosedPipe)
		}
		if err := h.client.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
			// macOS net.Pipe can return io.ErrClosedPipe when the server closes first.
			require.ErrorIs(t, err, io.ErrClosedPipe)
		}
		buf := make([]byte, 1)
		n, readErr := h.client.Read(buf)
		assert.Zero(t, n)
		assert.Error(t, readErr)
	})

	t.Run("origin-form get without host is closed", func(t *testing.T) {
		up := &fakeUpstream{}
		h := mixedProxyHarness(t, testNodes(1), up)
		_, err := io.WriteString(h.client, "GET / HTTP/1.1\r\n\r\n")
		if err != nil {
			// macOS net.Pipe can return io.ErrClosedPipe when the server closes first.
			require.ErrorIs(t, err, io.ErrClosedPipe)
		}
		if err := h.client.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
			// macOS net.Pipe can return io.ErrClosedPipe when the server closes first.
			require.ErrorIs(t, err, io.ErrClosedPipe)
		}
		buf := make([]byte, 1)
		n, readErr := h.client.Read(buf)
		assert.Zero(t, n)
		assert.Error(t, readErr)
	})
}

func TestSOCKS5NoAuthOnly(t *testing.T) {
	up := &fakeUpstream{}
	h := mixedProxyHarness(t, testNodes(1), up)
	ver, method := socks5Greeting(t, h.client, 0x00, 0x02)
	assert.EqualValues(t, 0x05, ver)
	assert.EqualValues(t, 0x00, method)
}

func TestSOCKS5RefusesUsernamePassword(t *testing.T) {
	up := &fakeUpstream{}
	h := mixedProxyHarness(t, testNodes(1), up)
	ver, method := socks5Greeting(t, h.client, 0x02)
	assert.EqualValues(t, 0x05, ver)
	assert.EqualValues(t, 0xff, method)
}

func TestSOCKS5RejectsBIND(t *testing.T) {
	up := &fakeUpstream{}
	h := mixedProxyHarness(t, testNodes(1), up)
	_, method := socks5Greeting(t, h.client, 0x00)
	require.EqualValues(t, 0x00, method)
	req := []byte{0x05, 0x02, 0x00, 0x01, 127, 0, 0, 1, 0, 80}
	_, err := h.client.Write(req)
	require.NoError(t, err)
	ver, rep, _, _, _ := readSOCKS5Reply(t, h.clientBR) //nolint:dogsled // test asserts only version/reply
	assert.EqualValues(t, 0x05, ver)
	assert.EqualValues(t, 0x07, rep)
}

func TestSOCKS5AddressTypes(t *testing.T) {
	cases := []struct {
		name string
		atyp byte
		addr []byte
		host string
	}{
		{"ipv4", 0x01, []byte{127, 0, 0, 1}, "127.0.0.1"},
		{"domain", 0x03, append([]byte{byte(len("example.com"))}, []byte("example.com")...), "example.com"},
		{"ipv6", 0x04, net.ParseIP("::1").To16(), "::1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			up := &fakeUpstream{}
			h := mixedProxyHarness(t, testNodes(1), up)
			_, method := socks5Greeting(t, h.client, 0x00)
			require.EqualValues(t, 0x00, method)
			req := []byte{0x05, 0x01, 0x00, tc.atyp}
			req = append(req, tc.addr...)
			req = append(req, 0x01, 0xbb) // port 443
			_, err := h.client.Write(req)
			require.NoError(t, err)
			ver, rep, atyp, addr, port := readSOCKS5Reply(t, h.clientBR)
			_ = atyp
			_ = addr
			_ = port
			assert.EqualValues(t, 0x05, ver)
			assert.EqualValues(t, 0x00, rep)
			connects, _, _ := up.counters()
			require.Equal(t, 1, connects)
			last := up.lastConnect(t)
			assert.Equal(t, "CONNECT "+net.JoinHostPort(tc.host, "443")+" HTTP/1.1", last.Line)
		})
	}
}

func TestSOCKS5ConnectRelaysBytes(t *testing.T) {
	up := &fakeUpstream{tunnel: func(_ int, conn net.Conn, br *bufio.Reader, _ string) {
		_, _ = io.WriteString(conn, "pong")
		buf := make([]byte, 4)
		_, _ = io.ReadFull(br, buf)
		_, _ = conn.Write(buf)
	}}
	h := mixedProxyHarness(t, testNodes(1), up)
	_, method := socks5Greeting(t, h.client, 0x00)
	require.EqualValues(t, 0x00, method)
	_, err := h.client.Write(socks5ConnectRequest("example.com", 443))
	require.NoError(t, err)
	ver, rep, _, _, _ := readSOCKS5Reply(t, h.clientBR) //nolint:dogsled // test only needs status
	require.EqualValues(t, 0x05, ver)
	require.EqualValues(t, 0x00, rep)
	_, err = io.WriteString(h.client, "ping")
	require.NoError(t, err)
	buf := make([]byte, 8)
	n, err := io.ReadFull(h.clientBR, buf)
	require.NoError(t, err)
	assert.Equal(t, "pongping", string(buf[:n]))
}

func TestSOCKS5FailsClosedWhenNoSlot(t *testing.T) {
	up := &fakeUpstream{}
	cfg := testProxyConfig()
	core := &engineFakeCore{}
	engine := engineNew(t, core, 1, 20*time.Millisecond)
	engine.Update(&model.Selection{}, map[string]*model.GeoRecord{}, nil)

	server := NewServer(engine, cfg, nil, ServerOptions{Clock: realClock{}, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		return up.dial(ctx, network, address)
	}})
	client, serverConn := net.Pipe()
	done := startProxyHandler(server, serverConn)
	defer func() { _ = client.Close(); _ = serverConn.Close(); joinProxyHandler(t, done) }()
	br := bufio.NewReader(client)

	_, method := socks5Greeting(t, client, 0x00)
	require.EqualValues(t, 0x00, method)
	_, err := client.Write(socks5ConnectRequest("example.com", 443))
	require.NoError(t, err)
	ver, rep, _, _, _ := readSOCKS5Reply(t, br) //nolint:dogsled // test asserts only version/reply
	assert.EqualValues(t, 0x05, ver)
	assert.EqualValues(t, 0x01, rep)
}
