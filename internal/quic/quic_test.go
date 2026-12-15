package quic

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	quicgo "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testTLS issues a throwaway self-signed leaf for 127.0.0.1 and localhost.
// The listener contract only requires a usable leaf for [rotate.quic].host;
// production supplies one issued by the rotation CA.
func testTLS(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "quic-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)
	return &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{http3.NextProtoH3}}
}

// fakeFlow is the rotate-side flow seam: it records the close reason exactly
// once and signals Done like the real registry flow.
type fakeFlow struct {
	slot   int
	user   string
	pass   string
	reason atomic.Value
	done   chan struct{}
	once   sync.Once
	closes atomic.Int32
}

func newFakeFlow(slot int) *fakeFlow {
	return &fakeFlow{
		slot: slot,
		user: "rot-" + string(rune('0'+slot)),
		pass: "pass-" + string(rune('0'+slot)),
		done: make(chan struct{}),
	}
}

func (f *fakeFlow) SlotIndex() int        { return f.slot }
func (f *fakeFlow) SlotUser() string      { return f.user }
func (f *fakeFlow) SlotPassword() string  { return f.pass }
func (f *fakeFlow) Done() <-chan struct{} { return f.done }
func (f *fakeFlow) CloseReason() string {
	reason, _ := f.reason.Load().(string)
	return reason
}

func (f *fakeFlow) Close(reason string) {
	f.once.Do(func() {
		f.closes.Add(1)
		f.reason.Store(reason)
		close(f.done)
	})
}

// fakeFlows is the FlowStarter seam: it counts acquisitions and can inject a
// capacity error.
type fakeFlows struct {
	mu    sync.Mutex
	next  int
	flows []*fakeFlow
	err   error
}

func (f *fakeFlows) StartFlow(_ context.Context, _ string) (Flow, error) { //nolint:ireturn // the FlowStarter seam
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	flow := newFakeFlow(f.next)
	f.next++
	f.flows = append(f.flows, flow)
	return flow, nil
}

func (f *fakeFlows) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.flows)
}

func (f *fakeFlows) last() *fakeFlow {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.flows) == 0 {
		return nil
	}
	return f.flows[len(f.flows)-1]
}

// fakeRelay is an in-memory relay: Send records payloads and Receive blocks
// until a payload is pushed or the context ends.
type fakeRelay struct {
	sent  chan []byte
	recv  chan []byte
	close sync.Once
	done  chan struct{}
}

func newFakeRelay() *fakeRelay {
	return &fakeRelay{
		sent: make(chan []byte, 16),
		recv: make(chan []byte, 16),
		done: make(chan struct{}),
	}
}

func (r *fakeRelay) Send(payload []byte) error {
	select {
	case r.sent <- append([]byte(nil), payload...):
		return nil
	case <-r.done:
		return errors.New("relay closed")
	}
}

func (r *fakeRelay) Receive(ctx context.Context) ([]byte, error) {
	select {
	case payload := <-r.recv:
		return payload, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-r.done:
		return nil, errors.New("relay closed")
	}
}

func (r *fakeRelay) Close() error {
	r.close.Do(func() { close(r.done) })
	return nil
}

func (r *fakeRelay) isClosed() bool {
	select {
	case <-r.done:
		return true
	default:
		return false
	}
}

type fakeDialer struct {
	mu    sync.Mutex
	specs []RelaySpec
	relay Relay
	err   error
}

func (d *fakeDialer) Dial(_ context.Context, spec RelaySpec) (Relay, error) { //nolint:ireturn // the RelayDialer seam
	d.mu.Lock()
	defer d.mu.Unlock()
	d.specs = append(d.specs, spec)
	if d.err != nil {
		return nil, d.err
	}
	if d.relay == nil {
		d.relay = newFakeRelay()
	}
	return d.relay, nil
}

// startTestServer binds the listener on an ephemeral port and serves it.
func startTestServer(t *testing.T, opts Options) *Server {
	t.Helper()
	if opts.TLS == nil {
		opts.TLS = testTLS(t)
	}
	if opts.Bind == "" {
		opts.Bind = "127.0.0.1"
	}
	if opts.InternalUDPPort == 0 {
		opts.InternalUDPPort = 10813
	}
	server, err := New(opts)
	require.NoError(t, err)
	packet, err := server.Listen()
	require.NoError(t, err)
	served := make(chan error, 1)
	go func() { served <- server.Serve(packet) }()
	t.Cleanup(func() {
		_ = server.Close()
		select {
		case <-served:
		case <-time.After(2 * time.Second):
		}
	})
	return server
}

type testClient struct {
	stream *http3.RequestStream
	conn   *quicgo.Conn
	resp   *http.Response
}

// testResponse wraps the extended-CONNECT response. Its body IS the CONNECT
// stream, closed through testClient/stream; the wrapper keeps bodyclose from
// treating this test seam as an unclosed ordinary HTTP response.
type testResponse struct{ *http.Response }

const (
	// testDialContextBudget is the wall-clock budget a test dial gets from its
	// own context.
	testDialContextBudget = 10 * time.Second
	// testHandshakeTimeout overrides quic-go's default handshake idle timeout
	// (protocol.DefaultHandshakeIdleTimeout, 5 s). CI run 49226795724, job
	// 151441026194 (test (macos-latest -race)) failed TestTargetValidation/
	// zero_port at the dial in 5.00 s with "timeout: no recent network
	// activity" — the library default fired before the test's own 10 s context
	// could decide. The explicit budget must outlast testDialContextBudget so
	// the context, not the library default, is the only deadline in play: a
	// genuinely dead peer still fails the dial, only at 10 s and with the
	// context's verdict.
	testHandshakeTimeout = 15 * time.Second
)

// testQUICConfig is the only QUIC transport config the package's tests hand to
// quic-go: datagrams vary per case, the handshake budget does not.
func testQUICConfig(datagrams bool) *quicgo.Config {
	return &quicgo.Config{
		EnableDatagrams:      datagrams,
		HandshakeIdleTimeout: testHandshakeTimeout,
	}
}

// dialTestStream opens one extended-CONNECT request stream to the listener
// with HTTP datagrams negotiated.
func dialTestStream(t *testing.T, addr, method, proto, path string, headers map[string]string) (*testClient, *testResponse) {
	t.Helper()
	return dialTestStreamWith(t, addr, method, proto, path, headers, true)
}

// dialTestStreamWith opens one extended-CONNECT request stream with datagrams
// explicitly enabled or disabled — the capsule fallback is selected by the
// client's SETTINGS, so the off case must not negotiate them at all.
func dialTestStreamWith(t *testing.T, addr, method, proto, path string, headers map[string]string,
	datagrams bool,
) (*testClient, *testResponse) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testDialContextBudget)
	t.Cleanup(cancel)
	conn, err := quicgo.DialAddr(ctx, addr, &tls.Config{
		InsecureSkipVerify: true, // the leaf is a throwaway loopback certificate
		NextProtos:         []string{http3.NextProtoH3},
	}, testQUICConfig(datagrams))
	require.NoError(t, err)
	transport := &http3.Transport{EnableDatagrams: datagrams}
	client := transport.NewClientConn(conn)
	t.Cleanup(func() { _ = transport.Close() })
	select {
	case <-client.ReceivedSettings():
	case <-ctx.Done():
		t.Fatal("server settings never arrived")
	}
	stream, err := client.OpenRequestStream(ctx)
	require.NoError(t, err)
	req := &http.Request{
		Method: method,
		URL:    &url.URL{Scheme: "https", Host: addr, Path: path},
		Host:   addr,
		Proto:  proto,
		Header: http.Header{},
	}
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	require.NoError(t, stream.SendRequestHeader(req))
	response, err := stream.ReadResponse() //nolint:bodyclose // the response body IS the CONNECT stream
	require.NoError(t, err)
	require.NotNil(t, response)
	tc := &testClient{stream: stream, conn: conn, resp: response}
	return tc, &testResponse{response}
}

func basicAuth(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func listenAddr(server *Server) string {
	addr := server.Addr()
	if addr == nil {
		return ""
	}
	return addr.String()
}

// TestTestQUICConfigHandshakeBudget pins the transport seam: the explicit
// handshake budget must outlast the test dial context, otherwise quic-go's 5 s
// default decides a slow -race dial before the context can (CI run 49226795724,
// job 151441026194). The two constants are independent, so a shrunken handshake
// budget fails here rather than as a flake on a loaded runner.
func TestTestQUICConfigHandshakeBudget(t *testing.T) {
	config := testQUICConfig(true)
	require.NotNil(t, config)
	assert.True(t, config.EnableDatagrams, "datagrams follow the per-case flag")
	assert.GreaterOrEqual(t, config.HandshakeIdleTimeout, testDialContextBudget,
		"the QUIC handshake budget must not expire before the test dial context")
}

// TestExtendedConnectOnlyConnectUDP pins §15.8.1: exactly one protocol is
// accepted at the fixed template; ordinary HTTP and foreign protocols get a
// classified rejection and never reach a flow.
func TestExtendedConnectOnlyConnectUDP(t *testing.T) {
	flows := &fakeFlows{}
	server := startTestServer(t, Options{
		Flows:         flows,
		RelayDialer:   &fakeDialer{},
		MaxUDPPayload: 1200,
		IdleTimeout:   time.Minute,
	})

	client, response := dialTestStream(t, listenAddr(server), http.MethodConnect, "connect-udp", "/udp/echo.test/7000/", nil)
	require.Equal(t, http.StatusOK, response.StatusCode)
	assert.Equal(t, "?1", response.Header.Get(http3.CapsuleProtocolHeader))
	assert.Empty(t, response.Header.Get("Alt-Svc"))
	require.Eventually(t, func() bool { return flows.count() == 1 }, time.Second, 10*time.Millisecond)
	require.NoError(t, client.stream.Close())

	_, webtransport := dialTestStream(t, listenAddr(server), http.MethodConnect, "webtransport", "/udp/echo.test/7000/", nil)
	assert.Equal(t, http.StatusNotImplemented, webtransport.StatusCode)

	_, connectIP := dialTestStream(t, listenAddr(server), http.MethodConnect, "connect-ip", "/udp/echo.test/7000/", nil)
	assert.Equal(t, http.StatusNotImplemented, connectIP.StatusCode)

	_, get := dialTestStream(t, listenAddr(server), http.MethodGet, "HTTP/3.0", "/udp/echo.test/7000/", nil)
	assert.Equal(t, http.StatusNotImplemented, get.StatusCode)
	assert.Equal(t, 1, flows.count(), "only the connect-udp request acquired a flow")
}

// TestTargetValidation pins §15.8.2: userinfo, non-numeric/out-of-range ports
// and any path that does not match the template are 400 and never acquire.
func TestTargetValidation(t *testing.T) {
	flows := &fakeFlows{}
	server := startTestServer(t, Options{
		Flows:         flows,
		RelayDialer:   &fakeDialer{},
		MaxUDPPayload: 1200,
		IdleTimeout:   time.Minute,
	})

	cases := []struct {
		name string
		path string
	}{
		{"userinfo", "/udp/user@example.com/443/"},
		{"non-numeric port", "/udp/example.com/notaport/"},
		{"zero port", "/udp/example.com/0/"},
		{"port too large", "/udp/example.com/70000/"},
		{"path mismatch", "/other/example.com/443/"},
		{"trailing segment", "/udp/example.com/443/extra"},
		{"missing trailing slash", "/udp/example.com/443"},
		{"empty host", "/udp//443/"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, response := dialTestStream(t, listenAddr(server), http.MethodConnect, "connect-udp", tc.path, nil)
			assert.Equal(t, http.StatusBadRequest, response.StatusCode, "path %q", tc.path)
			_ = client.stream.Close() // the rejected request was reset server-side
		})
	}
	assert.Zero(t, flows.count(), "a rejected target never acquires a flow")
}

// TestNoAltSvc pins §15.8.1: the listener never advertises another endpoint.
func TestNoAltSvc(t *testing.T) {
	server := startTestServer(t, Options{
		Flows:         &fakeFlows{},
		RelayDialer:   &fakeDialer{},
		MaxUDPPayload: 1200,
		IdleTimeout:   time.Minute,
	})
	_, get := dialTestStream(t, listenAddr(server), http.MethodGet, "HTTP/3.0", "/", nil)
	assert.Equal(t, http.StatusNotImplemented, get.StatusCode)
	assert.Empty(t, get.Header.Get("Alt-Svc"))

	_, ok := dialTestStream(t, listenAddr(server), http.MethodConnect, "connect-udp", "/udp/echo.test/7000/", nil)
	assert.Equal(t, http.StatusOK, ok.StatusCode)
	assert.Empty(t, ok.Header.Get("Alt-Svc"))
}

// TestListenerShutdownDrains pins §15.8.1/§15.8.6: shutdown closes live flows
// with reason=shutdown, waits for handlers to return, and reports completion.
func TestListenerShutdownDrains(t *testing.T) {
	flows := &fakeFlows{}
	server := startTestServer(t, Options{
		Flows:         flows,
		RelayDialer:   &fakeDialer{},
		MaxUDPPayload: 1200,
		IdleTimeout:   time.Minute,
	})
	client, response := dialTestStream(t, listenAddr(server), http.MethodConnect, "connect-udp", "/udp/echo.test/7000/", nil)
	require.Equal(t, http.StatusOK, response.StatusCode)
	require.Eventually(t, func() bool { return flows.count() == 1 }, time.Second, 10*time.Millisecond)
	flow := flows.last()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	require.NoError(t, server.Shutdown(ctx))
	require.Eventually(t, func() bool {
		select {
		case <-flow.Done():
			return true
		default:
			return false
		}
	}, time.Second, 10*time.Millisecond, "shutdown must drain the live flow")
	assert.Equal(t, "shutdown", flow.CloseReason())
	_ = client.stream.Close()
}

// TestCapacityIs503 pins the capacity classification: a full pool is 503 and
// never a silently reused slot.
func TestCapacityIs503(t *testing.T) {
	flows := &fakeFlows{err: ErrCapacity}
	server := startTestServer(t, Options{
		Flows:         flows,
		RelayDialer:   &fakeDialer{},
		MaxUDPPayload: 1200,
		IdleTimeout:   time.Minute,
	})
	_, response := dialTestStream(t, listenAddr(server), http.MethodConnect, "connect-udp", "/udp/echo.test/7000/", nil)
	assert.Equal(t, http.StatusServiceUnavailable, response.StatusCode)
}

// TestAuthRequired pins §15.8.2: listener Basic auth is checked before a slot
// is acquired, with the TCP realm and header names.
func TestAuthRequired(t *testing.T) {
	flows := &fakeFlows{}
	server := startTestServer(t, Options{
		Flows:         flows,
		RelayDialer:   &fakeDialer{},
		MaxUDPPayload: 1200,
		IdleTimeout:   time.Minute,
		RequireAuth:   true,
		Username:      "alice",
		Password:      "secret",
	})
	_, response := dialTestStream(t, listenAddr(server), http.MethodConnect, "connect-udp", "/udp/echo.test/7000/", nil)
	assert.Equal(t, http.StatusProxyAuthRequired, response.StatusCode)
	assert.Equal(t, `Basic realm="assay"`, response.Header.Get("Proxy-Authenticate"))
	assert.Zero(t, flows.count())

	_, allowed := dialTestStream(t, listenAddr(server), http.MethodConnect, "connect-udp", "/udp/echo.test/7000/",
		map[string]string{"Proxy-Authorization": basicAuth("alice", "secret")})
	require.Equal(t, http.StatusOK, allowed.StatusCode)
	require.Eventually(t, func() bool { return flows.count() == 1 }, time.Second, 10*time.Millisecond)
}
