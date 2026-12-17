package rotate

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"assay/internal/config"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mitmHarness runs the proxy on a real loopback listener so an h2 client can
// drive it, with the fake in-rot upstream behind the Dial seam.
type mitmHarness struct {
	addr       string
	server     *Server
	engine     *Engine
	upstream   *fakeUpstream
	logs       *safeLog
	proxyRoots *x509.CertPool
	cancel     context.CancelFunc
}

func newMITMHarness(
	t *testing.T,
	cfg config.RotateConfig,
	triggers []Trigger,
	up *fakeUpstream,
	originRoots *x509.CertPool,
) *mitmHarness {
	t.Helper()
	cfg.Intercept = true
	if len(cfg.InterceptPorts) == 0 {
		cfg.InterceptPorts = []int{443}
	}
	if cfg.Slots == 0 {
		cfg.Slots = 2
	}
	core := &engineFakeCore{}
	engine := engineNew(t, core, cfg.Slots, time.Second)
	engine.Update(engineSelection(testNodes(cfg.Slots)...), nil, nil)
	logs := &safeLog{}
	server := NewServer(engine, cfg, triggers, ServerOptions{
		Dial:        up.dial,
		LogOut:      logs,
		caDir:       t.TempDir(),
		originRoots: originRoots,
	})
	require.NotNil(t, server.mitm)
	require.NoError(t, server.mitm.caErr)

	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = server.Serve(ctx, ctx, listener) }()
	t.Cleanup(func() {
		cancel()
		_ = listener.Close()
	})

	return &mitmHarness{
		addr:       listener.Addr().String(),
		server:     server,
		engine:     engine,
		upstream:   up,
		logs:       logs,
		proxyRoots: server.mitm.ca.CertPool(),
		cancel:     cancel,
	}
}

// dialMITM performs CONNECT and the client-side TLS handshake with the CA the
// proxy minted. next is the exact ALPN list the client offers.
func (h *mitmHarness) dialMITM(t *testing.T, next []string) *tls.Conn {
	t.Helper()
	tlsConn, _, _ := h.dialMITMTimed(t, next)
	return tlsConn
}

// dialMITMTimed dials the intercepted session and reports both sides of the
// CONNECT acknowledgement. The configured max_session_age is absolute from the
// session start inside handleIntercept, which precedes the slot acquisition, the
// upstream tunnel open and that acknowledgement (§12.3). connectSent precedes
// that session start, so an age measured from it can only overstate the cut
// age; connectAt follows the session start, so an age measured from it
// understates the cut age by the pre-acknowledgement work. Tests bound the cut
// from below with connectSent and from above with connectAt.
func (h *mitmHarness) dialMITMTimed(t *testing.T, next []string) (*tls.Conn, time.Time, time.Time) {
	t.Helper()
	raw, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(context.Background(), "tcp", h.addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = raw.Close() })
	require.NoError(t, raw.SetDeadline(time.Now().Add(10*time.Second)))

	connectSent := time.Now()
	_, err = io.WriteString(raw, "CONNECT mitm.test:443 HTTP/1.1\r\nHost: mitm.test:443\r\n\r\n")
	require.NoError(t, err)
	br := bufio.NewReader(raw)
	_, status := readResponseHeadOnly(t, br)
	require.Equal(t, http.StatusOK, status)
	connectAt := time.Now()

	tlsConn := tls.Client(raw, &tls.Config{
		RootCAs:    h.proxyRoots,
		ServerName: "mitm.test",
		MinVersion: tls.VersionTLS12,
		NextProtos: next,
	})
	require.NoError(t, tlsConn.HandshakeContext(context.Background()))
	t.Cleanup(func() { _ = tlsConn.Close() })
	return tlsConn, connectSent, connectAt
}

func (h *mitmHarness) dialRaw(t *testing.T, target string) (net.Conn, *bufio.Reader) {
	t.Helper()
	raw, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(context.Background(), "tcp", h.addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = raw.Close() })
	require.NoError(t, raw.SetDeadline(time.Now().Add(10*time.Second)))
	_, err = fmt.Fprintf(raw, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	require.NoError(t, err)
	br := bufio.NewReader(raw)
	_, status := readResponseHeadOnly(t, br)
	require.Equal(t, http.StatusOK, status)
	return raw, br
}

// alpnRecorder captures what the origin leg actually offered and negotiated.
type alpnRecorder struct {
	mu         sync.Mutex
	offered    [][]string
	negotiated []string
}

func (r *alpnRecorder) recordOffered(protocols []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.offered = append(r.offered, append([]string(nil), protocols...))
}

func (r *alpnRecorder) recordNegotiated(protocol string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.negotiated = append(r.negotiated, protocol)
}

func (r *alpnRecorder) lastOffered() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.offered) == 0 {
		return nil
	}
	return append([]string(nil), r.offered[len(r.offered)-1]...)
}

func (r *alpnRecorder) lastNegotiated() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.negotiated) == 0 {
		return ""
	}
	return r.negotiated[len(r.negotiated)-1]
}

// mitmOriginCertificate builds an origin CA and one server leaf for hosts.
func mitmOriginCertificate(t *testing.T, hosts ...string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "origin test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leafTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: hosts[0]},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	for _, host := range hosts {
		if address := net.ParseIP(host); address != nil {
			leafTemplate.IPAddresses = append(leafTemplate.IPAddresses, address)
			continue
		}
		leafTemplate.DNSNames = append(leafTemplate.DNSNames, host)
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCert, &leafKey.PublicKey, caKey)
	require.NoError(t, err)

	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	return tls.Certificate{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey}, roots
}

// newOriginTLS returns an origin server config plus the roots the proxy needs
// to verify it, recording the offered ALPN list on every handshake.
func newOriginTLS(
	t *testing.T,
	hosts []string,
	nextProtos []string,
) (*tls.Config, *x509.CertPool, *alpnRecorder) {
	t.Helper()
	certificate, roots := mitmOriginCertificate(t, hosts...)
	recorder := &alpnRecorder{}
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{certificate},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   nextProtos,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			recorder.recordOffered(hello.SupportedProtos)
			return nil, nil
		},
	}
	return tlsConfig, roots, recorder
}

// h1Tunnel serves HTTP/1.1 over the origin TLS leg after the CONNECT 200.
func h1Tunnel(
	tlsConfig *tls.Config,
	onConn func(*tls.Conn),
	handle func(attempt int, head *Head, body []byte) (fakeReply, bool),
) func(attempt int, conn net.Conn, br *bufio.Reader, target string) {
	return func(attempt int, conn net.Conn, _ *bufio.Reader, _ string) {
		tlsConn := tls.Server(conn, tlsConfig)
		defer func() { _ = tlsConn.Close() }()
		if err := tlsConn.HandshakeContext(context.Background()); err != nil {
			return
		}
		if onConn != nil {
			onConn(tlsConn)
		}
		br := bufio.NewReader(tlsConn)
		for {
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
			reply, keep := handle(attempt, head, body)
			if _, err := tlsConn.Write(reply.raw()); err != nil {
				return
			}
			if !keep {
				return
			}
		}
	}
}

func h2Tunnel(tlsConfig *tls.Config, handler http.Handler) func(int, net.Conn, *bufio.Reader, string) {
	return func(_ int, conn net.Conn, _ *bufio.Reader, _ string) {
		tlsConn := tls.Server(conn, tlsConfig)
		defer func() { _ = tlsConn.Close() }()
		if err := tlsConn.HandshakeContext(context.Background()); err != nil {
			return
		}
		server := &h2Server{}
		//nolint:staticcheck // x/net/http2.ServeConn is the only seam over an existing TLS conn.
		server.ServeConn(tlsConn, &h2ServeConnOpts{Handler: handler})
	}
}

func newH2ClientConn(t *testing.T, conn *tls.Conn) *h2ClientConn {
	t.Helper()
	transport := &h2Transport{}
	//nolint:staticcheck // net/http.NewClientConn dials its own conn; the seam needs a wrapped one.
	clientConn, err := transport.NewClientConn(conn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = clientConn.Close() })
	return clientConn
}

func h2Request(t *testing.T, clientConn *h2ClientConn, path string) (int, string) {
	t.Helper()
	request := &http.Request{
		Method: http.MethodGet,
		URL:    &url.URL{Scheme: "https", Host: "mitm.test", Path: path},
		Host:   "mitm.test",
		Header: make(http.Header),
	}
	response, err := clientConn.RoundTrip(request)
	require.NoError(t, err)
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())
	return response.StatusCode, string(body)
}

// TestMITMOnlyWhenIntercept pins the opt-in: disabled stays an opaque tunnel,
// enabled terminates TLS with a CA-issued leaf.
func TestMITMOnlyWhenIntercept(t *testing.T) {
	t.Run("disabled stays opaque", func(t *testing.T) {
		up := &fakeUpstream{tunnel: func(_ int, conn net.Conn, br *bufio.Reader, _ string) {
			_, _ = io.Copy(conn, br)
		}}
		harness := newProxyHarness(t, testProxyConfig(), nil, nil, up, ServerOptions{})
		harness.send(t, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
		_, status := readResponseHeadOnly(t, harness.clientBR)
		require.Equal(t, http.StatusOK, status)
		harness.send(t, "ping")
		echo := make([]byte, 4)
		_, err := io.ReadFull(harness.clientBR, echo)
		require.NoError(t, err)
		assert.Equal(t, "ping", string(echo))
	})

	t.Run("enabled terminates TLS", func(t *testing.T) {
		originConfig, roots, recorder := newOriginTLS(t, []string{"mitm.test"}, []string{"http/1.1"})
		up := &fakeUpstream{tunnel: h1Tunnel(originConfig, nil,
			func(int, *Head, []byte) (fakeReply, bool) {
				return fakeReply{status: http.StatusOK, body: "secure-ok"}, true
			})}
		harness := newMITMHarness(t, testProxyConfig(), nil, up, roots)
		tlsConn := harness.dialMITM(t, []string{"http/1.1"})

		state := tlsConn.ConnectionState()
		require.Len(t, state.VerifiedChains, 1)
		require.NotEmpty(t, state.VerifiedChains[0])
		assert.Equal(t, "assay rotation CA", state.VerifiedChains[0][0].Issuer.CommonName)
		assert.Equal(t, "http/1.1", state.NegotiatedProtocol)
		assert.Contains(t, harness.logs.String(), "event=intercept_enabled path=stealth-hostile")

		// The origin leg is verified before the first request is read (§10.5
		// step 4): the server-side handshake runs right after the client leg,
		// so the capture appears without any request having been sent.
		require.Eventually(t, func() bool {
			return len(recorder.lastOffered()) > 0
		}, 2*time.Second, 5*time.Millisecond)
		assert.Equal(t, []string{"http/1.1"}, recorder.lastOffered())

		_, err := io.WriteString(tlsConn, "GET /secure HTTP/1.1\r\nHost: mitm.test\r\nConnection: close\r\n\r\n")
		require.NoError(t, err)
		_, status, body := readResponse(t, bufio.NewReader(tlsConn))
		assert.Equal(t, http.StatusOK, status)
		assert.Equal(t, "secure-ok", string(body))
	})
}

// TestInterceptPortsAndBypass pins the port list and both bypass shapes:
// exact host and *. suffix, case-insensitive, with the loud bypass event.
func TestInterceptPortsAndBypass(t *testing.T) {
	cfg := testProxyConfig()
	cfg.Intercept = true
	cfg.InterceptPorts = []int{443, 8443}
	cfg.InterceptBypass = []string{"example.com", "*.internal.test"}
	guard := &interceptor{cfg: cfg}

	cases := []struct {
		target string
		want   interceptAction
	}{
		{"example.com:443", interceptBypass},
		{"EXAMPLE.COM:443", interceptBypass},
		{"a.internal.test:443", interceptBypass},
		{"a.b.internal.test:8443", interceptBypass},
		{"internal.test:443", interceptTLS},
		{"other.example:443", interceptTLS},
		{"other.example:80", interceptOpaque},
		{"example.com:80", interceptOpaque},
	}
	for _, testCase := range cases {
		assert.Equal(t, testCase.want, guard.action(testCase.target), testCase.target)
	}

	t.Run("bypass logs and stays opaque", func(t *testing.T) {
		bypassConfig := testProxyConfig()
		bypassConfig.Intercept = true
		bypassConfig.InterceptPorts = []int{443}
		bypassConfig.InterceptBypass = []string{"mitm.test"}
		up := &fakeUpstream{tunnel: func(_ int, conn net.Conn, br *bufio.Reader, _ string) {
			_, _ = io.Copy(conn, br)
		}}
		harness := newMITMHarness(t, bypassConfig, nil, up, nil)
		raw, br := harness.dialRaw(t, "mitm.test:443")
		_, err := io.WriteString(raw, "ping")
		require.NoError(t, err)
		echo := make([]byte, 4)
		_, err = io.ReadFull(br, echo)
		require.NoError(t, err)
		assert.Equal(t, "ping", string(echo))
		require.Eventually(t, func() bool {
			return strings.Contains(harness.logs.String(), "event=intercept_bypass host=mitm.test")
		}, time.Second, 10*time.Millisecond)
	})

	t.Run("non-listed port stays opaque", func(t *testing.T) {
		up := &fakeUpstream{tunnel: func(_ int, conn net.Conn, br *bufio.Reader, _ string) {
			_, _ = io.Copy(conn, br)
		}}
		harness := newMITMHarness(t, testProxyConfig(), nil, up, nil)
		raw, br := harness.dialRaw(t, "mitm.test:8443")
		_, err := io.WriteString(raw, "ping")
		require.NoError(t, err)
		echo := make([]byte, 4)
		_, err = io.ReadFull(br, echo)
		require.NoError(t, err)
		assert.Equal(t, "ping", string(echo))
		assert.NotContains(t, harness.logs.String(), "event=intercept_bypass")
	})
}

// TestMITMUpstreamVerificationFatal pins that a bad origin certificate fails
// the request; there is no silent accept and no request reaches the origin.
func TestMITMUpstreamVerificationFatal(t *testing.T) {
	originConfig, _, _ := newOriginTLS(t, []string{"mitm.test"}, []string{"http/1.1"})
	_, untrustedRoots := mitmOriginCertificate(t, "other.test")
	var originRequests atomic.Int64
	up := &fakeUpstream{tunnel: h1Tunnel(originConfig, nil,
		func(int, *Head, []byte) (fakeReply, bool) {
			originRequests.Add(1)
			return fakeReply{status: http.StatusOK, body: "must-not-happen"}, true
		})}
	harness := newMITMHarness(t, testProxyConfig(), nil, up, untrustedRoots)
	tlsConn := harness.dialMITM(t, []string{"http/1.1"})

	_, err := io.WriteString(tlsConn, "GET /blocked HTTP/1.1\r\nHost: mitm.test\r\nConnection: close\r\n\r\n")
	require.NoError(t, err)
	_, status, _ := readResponse(t, bufio.NewReader(tlsConn))
	assert.Equal(t, http.StatusBadGateway, status)
	assert.Zero(t, originRequests.Load(), "a failed verification never reaches the origin handler")
}

// TestMITMALPNReplayedAsCaptured pins D21/§15.5: the origin receives exactly
// the client's offered list in the client's order, never narrowed.
func TestMITMALPNReplayedAsCaptured(t *testing.T) {
	originConfig, roots, recorder := newOriginTLS(t, []string{"mitm.test"}, []string{"h2"})
	up := &fakeUpstream{tunnel: h2Tunnel(originConfig, http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "alpn-ok")
		}))}
	harness := newMITMHarness(t, testProxyConfig(), nil, up, roots)
	tlsConn := harness.dialMITM(t, []string{"http/1.1", "h2"})
	require.Equal(t, "h2", tlsConn.ConnectionState().NegotiatedProtocol)

	clientConn := newH2ClientConn(t, tlsConn)
	status, body := h2Request(t, clientConn, "/alpn")
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, "alpn-ok", body)
	assert.Equal(t, []string{"http/1.1", "h2"}, recorder.lastOffered())
}

// TestMITMClientAndOriginH2NegotiateIndependently pins that the two legs do
// not share one negotiation: the client can speak h2 while the origin stays
// h1.1 (and the origin receives the client's full ALPN list).
func TestMITMClientAndOriginH2NegotiateIndependently(t *testing.T) {
	originConfig, roots, recorder := newOriginTLS(t, []string{"mitm.test"}, []string{"http/1.1"})
	up := &fakeUpstream{tunnel: h1Tunnel(originConfig,
		func(conn *tls.Conn) { recorder.recordNegotiated(conn.ConnectionState().NegotiatedProtocol) },
		func(_ int, head *Head, _ []byte) (fakeReply, bool) {
			assert.Equal(t, "GET /independent HTTP/1.1", head.Line)
			return fakeReply{status: http.StatusOK, body: "origin-http1"}, true
		})}
	harness := newMITMHarness(t, testProxyConfig(), nil, up, roots)
	tlsConn := harness.dialMITM(t, []string{"h2", "http/1.1"})
	require.Equal(t, "h2", tlsConn.ConnectionState().NegotiatedProtocol)

	clientConn := newH2ClientConn(t, tlsConn)
	status, body := h2Request(t, clientConn, "/independent")
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, "origin-http1", body)
	assert.Equal(t, "http/1.1", recorder.lastNegotiated())
	assert.Equal(t, []string{"h2", "http/1.1"}, recorder.lastOffered())
}

// TestMITMH1OrderedInside pins §15.4 inside MITM: arrival order and casing
// survive on the request leg and the raw origin head survives on the response
// leg, with no synthesized forwarding fields.
func TestMITMH1OrderedInside(t *testing.T) {
	originConfig, roots, _ := newOriginTLS(t, []string{"mitm.test"}, []string{"http/1.1"})
	var (
		mu        sync.Mutex
		seenHead  *Head
		seenCount int
	)
	up := &fakeUpstream{tunnel: h1Tunnel(originConfig, nil,
		func(_ int, head *Head, _ []byte) (fakeReply, bool) {
			mu.Lock()
			seenHead = head
			seenCount++
			mu.Unlock()
			return fakeReply{
				status: http.StatusOK,
				fields: []HeaderField{
					{Name: "X-Second", Value: "2"},
					{Name: "X-First", Value: "1"},
				},
				body: "ok",
			}, true
		})}
	harness := newMITMHarness(t, testProxyConfig(), nil, up, roots)
	tlsConn := harness.dialMITM(t, []string{"http/1.1"})

	_, err := io.WriteString(tlsConn,
		"GET /ordered HTTP/1.1\r\n"+
			"Host: mitm.test\r\n"+
			"X-Zeta: z\r\n"+
			"x-alpha: a\r\n"+
			"Proxy-Connection: keep-alive\r\n"+
			"Connection: close\r\n\r\n")
	require.NoError(t, err)

	br := bufio.NewReader(tlsConn)
	_, responseHead, err := readRawHead(br)
	require.NoError(t, err)
	require.Len(t, responseHead.Fields, 3)
	assert.Equal(t, "X-Second", responseHead.Fields[0].Name)
	assert.Equal(t, "X-First", responseHead.Fields[1].Name)
	body, err := io.ReadAll(br)
	require.NoError(t, err)
	assert.Equal(t, "ok", string(body))

	mu.Lock()
	require.Equal(t, 1, seenCount)
	captured := seenHead
	mu.Unlock()
	require.NotNil(t, captured)
	require.Len(t, captured.Fields, 3)
	assert.Equal(t, "Host", captured.Fields[0].Name)
	assert.Equal(t, "X-Zeta", captured.Fields[1].Name)
	assert.Equal(t, "x-alpha", captured.Fields[2].Name)
	for _, field := range captured.Fields {
		assert.NotEqual(t, "Via", field.Name)
		assert.False(t, strings.HasPrefix(field.Name, "X-Forwarded"))
	}
}

// TestMITMH2PerStreamReplay pins per-stream replay (§9.7): a status trigger
// replays before any DATA frame, a committed response is not replayed, and
// other streams on the same client connection are untouched.
func TestMITMH2PerStreamReplay(t *testing.T) {
	originConfig, roots, _ := newOriginTLS(t, []string{"mitm.test"}, []string{"h2"})
	var (
		mu     sync.Mutex
		counts = map[string]int{}
	)
	originHandler := http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		mu.Lock()
		counts[request.URL.Path]++
		attempt := counts[request.URL.Path]
		mu.Unlock()
		switch request.URL.Path {
		case "/a":
			if attempt == 1 {
				w.Header().Set("Content-Length", "131072")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write(bytes.Repeat([]byte{'x'}, 128<<10))
				return
			}
			_, _ = io.WriteString(w, "a-ok")
		case "/d":
			time.Sleep(5 * time.Millisecond)
			_, _ = io.WriteString(w, "d-ok")
		default:
			_, _ = io.WriteString(w, "b-ok")
		}
	})
	up := &fakeUpstream{tunnel: h2Tunnel(originConfig, originHandler)}
	triggers := []Trigger{
		statusTrigger(t, http.StatusServiceUnavailable),
		{Name: "total", When: mustExpr(t, config.RawExpr{TotalMSGT: new(1)})},
	}
	harness := newMITMHarness(t, testProxyConfig(), triggers, up, roots)
	tlsConn := harness.dialMITM(t, []string{"h2"})
	clientConn := newH2ClientConn(t, tlsConn)

	type result struct {
		path   string
		status int
		body   string
		err    error
	}
	results := make(chan result, 3)
	for _, path := range []string{"/a", "/b", "/d"} {
		go func() {
			request := &http.Request{
				Method: http.MethodGet,
				URL:    &url.URL{Scheme: "https", Host: "mitm.test", Path: path},
				Host:   "mitm.test",
				Header: make(http.Header),
			}
			response, err := clientConn.RoundTrip(request)
			if err != nil {
				results <- result{path: path, err: err}
				return
			}
			body, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			results <- result{path: path, status: response.StatusCode, body: string(body), err: readErr}
		}()
	}

	byPath := map[string]result{}
	for range 3 {
		select {
		case outcome := <-results:
			byPath[outcome.path] = outcome
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for h2 streams")
		}
	}
	require.NoError(t, byPath["/a"].err)
	require.NoError(t, byPath["/b"].err)
	require.NoError(t, byPath["/d"].err)
	assert.Equal(t, http.StatusOK, byPath["/a"].status)
	assert.Equal(t, "a-ok", byPath["/a"].body)
	assert.Equal(t, http.StatusOK, byPath["/b"].status)
	assert.Equal(t, "b-ok", byPath["/b"].body)
	assert.Equal(t, "d-ok", byPath["/d"].body)

	mu.Lock()
	assert.Equal(t, 2, counts["/a"], "the triggering stream was replayed once")
	assert.Equal(t, 1, counts["/b"], "the other stream is unaffected")
	assert.Equal(t, 1, counts["/d"])
	mu.Unlock()

	logs := harness.logs.String()
	assert.Contains(t, logs, "event=rotation_replay transport=h2")
	assert.Contains(t, logs, "reason=committed")
	assert.GreaterOrEqual(t, harness.engine.counters.Retries.Load(), uint64(1))
}

// TestMITMH2ReplayRotatesSlot pins the replay slot re-point (F-4/R66): the
// rotation counter observed when the replayed request opens its retry tunnel
// must be strictly greater than the counter at the first attempt's dial. The
// request runs alone so no other stream can rotate between the two dials.
func TestMITMH2ReplayRotatesSlot(t *testing.T) {
	originConfig, roots, _ := newOriginTLS(t, []string{"mitm.test"}, []string{"h2"})
	var attempts atomic.Int64
	originHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if attempts.Add(1) == 1 {
			w.Header().Set("Content-Length", "131072")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write(bytes.Repeat([]byte{'x'}, 128<<10))
			return
		}
		_, _ = io.WriteString(w, "a-ok")
	})
	baseTunnel := h2Tunnel(originConfig, originHandler)
	// Snapshot the rotation counter at every origin dial: the replay must
	// rotate the slot before it opens the retry tunnel, so the second dial
	// observes a strictly larger counter than the first.
	var enginePtr atomic.Pointer[Engine]
	var dialMu sync.Mutex
	dialOverrides := map[int]uint64{}
	up := &fakeUpstream{tunnel: func(attempt int, conn net.Conn, br *bufio.Reader, target string) {
		if eng := enginePtr.Load(); eng != nil {
			dialMu.Lock()
			dialOverrides[attempt] = eng.counters.Overrides.Load()
			dialMu.Unlock()
		}
		baseTunnel(attempt, conn, br, target)
	}}
	harness := newMITMHarness(t, testProxyConfig(),
		[]Trigger{statusTrigger(t, http.StatusServiceUnavailable)}, up, roots)
	enginePtr.Store(harness.engine)
	tlsConn := harness.dialMITM(t, []string{"h2"})
	clientConn := newH2ClientConn(t, tlsConn)

	status, responseBody := h2Request(t, clientConn, "/a")
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, "a-ok", responseBody)

	dialMu.Lock()
	firstOverrides, firstSeen := dialOverrides[0]
	retryOverrides, retrySeen := dialOverrides[1]
	dialMu.Unlock()
	require.True(t, firstSeen, "the first attempt dialled the origin")
	require.True(t, retrySeen, "the replayed attempt opened a fresh origin tunnel")
	assert.Greater(t, retryOverrides, firstOverrides,
		"the replay re-pointed the slot before the retry dial")
	assert.GreaterOrEqual(t, retryOverrides, uint64(1))
}

// TestMITMH2ReplayUsesRotatedExit pins the §9.7 exit handoff: the retried
// stream's origin tunnel is the tunnel the rotation opened under the
// establishment lock, so it carries the post-rotation exit tag.
func TestMITMH2ReplayUsesRotatedExit(t *testing.T) {
	originConfig, roots, _ := newOriginTLS(t, []string{"mitm.test"}, []string{"h2"})
	var attempts atomic.Int64
	originHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if attempts.Add(1) == 1 {
			w.Header().Set("Content-Length", "131072")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write(bytes.Repeat([]byte{'x'}, 128<<10))
			return
		}
		_, _ = io.WriteString(w, "a-ok")
	})
	baseTunnel := h2Tunnel(originConfig, originHandler)
	var enginePtr atomic.Pointer[Engine]
	var dialMu sync.Mutex
	dialTags := map[int]string{}
	up := &fakeUpstream{tunnel: func(attempt int, conn net.Conn, br *bufio.Reader, target string) {
		if engine := enginePtr.Load(); engine != nil {
			dialMu.Lock()
			dialTags[attempt] = engineBoundTag(engine, 0)
			dialMu.Unlock()
		}
		baseTunnel(attempt, conn, br, target)
	}}
	harness := newMITMHarness(t, testProxyConfig(),
		[]Trigger{statusTrigger(t, http.StatusServiceUnavailable)}, up, roots)
	enginePtr.Store(harness.engine)
	tlsConn := harness.dialMITM(t, []string{"h2"})
	clientConn := newH2ClientConn(t, tlsConn)

	status, responseBody := h2Request(t, clientConn, "/a")
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, "a-ok", responseBody)

	_, mappings := harness.engine.core.(*engineFakeCore).recorded()
	require.GreaterOrEqual(t, len(mappings), 2)
	_, acquiredTag, _ := strings.Cut(mappings[0], "|")
	_, rotatedTag, _ := strings.Cut(mappings[1], "|")

	dialMu.Lock()
	firstTag, firstSeen := dialTags[0]
	retryTag, retrySeen := dialTags[1]
	dialMu.Unlock()
	require.True(t, firstSeen, "the first stream dialled the origin")
	require.True(t, retrySeen, "the retried stream opened a fresh origin tunnel")
	assert.Equal(t, acquiredTag, firstTag, "the first stream used the acquired exit")
	assert.Equal(t, rotatedTag, retryTag,
		"the retried stream used the post-rotation exit tag")
	assert.NotEqual(t, acquiredTag, rotatedTag)
}

// TestMITMH2ReplayEstablishmentFailure502FreesSlot pins the h2 per-stream
// call-site answer of a failed replay establishment: only the triggering
// stream is answered with the origin-failure status, the connection keeps
// serving later streams, and the freed slot index is reusable by the next
// stream's acquisition.
func TestMITMH2ReplayEstablishmentFailure502FreesSlot(t *testing.T) {
	originConfig, roots, _ := newOriginTLS(t, []string{"mitm.test"}, []string{"h2"})
	var attempts atomic.Int64
	originHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if attempts.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, "first")
			return
		}
		_, _ = io.WriteString(w, "b-ok")
	})
	up := &fakeUpstream{
		tunnel: h2Tunnel(originConfig, originHandler),
		dialErr: func(attempt int) error {
			if attempt == 1 {
				return errors.New("replay establishment refused")
			}
			return nil
		},
	}
	cfg := testProxyConfig()
	cfg.Slots = 1
	harness := newMITMHarness(t, cfg,
		[]Trigger{statusTrigger(t, http.StatusServiceUnavailable)}, up, roots)
	// The rotation and its failed establishment cool two nodes; the third
	// stays selectable for the next stream.
	harness.engine.Update(engineSelection(testNodes(3)...), nil, nil)
	tlsConn := harness.dialMITM(t, []string{"h2"})
	clientConn := newH2ClientConn(t, tlsConn)

	status, responseBody := h2Request(t, clientConn, "/a")
	require.Equal(t, http.StatusBadGateway, status,
		"the triggering stream is answered with the origin-failure status")
	assert.Empty(t, responseBody)

	status, responseBody = h2Request(t, clientConn, "/b")
	require.Equal(t, http.StatusOK, status,
		"the connection keeps serving streams after the failed replay")
	assert.Equal(t, "b-ok", responseBody)

	dials, connects, _ := up.counters()
	assert.Equal(t, 3, dials, "one session dial, the failed replay dial, one stream dial")
	assert.Equal(t, 2, connects, "no request reaches the origin on the failed replay")
	assert.Equal(t, uint64(1), harness.engine.counters.OverrideFailures.Load(),
		"the failed replacement-tunnel establishment is counted")
	logs := harness.logs.String()
	assert.Contains(t, logs, "event=rotation_replay transport=h2")
	assert.Contains(t, logs, "event=intercept_origin_failed")
	assert.NotContains(t, logs, "event=rotation_failed reason=rotate")
}

// TestMITMH1ReplayUsesRotatedExit pins the §13.2 item 6 exit handoff for the
// h1.1 replay: the retried request travels over the tunnel the rotation opened
// while the slot's establishment lock was held, so the retry dial carries the
// post-rotation exit tag and happens inside that critical section.
func TestMITMH1ReplayUsesRotatedExit(t *testing.T) {
	originConfig, roots, _ := newOriginTLS(t, []string{"mitm.test"}, []string{"http/1.1"})
	up := &fakeUpstream{tunnel: h1Tunnel(originConfig, nil,
		func(attempt int, _ *Head, _ []byte) (fakeReply, bool) {
			if attempt == 0 {
				return fakeReply{status: http.StatusServiceUnavailable, body: "first"}, true
			}
			return fakeReply{status: http.StatusOK, body: "a-ok"}, true
		})}
	cfg := testProxyConfig()
	cfg.Slots = 1
	harness := newMITMHarness(t, cfg,
		[]Trigger{statusTrigger(t, http.StatusServiceUnavailable)}, up, roots)
	// One candidate beyond the single slot: the occupied node cannot be the
	// rotation's own target.
	harness.engine.Update(engineSelection(testNodes(2)...), nil, nil)

	// Probe the establishment lock at every upstream dial: the session-scoped
	// dial runs outside it, the replay's replacement tunnel inside it. TryLock
	// reports false when the requesting goroutine itself holds the mutex.
	var enginePtr atomic.Pointer[Engine]
	// cfg.Slots is 1 and the engine has no probe slots, so the session holds
	// slot index 0. Pin that instead of deriving the index from the slice: a
	// ProbeMaxParallel shift would silently make the probe watch another slot.
	require.Zero(t, cfg.ProbeMaxParallel, "no probe entries exist at the session slot index")
	const slotIndex = 0
	var dialMu sync.Mutex
	dialTags := map[int]string{}
	dialLocked := map[int]bool{}
	dials := 0
	probe := func(ctx context.Context, network, address string) (net.Conn, error) {
		if engine := enginePtr.Load(); engine != nil {
			locked := !engine.establish[slotIndex].TryLock()
			if !locked {
				engine.establish[slotIndex].Unlock()
			}
			tag := engineBoundTag(engine, slotIndex)
			dialMu.Lock()
			dialTags[dials] = tag
			dialLocked[dials] = locked
			dials++
			dialMu.Unlock()
		}
		return up.dial(ctx, network, address)
	}
	harness.server.dial = probe
	enginePtr.Store(harness.engine)

	tlsConn := harness.dialMITM(t, []string{"http/1.1"})
	_, err := io.WriteString(tlsConn,
		"GET /replay HTTP/1.1\r\n"+
			"Host: mitm.test\r\n"+
			"Connection: close\r\n\r\n")
	require.NoError(t, err)

	br := bufio.NewReader(tlsConn)
	_, status := readResponseHeadOnly(t, br)
	require.Equal(t, http.StatusOK, status)
	responseBody, err := io.ReadAll(br)
	require.NoError(t, err)
	assert.Equal(t, "a-ok", string(responseBody))

	_, mappings := harness.engine.core.(*engineFakeCore).recorded()
	require.GreaterOrEqual(t, len(mappings), 2)
	_, acquiredTag, _ := strings.Cut(mappings[0], "|")
	_, rotatedTag, _ := strings.Cut(mappings[1], "|")

	dialMu.Lock()
	firstTag, firstSeen := dialTags[0]
	retryTag, retrySeen := dialTags[1]
	firstLocked := dialLocked[0]
	retryLocked := dialLocked[1]
	total := dials
	dialMu.Unlock()
	require.True(t, firstSeen, "the session dialled the origin")
	require.True(t, retrySeen, "the replay opened the rotation's tunnel")
	assert.Equal(t, 2, total,
		"the replay reused the rotation's tunnel instead of opening a second one")
	assert.False(t, firstLocked, "the session-scoped dial runs outside the establishment lock")
	assert.True(t, retryLocked, "the replay tunnel opens while the establishment lock is held")
	assert.Equal(t, acquiredTag, firstTag, "the first request used the acquired exit")
	assert.Equal(t, rotatedTag, retryTag,
		"the retried request used the post-rotation exit tag")
	assert.NotEqual(t, acquiredTag, rotatedTag)
}

// TestMITMH1ReplayEstablishmentFailure502FreesSlot pins the h1.1 call-site
// answer of a failed replay establishment (answerH1RotationFailure): the
// client gets the origin-failure answer, never the rotation 503, the dead slot
// is not retried, and the engine frees the slot index.
func TestMITMH1ReplayEstablishmentFailure502FreesSlot(t *testing.T) {
	originConfig, roots, _ := newOriginTLS(t, []string{"mitm.test"}, []string{"http/1.1"})
	up := &fakeUpstream{
		tunnel: h1Tunnel(originConfig, nil,
			func(attempt int, _ *Head, _ []byte) (fakeReply, bool) {
				if attempt == 0 {
					return fakeReply{status: http.StatusServiceUnavailable, body: "first"}, true
				}
				return fakeReply{status: http.StatusOK, body: "a-ok"}, true
			}),
		dialErr: func(attempt int) error {
			if attempt == 1 {
				return errors.New("replay establishment refused")
			}
			return nil
		},
	}
	cfg := testProxyConfig()
	cfg.Slots = 1
	harness := newMITMHarness(t, cfg,
		[]Trigger{statusTrigger(t, http.StatusServiceUnavailable)}, up, roots)
	// The rotation and its failed establishment cool two nodes; the third
	// stays selectable for the free-pool probe.
	harness.engine.Update(engineSelection(testNodes(3)...), nil, nil)

	tlsConn := harness.dialMITM(t, []string{"http/1.1"})
	_, err := io.WriteString(tlsConn,
		"GET /replay HTTP/1.1\r\n"+
			"Host: mitm.test\r\n"+
			"Connection: close\r\n\r\n")
	require.NoError(t, err)

	br := bufio.NewReader(tlsConn)
	_, status := readResponseHeadOnly(t, br)
	require.Equal(t, http.StatusBadGateway, status,
		"a failed replay establishment is answered as an origin-connection failure")
	responseBody, err := io.ReadAll(br)
	require.NoError(t, err)
	assert.Equal(t, "origin TLS failed\n", string(responseBody))

	dials, connects, _ := up.counters()
	assert.Equal(t, 2, dials, "one session dial plus the failed replay dial, no retried dead slot")
	assert.Equal(t, 1, connects, "no request reaches the origin on the failed replay")
	assert.Equal(t, uint64(1), harness.engine.counters.OverrideFailures.Load(),
		"the failed replacement-tunnel establishment is counted")
	logs := harness.logs.String()
	assert.Contains(t, logs, "event=intercept_origin_failed")
	assert.NotContains(t, logs, "event=rotation_failed reason=rotate")

	requireSlotReusable(t, harness.engine)
}

// TestMITMPinningBreakageDocumented pins the documented pinning failure and
// the warnings that must accompany CA export.
func TestMITMPinningBreakageDocumented(t *testing.T) {
	ca, err := LoadOrCreateCA(t.TempDir())
	require.NoError(t, err)
	exported := ca.Export()
	text := exported.String()
	lower := strings.ToLower(text)
	assert.Contains(t, lower, "pinned")
	assert.Contains(t, lower, "break")
	assert.Contains(t, lower, "remove")
	assert.Contains(t, lower, "read any tls traffic")
	assert.Contains(t, text, "Linux (system)")
	assert.Contains(t, text, "Firefox")
	assert.Contains(t, text, "Chrome/Chromium")
	assert.Contains(t, text, "curl")

	leaf, err := ca.Leaf("pinned.test")
	require.NoError(t, err)
	other, err := ca.Leaf("other.test")
	require.NoError(t, err)

	clientSide, serverSide := net.Pipe()
	t.Cleanup(func() {
		_ = clientSide.Close()
		_ = serverSide.Close()
	})
	go func() {
		server := tls.Server(serverSide, &tls.Config{
			Certificates: []tls.Certificate{*leaf},
			MinVersion:   tls.VersionTLS12,
		})
		_ = server.HandshakeContext(context.Background())
	}()

	pinned := other.Certificate[0]
	client := tls.Client(clientSide, &tls.Config{
		RootCAs:    ca.CertPool(),
		ServerName: "pinned.test",
		MinVersion: tls.VersionTLS12,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 || !bytes.Equal(state.PeerCertificates[0].Raw, pinned) {
				return errors.New("pinned certificate mismatch")
			}
			return nil
		},
	})
	handshakeErr := client.HandshakeContext(context.Background())
	require.Error(t, handshakeErr)
	assert.Contains(t, handshakeErr.Error(), "pinned certificate mismatch")
}

// TestMITMUpgradeBecomesOpaque pins §10.5 step 7: the 101 head is passed
// through, the connection then relays raw bytes, and the log says so.
func TestMITMUpgradeBecomesOpaque(t *testing.T) {
	originConfig, roots, _ := newOriginTLS(t, []string{"mitm.test"}, []string{"http/1.1"})
	var (
		mu       sync.Mutex
		upgraded *Head
	)
	up := &fakeUpstream{tunnel: func(_ int, conn net.Conn, _ *bufio.Reader, _ string) {
		tlsConn := tls.Server(conn, originConfig)
		defer func() { _ = tlsConn.Close() }()
		_ = tlsConn.HandshakeContext(context.Background())
		br := bufio.NewReader(tlsConn)
		_, head, err := readRawHead(br)
		if err != nil {
			return
		}
		mu.Lock()
		upgraded = head
		mu.Unlock()
		if _, err := io.WriteString(tlsConn,
			"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: test\r\n\r\n"); err != nil {
			return
		}
		_ = tlsConn.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.Copy(tlsConn, br)
	}}
	harness := newMITMHarness(t, testProxyConfig(), nil, up, roots)
	tlsConn := harness.dialMITM(t, []string{"http/1.1"})

	_, err := io.WriteString(tlsConn,
		"GET /upgrade HTTP/1.1\r\nHost: mitm.test\r\nConnection: Upgrade\r\nUpgrade: test\r\n\r\n")
	require.NoError(t, err)
	br := bufio.NewReader(tlsConn)
	_, head, err := readRawHead(br)
	require.NoError(t, err)
	status, err := headStatus(head.Line)
	require.NoError(t, err)
	require.Equal(t, http.StatusSwitchingProtocols, status)

	_, err = io.WriteString(tlsConn, "ping")
	require.NoError(t, err)
	echo := make([]byte, 4)
	_, err = io.ReadFull(br, echo)
	require.NoError(t, err)
	assert.Equal(t, "ping", string(echo))

	mu.Lock()
	require.NotNil(t, upgraded)
	assert.Equal(t, "test", upgraded.Fields[1].Value)
	assert.Equal(t, "Upgrade", upgraded.Fields[2].Value)
	mu.Unlock()
	require.Eventually(t, func() bool {
		return strings.Contains(harness.logs.String(), "event=intercept_upgrade_opaque")
	}, time.Second, 10*time.Millisecond)
}

// TestMITMDisabledStaysOpaque is the explicit negative: intercept=false never
// constructs an interceptor and never terminates TLS.
func TestMITMDisabledStaysOpaque(t *testing.T) {
	up := &fakeUpstream{tunnel: func(_ int, conn net.Conn, br *bufio.Reader, _ string) {
		_, _ = io.Copy(conn, br)
	}}
	harness := newProxyHarness(t, testProxyConfig(), nil, nil, up, ServerOptions{})
	harness.send(t, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	_, status := readResponseHeadOnly(t, harness.clientBR)
	require.Equal(t, http.StatusOK, status)
	harness.send(t, "ping")
	echo := make([]byte, 4)
	_, err := io.ReadFull(harness.clientBR, echo)
	require.NoError(t, err)
	assert.Equal(t, "ping", string(echo))
	assert.NotContains(t, harness.logs.String(), "event=intercept")
	assert.NotContains(t, harness.logs.String(), "event=rotate_intercept")
}

// consumeMITMResponse drains one keep-alive h1.1 response without assertions,
// so a session-cap test can detect the cut as an ordinary read error.
func consumeMITMResponse(br *bufio.Reader) error {
	_, head, err := readRawHead(br)
	if err != nil {
		return err
	}
	status, err := headStatus(head.Line)
	if err != nil {
		return err
	}
	framing, err := responseFraming(head, status, http.MethodGet)
	if err != nil {
		return err
	}
	switch framing.mode {
	case framingNone:
		return nil
	case framingContentLength:
		_, err = io.CopyN(io.Discard, br, framing.length)
		return err
	case framingChunked:
		return copyChunkedDecoded(io.Discard, br)
	case framingClose:
		_, err = io.Copy(io.Discard, br)
		return err
	}
	return fmt.Errorf("unexpected response framing %d", framing.mode)
}

// TestMITMLeafFollowsSNI pins R63/§10.2: the served certificate is minted for
// the client's SNI, never for the CONNECT host. The CONNECT target here is an
// IP literal whose divergent SNI cannot verify against it.
func TestMITMLeafFollowsSNI(t *testing.T) {
	originConfig, roots, _ := newOriginTLS(t, []string{"127.0.0.1"}, []string{"http/1.1"})
	up := &fakeUpstream{tunnel: h1Tunnel(originConfig, nil,
		func(int, *Head, []byte) (fakeReply, bool) {
			return fakeReply{status: http.StatusOK, body: "sni-ok"}, true
		})}
	harness := newMITMHarness(t, testProxyConfig(), nil, up, roots)

	raw, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(context.Background(), "tcp", harness.addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = raw.Close() })
	require.NoError(t, raw.SetDeadline(time.Now().Add(10*time.Second)))
	_, err = io.WriteString(raw, "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n")
	require.NoError(t, err)
	_, status := readResponseHeadOnly(t, bufio.NewReader(raw))
	require.Equal(t, http.StatusOK, status)

	client := tls.Client(raw, &tls.Config{
		RootCAs:    harness.proxyRoots,
		ServerName: "divergent.example",
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
	})
	t.Cleanup(func() { _ = client.Close() })
	require.NoError(t, client.HandshakeContext(context.Background()))

	state := client.ConnectionState()
	require.NotEmpty(t, state.PeerCertificates)
	served := state.PeerCertificates[0]
	assert.Equal(t, []string{"divergent.example"}, served.DNSNames,
		"the leaf carries the client's SNI")
	assert.Empty(t, served.IPAddresses, "the CONNECT IP never becomes the leaf identity")

	_, err = io.WriteString(client, "GET /sni HTTP/1.1\r\nHost: divergent.example\r\nConnection: close\r\n\r\n")
	require.NoError(t, err)
	_, status, body := readResponse(t, bufio.NewReader(client))
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, "sni-ok", string(body))
}

// pipelinedTLSConn writes the CONNECT head and the first client flight in one
// write and strips the CONNECT response before TLS reads. It reproduces a
// client that pipelines CONNECT and ClientHello (R70).
type pipelinedTLSConn struct {
	net.Conn

	preface   []byte
	writeOnce sync.Once
	writeErr  error
	readOnce  sync.Once
	status    int
	readErr   error
	br        *bufio.Reader
}

func (c *pipelinedTLSConn) Write(p []byte) (int, error) {
	first := false
	c.writeOnce.Do(func() {
		first = true
		combined := append(append([]byte(nil), c.preface...), p...)
		_, c.writeErr = c.Conn.Write(combined)
	})
	if !first {
		// Later flights (the client Finished, application data) are ordinary
		// writes: only the CONNECT preface was prepended to the first one.
		return c.Conn.Write(p)
	}
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	return len(p), nil
}

func (c *pipelinedTLSConn) Read(p []byte) (int, error) {
	c.readOnce.Do(func() {
		c.br = bufio.NewReader(c.Conn)
		var head *Head
		_, head, c.readErr = readRawHead(c.br)
		if c.readErr == nil {
			c.status, c.readErr = headStatus(head.Line)
		}
	})
	if c.readErr != nil {
		return 0, c.readErr
	}
	if c.status != http.StatusOK {
		return 0, fmt.Errorf("pipelined CONNECT answered %d", c.status)
	}
	return c.br.Read(p)
}

// TestCaptureConsumesBufferedPreface pins R70: bytes the CONNECT reader
// buffered past the request head are the ClientHello. They are fed back to
// tls.Server, never dropped.
func TestCaptureConsumesBufferedPreface(t *testing.T) {
	originConfig, roots, _ := newOriginTLS(t, []string{"mitm.test"}, []string{"http/1.1"})
	up := &fakeUpstream{tunnel: h1Tunnel(originConfig, nil,
		func(int, *Head, []byte) (fakeReply, bool) {
			return fakeReply{status: http.StatusOK, body: "pipelined-ok"}, true
		})}
	harness := newMITMHarness(t, testProxyConfig(), nil, up, roots)

	raw, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(context.Background(), "tcp", harness.addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = raw.Close() })
	require.NoError(t, raw.SetDeadline(time.Now().Add(10*time.Second)))

	conn := &pipelinedTLSConn{
		Conn:    raw,
		preface: []byte("CONNECT mitm.test:443 HTTP/1.1\r\nHost: mitm.test:443\r\n\r\n"),
	}
	tlsConn := tls.Client(conn, &tls.Config{
		RootCAs:    harness.proxyRoots,
		ServerName: "mitm.test",
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
	})
	t.Cleanup(func() { _ = tlsConn.Close() })
	require.NoError(t, tlsConn.HandshakeContext(context.Background()),
		"the buffered ClientHello must be consumed, not dropped")

	_, err = io.WriteString(tlsConn, "GET /pipelined HTTP/1.1\r\nHost: mitm.test\r\nConnection: close\r\n\r\n")
	require.NoError(t, err)
	_, status, body := readResponse(t, bufio.NewReader(tlsConn))
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, "pipelined-ok", string(body))
}

// TestMITMClientHandshakeStallCuts pins R64/§7.5: a client that reads the
// CONNECT 200 and then sends nothing is cut by handshake_timeout, not held for
// idle_timeout, and its slot is returned.
func TestMITMClientHandshakeStallCuts(t *testing.T) {
	cfg := testProxyConfig()
	cfg.HandshakeTimeout = config.Duration{Duration: 200 * time.Millisecond}
	up := &fakeUpstream{tunnel: func(_ int, conn net.Conn, br *bufio.Reader, _ string) {
		_, _ = io.Copy(conn, br)
	}}
	harness := newMITMHarness(t, cfg, nil, up, nil)

	raw, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(context.Background(), "tcp", harness.addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = raw.Close() })
	require.NoError(t, raw.SetDeadline(time.Now().Add(5*time.Second)))
	_, err = io.WriteString(raw, "CONNECT mitm.test:443 HTTP/1.1\r\nHost: mitm.test:443\r\n\r\n")
	require.NoError(t, err)
	br := bufio.NewReader(raw)
	_, status := readResponseHeadOnly(t, br)
	require.Equal(t, http.StatusOK, status)

	start := time.Now()
	_, err = br.ReadByte()
	require.Error(t, err, "the stalled TLS handshake must be cut")
	elapsed := time.Since(start)
	assert.Less(t, elapsed, time.Second, "cut by handshake_timeout, not idle_timeout")
	assert.GreaterOrEqual(t, elapsed, 50*time.Millisecond, "the budget is actually spent")
	require.Eventually(t, func() bool {
		return harness.engine.counters.Releases.Load() == 1
	}, 2*time.Second, 10*time.Millisecond, "the stalled session released its slot")
}

// TestMITMOriginHandshakeStallFatal pins R64/§10.4: an origin that accepts the
// tunnel but never finishes the TLS handshake is cut by handshake_timeout and
// answered as a TLS transport failure; no HTTP request reaches it.
func TestMITMOriginHandshakeStallFatal(t *testing.T) {
	cfg := testProxyConfig()
	cfg.HandshakeTimeout = config.Duration{Duration: 200 * time.Millisecond}
	var originHello atomic.Int64
	up := &fakeUpstream{tunnel: func(_ int, conn net.Conn, _ *bufio.Reader, _ string) {
		hello := make([]byte, 1)
		if _, readErr := io.ReadFull(conn, hello); readErr == nil {
			originHello.Add(1)
		}
		_, _ = io.Copy(io.Discard, conn)
	}}
	harness := newMITMHarness(t, cfg, nil, up, nil)
	tlsConn := harness.dialMITM(t, []string{"http/1.1"})

	start := time.Now()
	_, err := io.WriteString(tlsConn, "GET /stalled HTTP/1.1\r\nHost: mitm.test\r\nConnection: close\r\n\r\n")
	require.NoError(t, err)
	_, status, body := readResponse(t, bufio.NewReader(tlsConn))
	assert.Less(t, time.Since(start), time.Second, "the stalled origin handshake is cut")
	assert.Equal(t, http.StatusBadGateway, status, "a TLS failure is fatal, never a silent success")
	assert.Contains(t, string(body), "origin TLS failed")
	assert.Equal(t, int64(1), originHello.Load(), "the origin leg started its handshake")
	_, _, heads := up.counters()
	assert.Zero(t, heads, "no origin request is accepted behind a failed handshake")
	require.Eventually(t, func() bool {
		return harness.engine.counters.Releases.Load() == 1
	}, 2*time.Second, 10*time.Millisecond, "the failed session released its slot")
}

// Steady-session cap bounds. The assertions are pinned to steadySessionCap
// rather than to cfg.MaxSessionAge, so a mutant that only moves the
// configuration value still has to satisfy the same window.
const (
	// steadySessionCap is the max_session_age both steady tests configure.
	steadySessionCap = 400 * time.Millisecond
	// steadyCutFloor rejects an early abort. The session clock starts in
	// handleIntercept before the slot acquisition and the tunnel open, so the
	// CONNECT acknowledgement trails the true start by that work while the
	// CONNECT write precedes it. The steady tests floor the age measured from the
	// write, so pre-acknowledgement work cannot subtract from the measurement;
	// the residual overstatement is only the work between the write and the
	// session start. Measured from the acknowledgement at steadySessionCap over
	// 60 fresh processes (30 more under -race, 10 with every core saturated):
	// min 399.1 ms, p99 414.2 ms, max 414.2 ms, with the pre-acknowledgement gap
	// at most 3.3 ms. 350 ms leaves the same band below the smallest observed
	// cut and still rejects an enforcement regressed to 300 ms, which lands near
	// 300-311 ms. A 60 ms injected pre-acknowledgement delay drove the
	// acknowledgement age to 342.5-348.5 ms on the pre-fix tree, 5/5 runs below
	// the floor; the same probe reads 402-428 ms from the write, 5/5 above it. A
	// 300 ms mutant reads 315-325 ms from the write and still fails the floor.
	steadyCutFloor = 350 * time.Millisecond
	// steadyCutSlack rejects a late cap. The measured overshoot over
	// steadySessionCap was at most 14.2 ms, produced by the loop's 10 ms sleep
	// and the next write/read; 150 ms is an order of magnitude of headroom and
	// still fails a 900 ms cap by 350 ms.
	steadyCutSlack = 150 * time.Millisecond
	// Accepted blind bands at steadySessionCap = 400ms: a late cut in
	// (400, 550] ms passes — assert.LessOrEqual accepts the bound itself — and
	// so does an early one in [350, 400) ms, i.e. an enforcement firing at
	// ~397 ms. Raising the cap pushes the top of both bands up with it but
	// leaves the floor where it is, so the accepted-early band grows with every
	// cap increase; requireSteadyBounds below bounds that growth instead of
	// trusting the constant.
)

// requireSteadyBounds fails when the three steady constants stop being
// mutually consistent, so lowering the cap cannot turn the shared assertions
// into a deterministic false failure and raising it cannot silently widen the
// accepted-early band. The last assertion is the one that ties the floor to the
// cap: the early band [steadyCutFloor, steadySessionCap) may not be wider than
// the late band's tolerance, steadyCutSlack. Without it a cap of 1000ms left
// the guard silent: both steady tests passed at 1.01s, roughly 10ms past that
// cap, while the accepted-early band had grown to 650ms, [350, 1000). With it
// the shipped 350/400/150 triple satisfies 350 >= 400-150, a 1000ms cap fails
// 350 >= 850, and a 501ms cap fails 350 >= 351. The assertion bounds the early
// band by the slack; it does not by itself force a fresh floor. A cap raised
// past steadyCutFloor+steadyCutSlack, 500ms on the shipped constants, therefore
// means re-deriving the floor or the slack — 1000ms passes again once the slack
// is inflated to 650ms — so a wide early band becomes an explicit choice rather
// than something a raised cap hands over silently.
func requireSteadyBounds(t *testing.T) {
	t.Helper()
	require.Positive(t, steadyCutFloor,
		"steadyCutFloor must be positive, or the lower assertion rejects nothing")
	require.Greater(t, steadySessionCap, steadyCutFloor,
		"steadyCutFloor must sit strictly inside steadySessionCap, or the floor is unsatisfiable")
	require.Positive(t, steadyCutSlack,
		"steadyCutSlack must be positive, or an exact-deadline assertion cannot survive overshoot")
	require.Less(t, steadyCutSlack, steadySessionCap,
		"steadyCutSlack must stay under one steadySessionCap, or a cut two caps late passes as on time")
	require.GreaterOrEqual(t, steadyCutFloor, steadySessionCap-steadyCutSlack,
		"steadyCutFloor must stay within one steadyCutSlack of steadySessionCap, or the accepted-early band outgrows the late band")
}

// TestMITMSessionMaxAgeH1Steady pins R65/§12.3: max_session_age is absolute
// for an intercepted h1.1 session even while requests keep flowing.
func TestMITMSessionMaxAgeH1Steady(t *testing.T) {
	requireSteadyBounds(t)
	originConfig, roots, _ := newOriginTLS(t, []string{"mitm.test"}, []string{"http/1.1"})
	up := &fakeUpstream{tcp: true, tunnel: h1Tunnel(originConfig, nil,
		func(int, *Head, []byte) (fakeReply, bool) {
			return fakeReply{status: http.StatusOK, body: "ok"}, true
		})}
	cfg := testProxyConfig()
	cfg.MaxSessionAge = config.Duration{Duration: steadySessionCap}
	harness := newMITMHarness(t, cfg, nil, up, roots)
	tlsConn, connectSent, connectAt := harness.dialMITMTimed(t, []string{"http/1.1"})
	br := bufio.NewReader(tlsConn)

	// One absolute deadline bounds the whole observation window; the loop arms no
	// per-iteration poll. crypto/tls makes the first timeout permanent for that
	// half: halfConn.setErrorLocked wraps the net.Error in a permanentError,
	// every later Write returns it at out.err without emitting a request and
	// every later Read returns it at in.err. A per-iteration poll that expires
	// under CPU starvation would therefore leave the client half permanently
	// failed and the cap's close unobservable; the single deadline can fire only
	// after the 3 s budget has already decided the cap never came, so the
	// classifier separates the budget from the cut and nothing else.
	const steadyWindow = 3 * time.Second
	start := time.Now()
	require.NoError(t, tlsConn.SetDeadline(start.Add(steadyWindow)))
	var cutAt time.Time
	for time.Since(start) < steadyWindow {
		if _, err := io.WriteString(tlsConn,
			"GET /steady HTTP/1.1\r\nHost: mitm.test\r\n\r\n"); err != nil {
			if !isTimeoutError(err) {
				cutAt = time.Now()
			}
			break
		}
		if err := consumeMITMResponse(br); err != nil {
			if !isTimeoutError(err) {
				cutAt = time.Now()
			}
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	require.False(t, cutAt.IsZero(),
		"max_session_age never cut the h1.1 session within the 3s observation window")
	assert.Less(t, time.Since(start), 2*time.Second)
	// The cap is absolute from the session start inside handleIntercept, which
	// sits between the two anchors. The CONNECT write precedes the session
	// start, so an age measured from it carries the pre-acknowledgement slot
	// and tunnel work on top of the true age instead of subtracting it: a delay
	// injected before the acknowledgement cannot lower the floor. The
	// acknowledgement follows the session start, so an age measured from it
	// understates the true age by that work; steadyCutSlack covers that gap for
	// the ceiling, exactly as it did before.
	cutAgeFromSend := cutAt.Sub(connectSent)
	cutAgeFromAck := cutAt.Sub(connectAt)
	assert.GreaterOrEqual(t, cutAgeFromSend, steadyCutFloor, "the cap is not an early abort")
	assert.LessOrEqual(t, cutAgeFromAck, steadySessionCap+steadyCutSlack,
		"the cap fires within the documented slack of the absolute deadline")
}

// TestMITMSessionMaxAgeH2Steady pins R65/§12.3 for h2: the absolute cap ends
// the client connection while streams keep completing.
func TestMITMSessionMaxAgeH2Steady(t *testing.T) {
	requireSteadyBounds(t)
	originConfig, roots, _ := newOriginTLS(t, []string{"mitm.test"}, []string{"h2"})
	up := &fakeUpstream{tcp: true, tunnel: h2Tunnel(originConfig, http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "ok")
		}))}
	cfg := testProxyConfig()
	cfg.MaxSessionAge = config.Duration{Duration: steadySessionCap}
	harness := newMITMHarness(t, cfg, nil, up, roots)
	tlsConn, connectSent, connectAt := harness.dialMITMTimed(t, []string{"h2"})
	clientConn := newH2ClientConn(t, tlsConn)

	// Unlike the h1 loop there is no poll-deadline classifier here: this test
	// installs no client deadline, so every RoundTrip or body error is the cap
	// itself, and filtering timeouts could only mask a real cut.
	start := time.Now()
	var cutAt time.Time
	var cutErr error
	for time.Since(start) < 3*time.Second {
		request := &http.Request{
			Method: http.MethodGet,
			URL:    &url.URL{Scheme: "https", Host: "mitm.test", Path: "/steady"},
			Host:   "mitm.test",
			Header: make(http.Header),
		}
		response, err := clientConn.RoundTrip(request)
		if err != nil {
			cutErr = err
			cutAt = time.Now()
			break
		}
		_, readErr := io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
		if readErr != nil {
			cutErr = readErr
			cutAt = time.Now()
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	require.False(t, cutAt.IsZero(), "max_session_age never cut the h2 session: %v", cutErr)
	assert.Less(t, time.Since(start), 2*time.Second)
	// The cap is absolute from the session start inside handleIntercept, which
	// sits between the two anchors. The CONNECT write precedes the session
	// start, so an age measured from it carries the pre-acknowledgement slot
	// and tunnel work on top of the true age instead of subtracting it: a delay
	// injected before the acknowledgement cannot lower the floor. The
	// acknowledgement follows the session start, so an age measured from it
	// understates the true age by that work; steadyCutSlack covers that gap for
	// the ceiling, exactly as it did before.
	cutAgeFromSend := cutAt.Sub(connectSent)
	cutAgeFromAck := cutAt.Sub(connectAt)
	assert.GreaterOrEqual(t, cutAgeFromSend, steadyCutFloor, "the cap is not an early abort")
	assert.LessOrEqual(t, cutAgeFromAck, steadySessionCap+steadyCutSlack,
		"the cap fires within the documented slack of the absolute deadline")
}

// TestMITMSessionMaxAgeUpgradeRelay pins R65/§12.3 for the 101 path: the relay
// meter reaches both wrapped TLS legs, so the absolute cap closes it.
func TestMITMSessionMaxAgeUpgradeRelay(t *testing.T) {
	originConfig, roots, _ := newOriginTLS(t, []string{"mitm.test"}, []string{"http/1.1"})
	up := &fakeUpstream{tunnel: func(_ int, conn net.Conn, _ *bufio.Reader, _ string) {
		tlsConn := tls.Server(conn, originConfig)
		defer func() { _ = tlsConn.Close() }()
		_ = tlsConn.HandshakeContext(context.Background())
		br := bufio.NewReader(tlsConn)
		if _, _, err := readRawHead(br); err != nil {
			return
		}
		if _, err := io.WriteString(tlsConn,
			"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: test\r\n\r\n"); err != nil {
			return
		}
		_, _ = io.Copy(tlsConn, br)
	}}
	// The upgrade starts at ~60% of the cap, so a deadline measured from the
	// upgrade would land near sessionStart+1.6*cap; only the absolute session
	// deadline fits the assertion window below (M13).
	const (
		sessionCap  = 1500 * time.Millisecond
		upgradeWait = 900 * time.Millisecond
		// The cut is observed through the relay poll below, and a process
		// starved across the deadline reports it only when that poll expires,
		// so the slack must exceed one poll period. It also has to stay under
		// the 900 ms that separates the absolute deadline from an
		// upgrade-relative one, or M13 would fit the window too.
		capSlack = 700 * time.Millisecond
	)
	cfg := testProxyConfig()
	cfg.MaxSessionAge = config.Duration{Duration: sessionCap}
	harness := newMITMHarness(t, cfg, nil, up, roots)
	tlsConn := harness.dialMITM(t, []string{"http/1.1"})

	sessionStart := time.Now()
	time.Sleep(upgradeWait)

	_, err := io.WriteString(tlsConn,
		"GET /upgrade HTTP/1.1\r\nHost: mitm.test\r\nConnection: Upgrade\r\nUpgrade: test\r\n\r\n")
	require.NoError(t, err)
	br := bufio.NewReader(tlsConn)
	_, head, err := readRawHead(br)
	require.NoError(t, err)
	status, err := headStatus(head.Line)
	require.NoError(t, err)
	require.Equal(t, http.StatusSwitchingProtocols, status)

	relayStart := time.Now()
	var cutAt time.Time
	for time.Since(relayStart) < 3*time.Second {
		_ = tlsConn.SetDeadline(time.Now().Add(500 * time.Millisecond))
		if _, err := io.WriteString(tlsConn, "ping"); err != nil {
			cutAt = time.Now()
			break
		}
		echo := make([]byte, 4)
		if _, err := io.ReadFull(br, echo); err != nil {
			cutAt = time.Now()
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	require.False(t, cutAt.IsZero(), "max_session_age never cut the opaque upgrade relay")
	cutAge := cutAt.Sub(sessionStart)
	assert.GreaterOrEqual(t, cutAge, sessionCap/2, "the cap is not an early abort")
	assert.LessOrEqual(t, cutAge, sessionCap+capSlack,
		"the cap is absolute from the session start, not the upgrade")
}

// TestSessionCapCancelsOriginStall pins R71: an origin that accepts the tunnel
// and then stalls the TLS handshake is cut by max_session_age even when
// handshake_timeout is far longer, and the slot is released near the cap.
func TestSessionCapCancelsOriginStall(t *testing.T) {
	up := &fakeUpstream{tunnel: func(_ int, conn net.Conn, _ *bufio.Reader, _ string) {
		// Drain the client hello, answer nothing: only the session deadline can
		// end this handshake.
		_, _ = io.Copy(io.Discard, conn)
	}}
	cfg := testProxyConfig()
	cfg.HandshakeTimeout = config.Duration{Duration: 30 * time.Second}
	cfg.MaxSessionAge = config.Duration{Duration: 400 * time.Millisecond}
	harness := newMITMHarness(t, cfg, nil, up, nil)

	tlsConn := harness.dialMITM(t, []string{"http/1.1"})
	start := time.Now()
	_, err := io.WriteString(tlsConn, "GET /stalled HTTP/1.1\r\nHost: mitm.test\r\nConnection: close\r\n\r\n")
	require.NoError(t, err)
	// The absolute session cap can expire while the origin handshake is being
	// verified, before the request is read: either a classified 502 or a cut
	// connection is correct. The stall itself must end at the cap, not at the
	// 30 s handshake_timeout.
	if _, _, readErr := readRawHead(bufio.NewReader(tlsConn)); readErr != nil {
		t.Logf("raw head read ended: %v", readErr)
	}
	elapsed := time.Since(start)

	assert.GreaterOrEqual(t, elapsed, 200*time.Millisecond, "the stall lasted until the session cap")
	assert.Less(t, elapsed, 5*time.Second,
		"handshake_timeout is 30s; only max_session_age can cut the stall")
	logs := harness.logs.String()
	assert.Contains(t, logs, "event=intercept_origin_failed")
	if !strings.Contains(logs, "i/o timeout") && !strings.Contains(logs, "context deadline exceeded") {
		assert.Failf(t, "cut classification", "expected a deadline classification, logs:\n%s", logs)
	}

	require.Eventually(t, func() bool {
		return harness.engine.counters.Releases.Load() == 1
	}, 5*time.Second, 10*time.Millisecond, "the capped session released its slot")
	assert.Less(t, time.Since(start), 5*time.Second, "the slot came back near the cap")
}

// TestMITMH1RotatesAtRequestBoundary pins the MITM h1.1 row of the §12.2
// matrix: the pending origin opened at handshake is stale after a bump and is
// never reused, the first request re-points once and dials under the new exit,
// and the next bump moves the following request to the exit after that.
func TestMITMH1RotatesAtRequestBoundary(t *testing.T) {
	originConfig, roots, _ := newOriginTLS(t, []string{"mitm.test"}, []string{"http/1.1"})
	up := &fakeUpstream{tunnel: h1Tunnel(originConfig, nil,
		func(_ int, _ *Head, _ []byte) (fakeReply, bool) {
			return fakeReply{status: http.StatusOK, body: "ok"}, true
		})}
	cfg := testProxyConfig()
	cfg.Slots = 1
	harness := newMITMHarness(t, cfg, nil, up, roots)
	// Three candidates behind one slot: the handshake exit plus two re-points.
	harness.engine.Update(engineSelection(testNodes(3)...), nil, nil)

	tlsConn := harness.dialMITM(t, []string{"http/1.1"})
	handshakeAttempts, _, _ := up.counters()
	require.Equal(t, 1, handshakeAttempts, "the pending origin is opened before the client leg ends")
	require.Equal(t, uint64(1), harness.engine.RequestRotation())

	br := bufio.NewReader(tlsConn)
	_, err := io.WriteString(tlsConn, "GET /one HTTP/1.1\r\nHost: mitm.test\r\n\r\n")
	require.NoError(t, err)
	_, status, body := readResponse(t, br)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, "ok", string(body))

	require.Equal(t, uint64(2), harness.engine.RequestRotation())
	_, err = io.WriteString(tlsConn, "GET /two HTTP/1.1\r\nHost: mitm.test\r\n\r\n")
	require.NoError(t, err)
	_, status, body = readResponse(t, br)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, "ok", string(body))

	total, _, _ := up.counters()
	assert.Equal(t, 3, total,
		"the stale pending origin was closed: every request dialled a fresh one")
	_, mappings := harness.engine.core.(*engineFakeCore).recorded()
	require.Len(t, mappings, 3, "one acquire override and exactly one override per bump")
	tags := make([]string, 0, len(mappings))
	for _, mapping := range mappings {
		_, tag, _ := strings.Cut(mapping, "|")
		tags = append(tags, tag)
	}
	assert.NotEqual(t, tags[0], tags[1], "the request after the first bump opens under a new exit")
	assert.NotEqual(t, tags[1], tags[2], "the request after the second bump opens under a new exit")
}

// TestMITMH2RotatesAtStreamBoundary pins the MITM h2 row: the stream that
// started before the bump keeps its connection and finishes unaffected, the
// stream starting after it re-points once, and exactly one override fires for
// that bump.
func TestMITMH2RotatesAtStreamBoundary(t *testing.T) {
	originConfig, roots, _ := newOriginTLS(t, []string{"mitm.test"}, []string{"h2"})
	entered := make(chan struct{})
	release := make(chan struct{})
	var enteredOnce sync.Once
	originHandler := http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/a":
			enteredOnce.Do(func() { close(entered) })
			<-release
			_, _ = io.WriteString(w, "a-ok")
		default:
			_, _ = io.WriteString(w, "b-ok")
		}
	})
	up := &fakeUpstream{tunnel: h2Tunnel(originConfig, originHandler)}
	cfg := testProxyConfig()
	cfg.Slots = 1
	harness := newMITMHarness(t, cfg, nil, up, roots)
	harness.engine.Update(engineSelection(testNodes(3)...), nil, nil)

	tlsConn := harness.dialMITM(t, []string{"h2"})
	clientConn := newH2ClientConn(t, tlsConn)

	type result struct {
		path   string
		status int
		body   string
		err    error
	}
	results := make(chan result, 2)
	roundTrip := func(path string) {
		request := &http.Request{
			Method: http.MethodGet,
			URL:    &url.URL{Scheme: "https", Host: "mitm.test", Path: path},
			Host:   "mitm.test",
			Header: make(http.Header),
		}
		response, err := clientConn.RoundTrip(request)
		if err != nil {
			results <- result{path: path, err: err}
			return
		}
		body, readErr := io.ReadAll(response.Body)
		_ = response.Body.Close()
		results <- result{path: path, status: response.StatusCode, body: string(body), err: readErr}
	}

	go roundTrip("/a")
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the first stream never reached the origin")
	}

	require.Equal(t, uint64(1), harness.engine.RequestRotation())
	go roundTrip("/b")

	var second result
	select {
	case second = <-results:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for the post-bump stream")
	}
	require.NoError(t, second.err)
	require.Equal(t, "/b", second.path)
	assert.Equal(t, "b-ok", second.body)

	_, mappings := harness.engine.core.(*engineFakeCore).recorded()
	require.Len(t, mappings, 2, "exactly one acquire and one re-point for one bump")
	_, acquiredTag, _ := strings.Cut(mappings[0], "|")
	_, rotatedTag, _ := strings.Cut(mappings[1], "|")
	assert.NotEqual(t, acquiredTag, rotatedTag, "the later stream dials the new exit")
	total, _, _ := up.counters()
	assert.Equal(t, 2, total, "the earlier stream kept its pending-origin connection")

	close(release)
	var first result
	select {
	case first = <-results:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for the pre-bump stream")
	}
	require.NoError(t, first.err)
	assert.Equal(t, "/a", first.path)
	assert.Equal(t, "a-ok", first.body, "the earlier stream finishes unaffected")
}

// TestMITMH2ConcurrentStreamsRotateOncePerBump pins the concurrent variant of
// the stream boundary: after one bump, two streams that cross the boundary
// together produce exactly one re-point for that bump, while a stream that
// entered before the bump keeps its connection and finishes unchanged.
func TestMITMH2ConcurrentStreamsRotateOncePerBump(t *testing.T) {
	originConfig, roots, _ := newOriginTLS(t, []string{"mitm.test"}, []string{"h2"})
	entered := make(chan struct{})
	release := make(chan struct{})
	var enteredOnce sync.Once
	originHandler := http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/a" {
			enteredOnce.Do(func() { close(entered) })
			<-release
		}
		_, _ = io.WriteString(w, strings.TrimPrefix(request.URL.Path, "/")+"-ok")
	})
	up := &fakeUpstream{tunnel: h2Tunnel(originConfig, originHandler)}
	cfg := testProxyConfig()
	cfg.Slots = 1
	harness := newMITMHarness(t, cfg, nil, up, roots)
	harness.engine.Update(engineSelection(testNodes(3)...), nil, nil)

	tlsConn := harness.dialMITM(t, []string{"h2"})
	clientConn := newH2ClientConn(t, tlsConn)

	type result struct {
		path string
		body string
		err  error
	}
	results := make(chan result, 3)
	roundTrip := func(path string) {
		request := &http.Request{
			Method: http.MethodGet,
			URL:    &url.URL{Scheme: "https", Host: "mitm.test", Path: path},
			Host:   "mitm.test",
			Header: make(http.Header),
		}
		response, err := clientConn.RoundTrip(request)
		if err != nil {
			results <- result{path: path, err: err}
			return
		}
		body, readErr := io.ReadAll(response.Body)
		_ = response.Body.Close()
		results <- result{path: path, body: string(body), err: readErr}
	}

	go roundTrip("/a")
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the pre-bump stream never reached the origin")
	}

	require.Equal(t, uint64(1), harness.engine.RequestRotation())

	start := make(chan struct{})
	for _, path := range []string{"/b", "/c"} {
		go func() {
			<-start
			roundTrip(path)
		}()
	}
	close(start)

	bodies := make(map[string]string, 2)
	for range 2 {
		select {
		case outcome := <-results:
			require.NoError(t, outcome.err)
			bodies[outcome.path] = outcome.body
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for the post-bump streams")
		}
	}
	assert.Equal(t, "b-ok", bodies["/b"])
	assert.Equal(t, "c-ok", bodies["/c"])

	_, mappings := harness.engine.core.(*engineFakeCore).recorded()
	require.Len(t, mappings, 2, "one acquire and exactly one re-point for one bump")
	_, acquiredTag, _ := strings.Cut(mappings[0], "|")
	_, rotatedTag, _ := strings.Cut(mappings[1], "|")
	assert.NotEqual(t, acquiredTag, rotatedTag, "the post-bump streams dial the new exit")
	total, _, _ := up.counters()
	assert.Equal(t, 3, total, "the pre-bump stream kept its pending-origin connection")

	close(release)
	var first result
	select {
	case first = <-results:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for the pre-bump stream")
	}
	require.NoError(t, first.err)
	assert.Equal(t, "/a", first.path)
	assert.Equal(t, "a-ok", first.body, "the pre-bump stream finishes unchanged")
}

// TestMITMRotateWithoutSlotAcquiresCurrentPool pins the no-slot clause for the
// MITM session: a boundary with no slot only consumes the bump, and the next
// acquire takes a slot from the current pool without a rotation error.
func TestMITMRotateWithoutSlotAcquiresCurrentPool(t *testing.T) {
	up := &fakeUpstream{}
	cfg := testProxyConfig()
	cfg.Slots = 1
	harness := newMITMHarness(t, cfg, nil, up, nil)
	session := &mitmSession{handle: harness.server.sessions.register(nil)}
	t.Cleanup(func() {
		session.release(harness.server)
		harness.server.sessions.unregister(session.handle)
	})

	require.Equal(t, uint64(1), harness.engine.RequestRotation())
	session.repoint(context.Background(), harness.server)
	require.Nil(t, session.slot, "the boundary never invents a slot")
	require.False(t, session.handle.epochStale(), "the bump is consumed")

	slot, err := session.acquire(context.Background(), harness.server)
	require.NoError(t, err)
	require.NotNil(t, slot)
	assert.Equal(t, slot, session.slot)

	calls, mappings := harness.engine.core.(*engineFakeCore).recorded()
	assert.Equal(t, 1, calls, "the acquire is the only override; nothing rotated")
	_, tag, _ := strings.Cut(mappings[0], "|")
	assert.Equal(t, slot.OutboundTag, tag)
}

// dumpSessionRegistry names every session the server holds when a count
// assertion is about to fail. The registry is server-wide, so a second handle
// means the listener accepted a connection this test never opened: the peer
// address and the goroutine dump are what identify that intruder.
func dumpSessionRegistry(t *testing.T, registry *sessionRegistry) {
	t.Helper()
	registry.mu.Lock()
	handles := make([]*sessionHandle, 0, len(registry.handles))
	for handle := range registry.handles {
		handles = append(handles, handle)
	}
	registry.mu.Unlock()
	t.Logf("session dump: %d registered handle(s)", len(handles))
	for index, handle := range handles {
		if handle.conn == nil {
			t.Logf("session dump: handle[%d] opaque=%t conn=<nil>", index, handle.isOpaque())
			continue
		}
		t.Logf("session dump: handle[%d] opaque=%t conn local=%v remote=%v",
			index, handle.isOpaque(), handle.conn.LocalAddr(), handle.conn.RemoteAddr())
	}
	buf := make([]byte, 1<<20)
	t.Logf("session dump: goroutines\n%s", buf[:runtime.Stack(buf, true)])
}

// TestMITMUpgradeMarkedOpaque pins the MITM 101 row: the connection handle is
// marked opaque before the upgrade relay and stays counted as skipped.
func TestMITMUpgradeMarkedOpaque(t *testing.T) {
	originConfig, roots, _ := newOriginTLS(t, []string{"mitm.test"}, []string{"http/1.1"})
	up := &fakeUpstream{tunnel: h1Tunnel(originConfig, nil,
		func(_ int, _ *Head, _ []byte) (fakeReply, bool) {
			return fakeReply{
				status: http.StatusSwitchingProtocols,
				fields: []HeaderField{
					{Name: "Upgrade", Value: "websocket"},
					{Name: "Connection", Value: "Upgrade"},
				},
			}, true
		})}
	cfg := testProxyConfig()
	cfg.Slots = 1
	harness := newMITMHarness(t, cfg, nil, up, roots)

	tlsConn := harness.dialMITM(t, []string{"http/1.1"})
	_, err := io.WriteString(tlsConn, "GET /ws HTTP/1.1\r\nHost: mitm.test\r\n"+
		"Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	require.NoError(t, err)
	br := bufio.NewReader(tlsConn)
	_, status := readResponseHeadOnly(t, br)
	require.Equal(t, http.StatusSwitchingProtocols, status)

	require.Eventually(t, func() bool {
		return strings.Contains(harness.logs.String(), "event=intercept_upgrade_opaque host=mitm.test")
	}, time.Second, 5*time.Millisecond)
	active, opaque := harness.server.sessions.Counts()
	if active != 1 || opaque != 1 {
		dumpSessionRegistry(t, harness.server.sessions)
	}
	require.Equal(t, 1, active)
	require.Equal(t, 1, opaque, "the MITM 101 session is opaque")
	assert.Zero(t, active-opaque, "a rotate would count it skipped, never marked")

	calls, _ := harness.engine.core.(*engineFakeCore).recorded()
	assert.Equal(t, uint64(1), harness.engine.RequestRotation())
	assert.Equal(t, 1, calls, "an opaque session is never re-pointed")
}

// TestStreamGateSerializesRegistrationAndDrain pins the invariant the h2
// handler depends on: the drain marks the gate closed before it waits, a
// stream that arrives while the drain is running is refused instead of racing
// its first Add against Wait, and a stream already in flight is still waited
// for. A bare sync.WaitGroup cannot express any of this, because Add must not
// happen concurrently with Wait.
func TestStreamGateSerializesRegistrationAndDrain(t *testing.T) {
	t.Run("refuses a stream after close", func(t *testing.T) {
		var gate streamGate
		require.True(t, gate.begin())
		gate.done()
		gate.closeAndWait()
		assert.False(t, gate.begin(), "a stream arriving after the connection ended is refused")
	})

	t.Run("refuses a stream while the drain is running", func(t *testing.T) {
		var gate streamGate
		require.True(t, gate.begin())
		release := make(chan struct{})
		released := false
		unblock := func() {
			if !released {
				released = true
				close(release)
			}
		}
		defer unblock()
		finished := make(chan struct{})
		go func() {
			<-release
			gate.done()
			close(finished)
		}()
		drained := make(chan struct{})
		go func() {
			gate.closeAndWait()
			close(drained)
		}()
		// The registered stream keeps the drain blocked. A gate that records
		// its closed state only after Wait therefore admits every begin below,
		// while one that records it before Wait refuses them. The refusal must
		// be observed before the stream is released, otherwise the drain is
		// not running any more.
		time.Sleep(50 * time.Millisecond)
		deadline := time.Now().Add(5 * time.Second)
		for gate.begin() {
			gate.done()
			if time.Now().After(deadline) {
				t.Fatal("registration admitted while the drain was already running")
			}
			runtime.Gosched()
		}
		// The registered stream is still in flight, so the drain cannot have
		// returned yet; a gate that only marks itself closed without waiting
		// would break the h2 session accounting the same way.
		select {
		case <-drained:
			t.Fatal("closeAndWait returned while a stream was in flight")
		case <-time.After(50 * time.Millisecond):
		}
		unblock()
		select {
		case <-finished:
		case <-time.After(5 * time.Second):
			t.Fatal("the in-flight stream did not finish")
		}
		select {
		case <-drained:
		case <-time.After(5 * time.Second):
			t.Fatal("the drain did not return after the last stream finished")
		}
	})

	t.Run("registration never races the drain", func(_ *testing.T) {
		// The race detector, not a wall-clock assertion, is what fails here: a
		// gate that admits a stream without ordering its first Add before Wait
		// is reported by -race as soon as both land in the same run. Every
		// round starts from a zero counter, where that ordering is required.
		const rounds = 2000
		for range rounds {
			var gate streamGate
			start := make(chan struct{})
			registered := make(chan struct{})
			release := make(chan struct{})
			drained := make(chan struct{})
			go func() {
				<-start
				ok := gate.begin()
				close(registered)
				if ok {
					<-release
					gate.done()
				}
			}()
			go func() {
				<-start
				gate.closeAndWait()
				close(drained)
			}()
			close(start)
			<-registered
			runtime.Gosched()
			close(release)
			<-drained
		}
	})
}
