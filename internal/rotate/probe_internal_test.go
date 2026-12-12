package rotate

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"assay/internal/mimicry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// probeEngine builds an engine whose §15.7 seam is wired: the probe dialer is
// replaced per test, the mimicry shim is the supplied one.
func probeEngine(t *testing.T, shim mimicry.Shim, enabled bool) *Engine {
	t.Helper()
	engine, err := New(EngineConfig{
		Slots:          2,
		MaxConns:       8,
		AcquireTimeout: time.Second,
		SecretFile:     engineSecretPath(t),
		MimicryEnabled: enabled,
	}, EngineDeps{Core: &engineFakeCore{}, Mimicry: shim})
	require.NoError(t, err)
	return engine
}

// probeDialContext opens one loopback TCP hop for the probe harness.
func probeDialContext(ctx context.Context, address string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "tcp", address)
}

// probeInbound is a fake rotation inbound: every dialed hop gets one goroutine
// that parses the first head through the strict ordered parser and then owns
// the connection.
type probeInbound struct {
	listener net.Listener
	heads    chan *Head
}

// newProbeInbound starts the fake inbound. serve receives the raw connection,
// the buffered reader that already parsed the head, and the parsed head.
func newProbeInbound(t *testing.T, serve func(net.Conn, *bufio.Reader, *Head)) *probeInbound {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	inbound := &probeInbound{listener: listener, heads: make(chan *Head, 8)}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				reader := bufio.NewReader(conn)
				_, head, readErr := readRawHead(reader)
				if readErr != nil {
					return
				}
				inbound.heads <- head
				serve(conn, reader, head)
			}()
		}
	}()
	return inbound
}

func (p *probeInbound) address() string { return p.listener.Addr().String() }

func (p *probeInbound) nextHead(t *testing.T) *Head {
	t.Helper()
	select {
	case head := <-p.heads:
		return head
	case <-time.After(5 * time.Second):
		t.Fatal("the probe never reached the rotation inbound")
		return nil
	}
}

// newProbeListener runs one goroutine per accepted connection.
func newProbeListener(t *testing.T, serve func(net.Conn)) string {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go serve(conn)
		}
	}()
	return listener.Addr().String()
}

// tunnelProxyServing builds an inbound that answers CONNECT 200 and pipes the
// tunnel to the given origin address.
func tunnelProxyServing(t *testing.T, originAddr string) *probeInbound {
	t.Helper()
	return newProbeInbound(t, func(conn net.Conn, reader *bufio.Reader, _ *Head) {
		if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
			return
		}
		upstream, err := probeDialContext(context.Background(), originAddr)
		if err != nil {
			return
		}
		defer func() { _ = upstream.Close() }()
		tunnel := &bufferedReaderConn{Conn: conn, src: reader}
		go func() { _, _ = io.Copy(upstream, tunnel) }()
		_, _ = io.Copy(conn, upstream)
	})
}

// seedProbeCapture produces a real replayable capture for host through the
// shim: a Go TLS client writes its ClientHello into a pipe and the shim
// records it. The handshake is abandoned after the hello.
func seedProbeCapture(t *testing.T, shim mimicry.Shim, host string) *mimicry.Capture {
	t.Helper()
	clientRaw, serverRaw := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = tls.Client(clientRaw, &tls.Config{
			ServerName:         host,
			MinVersion:         tls.VersionTLS12,
			NextProtos:         []string{"h2", "http/1.1"},
			InsecureSkipVerify: true,
		}).HandshakeContext(context.Background())
	}()
	capture, err := shim.Capture(serverRaw)
	require.NoError(t, err)
	_ = clientRaw.Close()
	_ = serverRaw.Close()
	<-done
	require.Equal(t, mimicry.VerdictReplayable, capture.Verdict)
	return capture
}

// TestProbeHTTPSConnectReplaysInternalRequest pins §15.7 end to end: the probe
// tunnels with CONNECT, terminates TLS through the shim's internal-request
// path (a recent capture for the same host), and writes the origin request as
// ordered h1.1. Proxy-Authorization stays on the inbound hop.
func TestProbeHTTPSConnectReplaysInternalRequest(t *testing.T) {
	certificate, roots := mitmOriginCertificate(t, "provider.test")
	originHeads := make(chan *Head, 1)
	originAddress := newProbeListener(t, func(raw net.Conn) {
		defer func() { _ = raw.Close() }()
		conn := tls.Server(raw, &tls.Config{
			Certificates: []tls.Certificate{certificate},
			MinVersion:   tls.VersionTLS12,
			NextProtos:   []string{alpnHTTP11},
		})
		if err := conn.HandshakeContext(context.Background()); err != nil {
			return
		}
		reader := bufio.NewReader(conn)
		_, head, err := readRawHead(reader)
		if err != nil {
			return
		}
		originHeads <- head
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	})

	inbound := tunnelProxyServing(t, originAddress)
	logs := &lockedBuffer{}
	shim := mimicry.NewWithOptions(mimicry.Options{
		Enabled:     true,
		Profile:     "chrome",
		SystemRoots: roots,
		Logf: func(format string, args ...any) {
			_, _ = fmt.Fprintf(logs, format, args...)
		},
	})
	seedProbeCapture(t, shim, "provider.test")

	engine := probeEngine(t, shim, true)
	engine.dialProbe = func(ctx context.Context, _ *Slot) (net.Conn, error) {
		return probeDialContext(ctx, inbound.address())
	}
	result, err := engine.doProbe(context.Background(), &Slot{
		Index: 0, User: "rot-0", Pass: "secret", OutboundTag: "pool-test-01",
	}, ProbeRequest{
		URL:             "https://provider.test/ping?x=1",
		Method:          http.MethodGet,
		Timeout:         5 * time.Second,
		MaxResponseBody: 1024,
		Headers: map[string]string{
			"X-Probe":       "1",
			"Authorization": "Bearer configured",
			"Cookie":        "a=b",
		},
	})
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, result.Status)
	assert.Equal(t, "ok", string(result.BodyPrefix))

	connect := inbound.nextHead(t)
	assert.Equal(t, "CONNECT provider.test:443 HTTP/1.1", connect.Line)
	expectedAuth := probeBasicAuth()
	assert.Equal(t, expectedAuth, fieldValue(connect, "Proxy-Authorization"))
	assert.Equal(t, "provider.test:443", fieldValue(connect, "Host"))

	origin := <-originHeads
	assert.Equal(t, "GET /ping?x=1 HTTP/1.1", origin.Line)
	assert.Equal(t, "provider.test", fieldValue(origin, "Host"))
	assert.Equal(t, "1", fieldValue(origin, "X-Probe"))
	assert.Equal(t, "Bearer configured", fieldValue(origin, "Authorization"))
	assert.Equal(t, "a=b", fieldValue(origin, "Cookie"))
	assert.Empty(t, fieldValue(origin, "Proxy-Authorization"),
		"the inbound credential never reaches the origin")
	assert.Contains(t, logs.String(), "event=mimicry_internal source=capture host=provider.test")
}

// TestProbeHTTPSUsesShapedH2 pins that an origin selecting h2 is answered by
// the capture-shaped client, not by the h1.1 writer.
func TestProbeHTTPSUsesShapedH2(t *testing.T) {
	certificate, roots := mitmOriginCertificate(t, "provider.test")
	requests := make(chan *http.Request, 1)
	h2Config := &tls.Config{
		Certificates: []tls.Certificate{certificate},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{alpnH2},
	}
	originAddress := newProbeListener(t, func(conn net.Conn) {
		h2Tunnel(h2Config, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests <- r.Clone(r.Context())
			_, _ = w.Write([]byte("shaped"))
		}))(0, conn, nil, "")
	})

	inbound := tunnelProxyServing(t, originAddress)
	shim := mimicry.NewWithOptions(mimicry.Options{
		Enabled: true, Profile: "chrome", SystemRoots: roots,
	})
	engine := probeEngine(t, shim, true)
	engine.dialProbe = func(ctx context.Context, _ *Slot) (net.Conn, error) {
		return probeDialContext(ctx, inbound.address())
	}
	result, err := engine.doProbe(context.Background(), &Slot{
		Index: 0, User: "rot-0", Pass: "secret",
	}, ProbeRequest{
		URL:             "https://provider.test/h2",
		Method:          http.MethodGet,
		Timeout:         5 * time.Second,
		MaxResponseBody: 1024,
		Headers:         map[string]string{"X-Probe": "2"},
	})
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, result.Status)
	assert.Equal(t, "shaped", string(result.BodyPrefix))

	originRequest := <-requests
	assert.Equal(t, "provider.test", originRequest.Host)
	assert.Equal(t, "/h2", originRequest.URL.RequestURI())
	assert.Equal(t, "2", originRequest.Header.Get("X-Probe"))
}

// TestProbeHTTPAbsoluteFormOrdered pins the plaintext hop: absolute-form URL,
// Host first, configured fields in deterministic name order, the transport's
// Content-Length last, and the slot credential on the same hop.
func TestProbeHTTPAbsoluteFormOrdered(t *testing.T) {
	bodies := make(chan string, 1)
	inbound := newProbeInbound(t, func(conn net.Conn, reader *bufio.Reader, head *Head) {
		framing, err := requestFraming(head)
		if err != nil {
			return
		}
		body, err := readRawBody(reader, framing)
		if err != nil {
			return
		}
		bodies <- string(body)
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	})

	engine := probeEngine(t, nil, false)
	engine.dialProbe = func(ctx context.Context, _ *Slot) (net.Conn, error) {
		return probeDialContext(ctx, inbound.address())
	}
	result, err := engine.doProbe(context.Background(), &Slot{
		Index: 0, User: "rot-0", Pass: "secret",
	}, ProbeRequest{
		URL:             "http://provider.test/ping?x=1",
		Method:          http.MethodPost,
		Body:            []byte("hello"),
		Timeout:         5 * time.Second,
		MaxResponseBody: 1024,
		Headers: map[string]string{
			"X-Zeta":              "z",
			"X-Alpha":             "a",
			"Host":                "ignored.test",
			"Proxy-Authorization": "Bearer configured",
			"Content-Length":      "999",
		},
	})
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, result.Status)
	assert.Equal(t, "ok", string(result.BodyPrefix))
	assert.Equal(t, "hello", <-bodies)

	head := inbound.nextHead(t)
	assert.Equal(t, "POST http://provider.test/ping?x=1 HTTP/1.1", head.Line)
	assert.Equal(t, []HeaderField{
		{Name: "Host", Value: "provider.test"},
		{Name: "X-Alpha", Value: "a"},
		{Name: "X-Zeta", Value: "z"},
		{Name: "Content-Length", Value: "5"},
		{Name: "Proxy-Authorization", Value: probeBasicAuth()},
	}, head.Fields)
}

// TestProbeHTTPSAttachesNoSessionState pins that a probe carries only the
// configured headers: no cookie jar, no Authorization, no inbound credential.
func TestProbeHTTPSAttachesNoSessionState(t *testing.T) {
	certificate, roots := mitmOriginCertificate(t, "provider.test")
	originHeads := make(chan *Head, 1)
	originAddress := newProbeListener(t, func(raw net.Conn) {
		defer func() { _ = raw.Close() }()
		conn := tls.Server(raw, &tls.Config{
			Certificates: []tls.Certificate{certificate},
			MinVersion:   tls.VersionTLS12,
			NextProtos:   []string{alpnHTTP11},
		})
		if err := conn.HandshakeContext(context.Background()); err != nil {
			return
		}
		_, head, err := readRawHead(bufio.NewReader(conn))
		if err != nil {
			return
		}
		originHeads <- head
		_, _ = io.WriteString(conn, "HTTP/1.1 204 No Content\r\n\r\n")
	})

	inbound := tunnelProxyServing(t, originAddress)
	shim := mimicry.NewWithOptions(mimicry.Options{
		Enabled: true, Profile: "chrome", SystemRoots: roots,
	})
	engine := probeEngine(t, shim, true)
	engine.dialProbe = func(ctx context.Context, _ *Slot) (net.Conn, error) {
		return probeDialContext(ctx, inbound.address())
	}
	result, err := engine.doProbe(context.Background(), &Slot{
		Index: 0, User: "rot-0", Pass: "secret",
	}, ProbeRequest{
		URL:             "https://provider.test/clean",
		Method:          http.MethodGet,
		Timeout:         5 * time.Second,
		MaxResponseBody: 1024,
	})
	require.NoError(t, err)
	assert.Equal(t, http.StatusNoContent, result.Status)

	origin := <-originHeads
	assert.Equal(t, []HeaderField{{Name: "Host", Value: "provider.test"}}, origin.Fields,
		"only the transport Host is emitted when nothing is configured")
}

// TestProbeHTTPSVerifiesWithSystemRootsWhenMimicryDisabled pins the fallback:
// without mimicry the probe still tunnels with CONNECT, then verifies the
// origin with Go's crypto/tls system roots instead of accepting the
// unverified test certificate.
func TestProbeHTTPSVerifiesWithSystemRootsWhenMimicryDisabled(t *testing.T) {
	certificate, _ := mitmOriginCertificate(t, "provider.test")
	originAddress := newProbeListener(t, func(raw net.Conn) {
		defer func() { _ = raw.Close() }()
		conn := tls.Server(raw, &tls.Config{
			Certificates: []tls.Certificate{certificate},
			MinVersion:   tls.VersionTLS12,
			NextProtos:   []string{alpnHTTP11},
		})
		_ = conn.HandshakeContext(context.Background())
	})

	inbound := tunnelProxyServing(t, originAddress)
	engine := probeEngine(t, nil, false)
	engine.dialProbe = func(ctx context.Context, _ *Slot) (net.Conn, error) {
		return probeDialContext(ctx, inbound.address())
	}
	_, err := engine.doProbe(context.Background(), &Slot{
		Index: 0, User: "rot-0", Pass: "secret",
	}, ProbeRequest{
		URL:             "https://provider.test/ping",
		Method:          http.MethodGet,
		Timeout:         5 * time.Second,
		MaxResponseBody: 1024,
	})
	require.Error(t, err)
	var verifyErr *tls.CertificateVerificationError
	require.ErrorAs(t, err, &verifyErr, "the standard path must verify against system roots")

	connect := inbound.nextHead(t)
	assert.Equal(t, "CONNECT provider.test:443 HTTP/1.1", connect.Line)
	assert.NotEmpty(t, fieldValue(connect, "Proxy-Authorization"))
}

// TestEngineMimicryEnabledRequiresShim pins the constructor contract: an
// enabled mimicry configuration without the shim seam is rejected by name,
// and the ordinary disabled path needs no shim.
func TestEngineMimicryEnabledRequiresShim(t *testing.T) {
	_, err := New(EngineConfig{
		Slots:          1,
		MaxConns:       4,
		AcquireTimeout: time.Second,
		SecretFile:     engineSecretPath(t),
		MimicryEnabled: true,
	}, EngineDeps{Core: &engineFakeCore{}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "rotate.mimicry.enabled")

	engine, err := New(EngineConfig{
		Slots:          1,
		MaxConns:       4,
		AcquireTimeout: time.Second,
		SecretFile:     engineSecretPath(t),
	}, EngineDeps{Core: &engineFakeCore{}})
	require.NoError(t, err)
	assert.Nil(t, engine.mimicry)
}

// probeBasicAuth is the slot credential the fake inbound expects.
func probeBasicAuth() string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte("rot-0:secret"))
}

// fieldValue returns the named field's value, or "" when absent.
func fieldValue(head *Head, name string) string {
	value, _ := firstFieldValue(head.Fields, name)
	return value
}
