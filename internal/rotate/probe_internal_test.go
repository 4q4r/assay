package rotate

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"io"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// probeEngine builds an engine whose §15.7 seam is wired: the probe dialer is
// replaced per test.
func probeEngine(t *testing.T) *Engine {
	t.Helper()
	engine, err := New(EngineConfig{
		Slots:          2,
		MaxConns:       8,
		AcquireTimeout: time.Second,
		SecretFile:     engineSecretPath(t),
	}, EngineDeps{Core: &engineFakeCore{}})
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

	engine := probeEngine(t)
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

// TestProbeHTTPSVerifiesWithSystemRoots pins the Go TLS path: the probe
// tunnels with CONNECT, then verifies the origin with Go's crypto/tls system
// roots instead of accepting the unverified test certificate.
func TestProbeHTTPSVerifiesWithSystemRoots(t *testing.T) {
	certificate, _ := probeOriginCertificate(t, "provider.test")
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
	engine := probeEngine(t)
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

// probeOriginCertificate builds an origin CA and one server leaf for hosts.
func probeOriginCertificate(t *testing.T, hosts ...string) (tls.Certificate, *x509.CertPool) {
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

// probeBasicAuth is the slot credential the fake inbound expects.
func probeBasicAuth() string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte("rot-0:secret"))
}

// fieldValue returns the named field's value, or "" when absent.
func fieldValue(head *Head, name string) string {
	value, _ := firstFieldValue(head.Fields, name)
	return value
}
