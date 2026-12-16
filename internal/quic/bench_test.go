package quic

// Benchmarks for the §14.1 QUIC targets. The datagram codec and the SOCKS5
// association are measured per datagram (they are the per-packet hot path);
// the listener benchmark measures one full CONNECT-UDP round trip against a
// kernel UDP echo floor. Everything is loopback with ephemeral ports.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"testing"
	"time"

	quicgo "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// BenchmarkDatagramEncode measures the Context-ID prefix copy applied to every
// client datagram (§15.8.6). The §14.1 target is zero allocations per
// datagram.
func BenchmarkDatagramEncode(b *testing.B) {
	payload := make([]byte, 1400)
	wire := make([]byte, 0, len(payload)+1)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	for b.Loop() {
		wire = encodeDatagramPayload(wire, payload)
		if len(wire) != len(payload)+1 {
			b.Fatal("encoded length mismatch")
		}
	}
}

// BenchmarkDatagramDecode measures the receive-side context-ID parse. The
// function returns a sub-slice, so a clean implementation is allocation-free.
func BenchmarkDatagramDecode(b *testing.B) {
	payload := make([]byte, 1400)
	wire := encodeDatagramPayload(nil, payload)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	for b.Loop() {
		decoded, err := decodeDatagramPayload(wire, 1400)
		if err != nil {
			b.Fatalf("decode: %v", err)
		}
		if len(decoded) != len(payload) {
			b.Fatalf("decoded %d bytes, want %d", len(decoded), len(payload))
		}
	}
}

// BenchmarkDatagramQueue measures the bounded drop-newest queue between the
// client reader and the association writer with one produce/consume pair per
// iteration.
func BenchmarkDatagramQueue(b *testing.B) {
	queue := newDatagramQueue()
	payload := make([]byte, 1400)
	ctx := context.Background()
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	for b.Loop() {
		if !queue.push(payload) {
			b.Fatal("push rejected an empty queue")
		}
		if got, ok := queue.pop(ctx); !ok || len(got) != len(payload) {
			b.Fatal("pop returned no datagram")
		}
	}
}

// benchRelaySocket builds a real socksRelay bound to a loopback UDP socket
// plus the association peer socket it writes to.
func benchRelaySocket(b *testing.B) (*socksRelay, *net.UDPConn) {
	b.Helper()
	relaySide, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatalf("relay socket: %v", err)
	}
	peer, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatalf("peer socket: %v", err)
	}
	target, err := encodeSOCKSAddr("127.0.0.1:53")
	if err != nil {
		b.Fatalf("target: %v", err)
	}
	b.Cleanup(func() {
		_ = relaySide.Close()
		_ = peer.Close()
	})
	return &socksRelay{
		udp:       relaySide,
		relayAddr: peer.LocalAddr().(*net.UDPAddr),
		target:    target,
		done:      make(chan struct{}),
	}, peer
}

// BenchmarkQUICRelay measures the two per-datagram association halves the
// CONNECT-UDP listener puts on the hot path (§14.1: zero allocations per
// datagram steady state).
func BenchmarkQUICRelay(b *testing.B) {
	b.Run("Send", benchRelaySend)
	b.Run("Receive", benchRelayReceive)
}

// benchRelaySend measures one association write (frame build + UDP send).
func benchRelaySend(b *testing.B) {
	relay, peer := benchRelaySocket(b)
	// Drain the destination so the kernel buffer never back-pressures us.
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		buffer := make([]byte, 65535)
		for {
			if _, _, readErr := peer.ReadFromUDP(buffer); readErr != nil {
				return
			}
		}
	}()
	b.Cleanup(func() {
		_ = peer.Close()
		<-drained
	})
	payload := make([]byte, 1400)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	for b.Loop() {
		if err := relay.Send(payload); err != nil {
			b.Fatalf("send: %v", err)
		}
	}
}

// benchRelayReceive measures one association read (UDP read + decapsulation).
// A credit token keeps exactly one datagram in flight per iteration so Receive
// never blocks on an empty socket.
func benchRelayReceive(b *testing.B) {
	relay, _ := benchRelaySocket(b)
	sender, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatalf("sender socket: %v", err)
	}
	senderTarget, err := encodeSOCKSAddr("127.0.0.1:53")
	if err != nil {
		b.Fatalf("sender target: %v", err)
	}
	frame := make([]byte, 0, 3+len(senderTarget)+1400)
	frame = append(frame, 0, 0, 0) // two reserved bits, then FRAG=0
	frame = append(frame, senderTarget...)
	frame = append(frame, make([]byte, 1400)...)
	credit := make(chan struct{}, 1)
	senderDone := make(chan struct{})
	relayAddr := relay.udp.LocalAddr().(*net.UDPAddr)
	go func() {
		defer close(senderDone)
		for range credit {
			if _, writeErr := sender.WriteToUDP(frame, relayAddr); writeErr != nil {
				return
			}
		}
	}()
	b.Cleanup(func() {
		close(credit)
		_ = sender.Close()
		<-senderDone
	})
	ctx := context.Background()
	b.SetBytes(1400)
	b.ReportAllocs()
	for b.Loop() {
		credit <- struct{}{}
		payload, err := relay.Receive(ctx)
		if err != nil {
			b.Fatalf("receive: %v", err)
		}
		if len(payload) != 1400 {
			b.Fatalf("received %d bytes, want 1400", len(payload))
		}
	}
}

// benchTLS builds the throwaway loopback leaf the listener requires. It is the
// benchmark twin of the test helper: the same P-256 certificate, no files.
func benchTLS(b *testing.B) *tls.Config {
	b.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatalf("key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "bench-quic"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		b.Fatalf("certificate: %v", err)
	}
	leaf := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	return &tls.Config{Certificates: []tls.Certificate{leaf}, NextProtos: []string{http3.NextProtoH3}}
}

// benchEchoRelay echoes every datagram back to the flow. The copy keeps the
// caller's buffer reusable, mirroring a real association's read buffer.
type benchEchoRelay struct {
	datagrams chan []byte
	done      chan struct{}
	closeOnce sync.Once
}

func newBenchEchoRelay() *benchEchoRelay {
	return &benchEchoRelay{datagrams: make(chan []byte, 64), done: make(chan struct{})}
}

func (r *benchEchoRelay) Send(payload []byte) error {
	echo := append(make([]byte, 0, len(payload)), payload...)
	select {
	case r.datagrams <- echo:
		return nil
	case <-r.done:
		return errors.New("bench relay closed")
	}
}

func (r *benchEchoRelay) Receive(ctx context.Context) ([]byte, error) {
	select {
	case payload := <-r.datagrams:
		return payload, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-r.done:
		return nil, errors.New("bench relay closed")
	}
}

func (r *benchEchoRelay) Close() error {
	r.closeOnce.Do(func() { close(r.done) })
	return nil
}

// startBenchServer starts the CONNECT-UDP listener on an ephemeral loopback
// port with the fake flow registry and the echo association.
func startBenchServer(b *testing.B) (*Server, string) {
	b.Helper()
	relay := newBenchEchoRelay()
	server, err := New(Options{
		Bind:            "127.0.0.1",
		TLS:             benchTLS(b),
		InternalUDPPort: 10813,
		MaxUDPPayload:   1400,
		IdleTimeout:     30 * time.Second,
		Flows:           &fakeFlows{},
		RelayDialer:     &fakeDialer{relay: relay},
		LogOut:          io.Discard,
	})
	if err != nil {
		b.Fatalf("quic server: %v", err)
	}
	packet, err := server.Listen()
	if err != nil {
		b.Fatalf("listen: %v", err)
	}
	served := make(chan error, 1)
	go func() { served <- server.Serve(packet) }()
	b.Cleanup(func() {
		_ = server.Close()
		select {
		case <-served:
		case <-time.After(5 * time.Second):
		}
	})
	return server, server.Addr().String()
}

// dialBenchStream opens one CONNECT-UDP stream with HTTP datagrams negotiated.
func dialBenchStream(b *testing.B, addr string) (*http3.RequestStream, *quicgo.Conn) {
	b.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	b.Cleanup(cancel)
	conn, err := quicgo.DialAddr(ctx, addr, &tls.Config{
		InsecureSkipVerify: true, // throwaway loopback certificate
		NextProtos:         []string{http3.NextProtoH3},
	}, &quicgo.Config{EnableDatagrams: true})
	if err != nil {
		b.Fatalf("dial: %v", err)
	}
	transport := &http3.Transport{EnableDatagrams: true}
	client := transport.NewClientConn(conn)
	b.Cleanup(func() { _ = transport.Close() })
	select {
	case <-client.ReceivedSettings():
	case <-ctx.Done():
		b.Fatal("server settings never arrived")
	}
	stream, err := client.OpenRequestStream(ctx)
	if err != nil {
		b.Fatalf("open stream: %v", err)
	}
	request := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Scheme: "https", Host: addr, Path: "/udp/127.0.0.1/53/"},
		Host:   addr,
		Proto:  "connect-udp",
		Header: http.Header{},
	}
	if err := stream.SendRequestHeader(request); err != nil {
		b.Fatalf("send request: %v", err)
	}
	if _, err := stream.ReadResponse(); err != nil { //nolint:bodyclose // the response body IS the CONNECT stream
		b.Fatalf("read response: %v", err)
	}
	return stream, conn
}

// BenchmarkQUICDatagramRoundTrip measures one full CONNECT-UDP datagram round
// trip: client → HTTP/3 → flowRunner → association echo → HTTP/3 → client.
// The §14.1 target compares it with the direct-UDP floor measured by
// BenchmarkDirectUDP; the SOCKS5 association's own cost is measured by
// BenchmarkSOCKSRelaySend/Receive.
func BenchmarkQUICDatagramRoundTrip(b *testing.B) {
	_, addr := startBenchServer(b)
	stream, _ := dialBenchStream(b, addr)
	payload := benchEchoPayload()
	wire := encodeDatagramPayload(nil, payload)
	samples := make([]time.Duration, 0, 1<<12)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	for b.Loop() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		started := time.Now()
		if err := stream.SendDatagram(wire); err != nil {
			cancel()
			b.Fatalf("send datagram: %v", err)
		}
		echo, err := stream.ReceiveDatagram(ctx)
		cancel()
		if err != nil {
			b.Fatalf("receive datagram: %v", err)
		}
		decoded, decodeErr := decodeDatagramPayload(echo, 1400)
		if decodeErr != nil {
			b.Fatalf("decode echo: %v", decodeErr)
		}
		if !bytes.Equal(decoded, payload) {
			b.Fatalf("round-trip echo mismatch: got %d bytes, want %d", len(decoded), len(payload))
		}
		samples = append(samples, time.Since(started))
	}
	reportBenchPercentiles(b, samples)
}

// BenchmarkDirectUDP measures the kernel loopback floor: one 1024-byte UDP
// round trip to an echo socket, no proxy in the path.
func BenchmarkDirectUDP(b *testing.B) {
	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatalf("echo socket: %v", err)
	}
	b.Cleanup(func() { _ = echo.Close() })
	go func() {
		buffer := make([]byte, 2048)
		for {
			read, peer, readErr := echo.ReadFromUDP(buffer)
			if readErr != nil {
				return
			}
			if _, writeErr := echo.WriteToUDP(buffer[:read], peer); writeErr != nil {
				return
			}
		}
	}()
	client, err := (&net.Dialer{}).DialContext(context.Background(), "udp", echo.LocalAddr().String())
	if err != nil {
		b.Fatalf("client socket: %v", err)
	}
	b.Cleanup(func() { _ = client.Close() })
	payload := make([]byte, 1024)
	buffer := make([]byte, 2048)
	samples := make([]time.Duration, 0, 1<<14)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	for b.Loop() {
		if err := client.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			b.Fatalf("deadline: %v", err)
		}
		started := time.Now()
		if _, err := client.Write(payload); err != nil {
			b.Fatalf("write: %v", err)
		}
		if _, err := client.Read(buffer); err != nil {
			b.Fatalf("read: %v", err)
		}
		samples = append(samples, time.Since(started))
	}
	reportBenchPercentiles(b, samples)
}

func reportBenchPercentiles(b *testing.B, samples []time.Duration) {
	b.Helper()
	if len(samples) == 0 {
		return
	}
	slices.Sort(samples)
	at := func(quantile float64) float64 {
		return float64(samples[int(quantile*float64(len(samples)-1))]) / float64(time.Millisecond)
	}
	b.ReportMetric(at(0.50), "p50-ms")
	b.ReportMetric(at(0.99), "p99-ms")
	b.ReportMetric(float64(len(samples)), "samples")
	b.ReportMetric(float64(len(samples))/b.Elapsed().Seconds(), "roundtrips/s")
}
