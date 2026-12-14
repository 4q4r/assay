package quic

// F7 attribution harness (rotate-proxy profiling wave F7). The §14.1 QUIC
// criterion compares a CONNECT-UDP datagram round trip with direct UDP and
// demands ≤2× on p99. This file isolates the layers of that gap inside one Go
// process so every case sees the same host load:
//
//	BenchmarkBareQUICEcho           quic-go datagram echo only (no HTTP/3)
//	BenchmarkQUICFlowRunnerBareQUIC assay flowRunner over bare quic-go datagrams
//	BenchmarkQUICDatagramRoundTrip  the full HTTP/3 CONNECT-UDP path (bench_test.go)
//	BenchmarkDirectUDP              kernel loopback UDP echo floor (bench_test.go)
//
// Measurement only: no production code lives here, and nothing here is tuned
// toward the criterion.
//
// The bare echo keeps exactly one datagram in flight, so neither quic-go queue
// can overflow: v0.66 blocks a send once 32 DATAGRAM frames are queued and drops
// a received frame only when the 128-entry receive queue is full. A dropped or
// truncated datagram would therefore surface either as a 10 s receive timeout
// (fail) or as a payload comparison failure — every timed iteration asserts the
// echo is byte-identical to the payload that was sent.

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	quicgo "github.com/quic-go/quic-go"
)

const (
	// benchDatagramPayload matches BenchmarkDirectUDP and
	// BenchmarkQUICDatagramRoundTrip (1024 bytes), so the three cases are
	// directly comparable. §14.1 names 1200-byte datagrams for the relay target;
	// the new file deliberately measures the payload the 9.2× figure came from.
	benchDatagramPayload = 1024
	benchEchoALPN        = "assay-bench-datagram-echo"
	benchEchoTimeout     = 10 * time.Second
)

// benchEchoPayload is the deterministic payload every echo case asserts on: the
// bytes are position-dependent, so a truncated, reordered, or substituted echo
// cannot compare equal.
func benchEchoPayload() []byte {
	payload := make([]byte, benchDatagramPayload)
	for i := range payload {
		payload[i] = byte(i*31 + 7)
	}
	return payload
}

// benchTLSConfig is benchTLS with the bare-datagram ALPN. Reusing the throwaway
// loopback leaf keeps the handshake cost identical to the other QUIC cases.
func benchTLSConfig(b *testing.B) *tls.Config {
	b.Helper()
	config := benchTLS(b)
	config.NextProtos = []string{benchEchoALPN}
	return config
}

// startBareQUICPair starts a datagram-enabled quic-go listener and returns the
// accepted server connection plus the dialed client connection. The stack under
// test is exactly: TLS 1.3 handshake, one QUIC connection, RFC 9221 application
// datagrams. No HTTP/3, no CONNECT-UDP, no assay package code.
func startBareQUICPair(b *testing.B) (*quicgo.Conn, *quicgo.Conn) {
	b.Helper()
	listener, err := quicgo.ListenAddr("127.0.0.1:0", benchTLSConfig(b), &quicgo.Config{EnableDatagrams: true})
	if err != nil {
		b.Fatalf("bare quic listen: %v", err)
	}
	acceptCtx, stopAccept := context.WithCancel(context.Background())
	accepted := make(chan *quicgo.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conn, acceptFailure := listener.Accept(acceptCtx)
		if acceptFailure != nil {
			acceptErr <- acceptFailure
			return
		}
		accepted <- conn
	}()
	dialCtx, cancelDial := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancelDial()
	client, dialErr := quicgo.DialAddr(dialCtx, listener.Addr().String(), &tls.Config{
		InsecureSkipVerify: true, // throwaway loopback certificate
		NextProtos:         []string{benchEchoALPN},
	}, &quicgo.Config{EnableDatagrams: true})
	if dialErr != nil {
		stopAccept()
		_ = listener.Close()
		b.Fatalf("bare quic dial: %v", dialErr)
	}
	var server *quicgo.Conn
	select {
	case server = <-accepted:
	case acceptFailure := <-acceptErr:
		stopAccept()
		_ = client.CloseWithError(0, "")
		_ = listener.Close()
		b.Fatalf("bare quic accept: %v", acceptFailure)
	}
	b.Cleanup(func() {
		stopAccept()
		_ = client.CloseWithError(0, "")
		_ = server.CloseWithError(0, "")
		_ = listener.Close()
	})
	return client, server
}

// BenchmarkBareQUICEcho measures one quic-go application-datagram round trip
// over loopback: client SendDatagram → server ReceiveDatagram → server
// SendDatagram → client ReceiveDatagram. It includes the two quic-go datagram
// queues, packet protection, and the loopback kernel hop; it excludes the
// HTTP/3 frame, the CONNECT-UDP handshake, the assay flowRunner (queue, pumps,
// idle watcher), the Context-ID codec, and the SOCKS5 association.
func BenchmarkBareQUICEcho(b *testing.B) {
	client, server := startBareQUICPair(b)
	go func() {
		for {
			payload, receiveErr := server.ReceiveDatagram(context.Background())
			if receiveErr != nil {
				return // teardown; a mid-run failure surfaces as a client timeout
			}
			if sendErr := server.SendDatagram(payload); sendErr != nil {
				return
			}
		}
	}()
	payload := benchEchoPayload()
	samples := make([]time.Duration, 0, 1<<15)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	// One untimed round trip: the very first exchange pays the client path
	// validation / scheduler wake-up; steady state is what the criterion talks
	// about. The assertion is the same as the timed iterations.
	if err := benchEchoRoundTrip(client, payload); err != nil {
		b.Fatalf("bare quic warm-up: %v", err)
	}
	for b.Loop() {
		ctx, cancel := context.WithTimeout(context.Background(), benchEchoTimeout)
		started := time.Now()
		sendErr := client.SendDatagram(payload)
		var echo []byte
		var receiveErr error
		if sendErr == nil {
			echo, receiveErr = client.ReceiveDatagram(ctx)
		}
		cancel()
		if sendErr != nil {
			b.Fatalf("bare quic send: %v", sendErr)
		}
		if receiveErr != nil {
			b.Fatalf("bare quic receive: %v", receiveErr)
		}
		if len(echo) != len(payload) || !bytes.Equal(echo, payload) {
			b.Fatalf("bare quic echo mismatch: got %d bytes, want %d", len(echo), len(payload))
		}
		samples = append(samples, time.Since(started))
	}
	reportBenchDistribution(b, samples)
}

// benchEchoRoundTrip is one untimed bare-QUIC exchange with the payload check.
func benchEchoRoundTrip(client *quicgo.Conn, payload []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), benchEchoTimeout)
	defer cancel()
	if err := client.SendDatagram(payload); err != nil {
		return fmt.Errorf("send: %w", err)
	}
	echo, err := client.ReceiveDatagram(ctx)
	if err != nil {
		return fmt.Errorf("receive: %w", err)
	}
	if len(echo) != len(payload) || !bytes.Equal(echo, payload) {
		return fmt.Errorf("echo mismatch: got %d bytes, want %d", len(echo), len(payload))
	}
	return nil
}

// benchConnIO adapts one quic-go connection to the flowRunner's datagramIO
// seam. It is the bare-QUIC stand-in for datagramStreamIO: on the real path
// http3.Stream.SendDatagram prefixes the HTTP Datagram Context ID itself, so
// this harness lets the client prefix it (encodeDatagramPayload) and forwards
// the server-side payload raw — the client therefore receives exactly the bytes
// it encoded. Close is a no-op because the benchmark owns the connection.
type benchConnIO struct{ conn *quicgo.Conn }

func (c benchConnIO) SendDatagram(payload []byte) error { return c.conn.SendDatagram(payload) }

func (c benchConnIO) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	return c.conn.ReceiveDatagram(ctx)
}

func (c benchConnIO) Close() error { return nil }

// benchIdleFlow is a Flow that never closes on its own: the runner is stopped
// by the benchmark's cleanup, not by a flow verdict.
type benchIdleFlow struct {
	done chan struct{}
	once sync.Once
}

func (f *benchIdleFlow) SlotIndex() int        { return 0 }
func (f *benchIdleFlow) SlotUser() string      { return "" }
func (f *benchIdleFlow) SlotPassword() string  { return "" }
func (f *benchIdleFlow) Done() <-chan struct{} { return f.done }
func (f *benchIdleFlow) CloseReason() string   { return "" }

func (f *benchIdleFlow) Close(string) { f.once.Do(func() { close(f.done) }) }

// BenchmarkQUICFlowRunnerBareQUIC measures one datagram through the real assay
// flowRunner (readClient → bounded queue → sendRelay → association echo →
// readRelay) over bare quic-go datagrams instead of HTTP/3. Compared with
// BenchmarkBareQUICEcho it isolates assay's own relay machinery: the queue, the
// three pumps, the idle watcher with its activity latch, the Context-ID codec,
// and one extra goroutine hand-off. It excludes the HTTP/3 datagram layer and
// the real SOCKS5 association's UDP syscalls (BenchmarkQUICRelay measures those
// halves separately).
func BenchmarkQUICFlowRunnerBareQUIC(b *testing.B) {
	client, server := startBareQUICPair(b)
	// The same in-memory echo association the full-path benchmark uses, so the
	// harness cost cancels when the two assay-side cases are compared.
	relay := newBenchEchoRelay()
	runnerCtx, stopRunner := context.WithCancel(context.Background())
	runner := newFlowRunner(flowRunnerConfig{
		Flow:        &benchIdleFlow{done: make(chan struct{})},
		Client:      benchConnIO{conn: server},
		Relay:       relay,
		MaxPayload:  1400,
		IdleTimeout: 5 * time.Minute,
		Stats:       &serverCounters{},
		Log:         func(string, ...any) {},
	})
	stopped := make(chan struct{})
	go func() {
		runner.run(runnerCtx)
		close(stopped)
	}()
	b.Cleanup(func() {
		stopRunner()
		<-stopped
		_ = relay.Close()
	})
	payload := benchEchoPayload()
	wire := encodeDatagramPayload(nil, payload)
	samples := make([]time.Duration, 0, 1<<15)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	// One untimed round trip: start the pumps on a steady schedule before
	// timing, exactly like the bare echo benchmark.
	if err := benchFlowRunnerRoundTrip(client, wire, payload); err != nil {
		b.Fatalf("flowRunner warm-up: %v", err)
	}
	for b.Loop() {
		ctx, cancel := context.WithTimeout(context.Background(), benchEchoTimeout)
		started := time.Now()
		sendErr := client.SendDatagram(wire)
		var echo []byte
		var receiveErr error
		if sendErr == nil {
			echo, receiveErr = client.ReceiveDatagram(ctx)
		}
		cancel()
		if sendErr != nil {
			b.Fatalf("flowRunner send: %v", sendErr)
		}
		if receiveErr != nil {
			b.Fatalf("flowRunner receive: %v", receiveErr)
		}
		if len(echo) != len(payload) || !bytes.Equal(echo, payload) {
			b.Fatalf("flowRunner echo mismatch: got %d bytes, want %d", len(echo), len(payload))
		}
		samples = append(samples, time.Since(started))
	}
	reportBenchDistribution(b, samples)
}

// benchFlowRunnerRoundTrip is one untimed flowRunner exchange with the payload
// check.
func benchFlowRunnerRoundTrip(client *quicgo.Conn, wire, payload []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), benchEchoTimeout)
	defer cancel()
	if err := client.SendDatagram(wire); err != nil {
		return fmt.Errorf("send: %w", err)
	}
	echo, err := client.ReceiveDatagram(ctx)
	if err != nil {
		return fmt.Errorf("receive: %w", err)
	}
	if len(echo) != len(payload) || !bytes.Equal(echo, payload) {
		return fmt.Errorf("echo mismatch: got %d bytes, want %d", len(echo), len(payload))
	}
	return nil
}

// reportBenchDistribution reports the wall-clock distribution and the exact
// sample count next to the framework's ns/op. p99 at a few thousand samples has
// ~1% relative uncertainty on the quantile position; the sample count makes
// that visible instead of implied.
func reportBenchDistribution(b *testing.B, samples []time.Duration) {
	b.Helper()
	if len(samples) == 0 {
		return
	}
	sorted := slices.Clone(samples)
	slices.Sort(sorted)
	var total time.Duration
	for _, sample := range sorted {
		total += sample
	}
	at := func(quantile float64) float64 {
		index := int(quantile * float64(len(sorted)-1))
		index = max(0, min(index, len(sorted)-1))
		return float64(sorted[index]) / float64(time.Millisecond)
	}
	mean := float64(total) / float64(len(sorted))
	b.ReportMetric(mean/float64(time.Microsecond), "mean-us")
	b.ReportMetric(at(0.50), "p50-ms")
	b.ReportMetric(at(0.99), "p99-ms")
	b.ReportMetric(float64(len(sorted)), "samples")
}
