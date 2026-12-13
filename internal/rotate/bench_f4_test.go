package rotate

// F4 attribution benchmarks. They split the HTTP-proxy throughput gap over
// BenchmarkDirectTunnelHTTP into the inherent per-request tunnel cost and the
// extra loopback hop. They measure the existing pipeline; no production code
// is changed for them.

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"
)

// BenchmarkOpenTunnel isolates the inherent per-request upstream cost: one
// fresh dial plus the CONNECT handshake against the bench in-rot fixture
// (proxy.go openTunnel). DirectTunnelHTTP pays the same dial+CONNECT shape, so
// this number is what must be subtracted before the residual can be attributed
// to the proxy's own processing.
func BenchmarkOpenTunnel(b *testing.B) {
	benchGoroutineCheck(b)
	originAddr := startBenchOrigin(b, 2)
	engine := benchEngine(b, 1, 4)
	cfg := testProxyConfig()
	cfg.Slots = 1
	cfg.MaxConns = 4
	server := NewServer(engine, cfg, nil, ServerOptions{
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var dialer net.Dialer
			return dialer.DialContext(ctx, network, originAddr)
		},
		LogOut: io.Discard,
	})
	slot, err := engine.Acquire(context.Background(), "bench-open-tunnel")
	if err != nil {
		b.Fatalf("acquire: %v", err)
	}
	b.ReportAllocs()
	for b.Loop() {
		conn, reader, openErr := server.openTunnel(context.Background(), slot, "origin.bench:80")
		if openErr != nil {
			b.Fatalf("open tunnel: %v", openErr)
		}
		_ = conn.Close()
		releaseUpstreamReader(reader)
	}
	engine.Release(slot)
}

// BenchmarkDirectTunnelHTTPViaInRot repeats the direct-tunnel baseline with one
// additional loopback hop in front of the origin: the client CONNECTs to a
// relay that dials the origin and pipes bytes, which is the shape production
// pays when the proxy dials the in-rot inbound. The fixture parses only the
// CONNECT line and copies bytes (no TLS, no protocol work), but it also pays a
// per-op client dial and close that BenchmarkHTTPProxy does not reuse away, and
// its measured total exceeds the whole proxy path (295us vs 201us at 2B). Its
// delta over the floor therefore bounds the hop's order of magnitude; it is not
// an additive term that can be subtracted from the proxy's residual, and the
// real core's own share cannot be separated without running xray itself.
func BenchmarkDirectTunnelHTTPViaInRot(b *testing.B) {
	for _, size := range []struct {
		name string
		body int
	}{{"2B", 2}, {"64KiB", 64 << 10}} {
		b.Run(size.name, func(b *testing.B) {
			benchGoroutineCheck(b)
			originAddr := startBenchOrigin(b, size.body)
			relayAddr := startBenchRelay(b, originAddr)
			scratch := make([]byte, max(size.body, 4<<10))
			samples := make([]time.Duration, 0, 1<<13)
			b.SetBytes(int64(size.body))
			b.ReportAllocs()
			for b.Loop() {
				started := time.Now()
				client, err := benchDialer.Dial("tcp", relayAddr)
				if err != nil {
					b.Fatalf("dial: %v", err)
				}
				if err := client.SetDeadline(time.Now().Add(60 * time.Second)); err != nil {
					b.Fatalf("deadline: %v", err)
				}
				reader := bufio.NewReaderSize(client, 16<<10)
				if _, err := client.Write(benchTunnelRequest); err != nil {
					b.Fatalf("connect write: %v", err)
				}
				if err := readResponseHead(reader, scratch); err != nil {
					b.Fatalf("connect response: %v", err)
				}
				if _, err := client.Write(benchRequest); err != nil {
					b.Fatalf("request write: %v", err)
				}
				if err := readResponseHead(reader, scratch); err != nil {
					b.Fatalf("response: %v", err)
				}
				samples = append(samples, time.Since(started))
				if err := client.Close(); err != nil {
					b.Fatalf("close: %v", err)
				}
			}
			reportPercentiles(b, samples, size.body)
		})
	}
}

// startBenchRelay runs the one-hop attribution fixture: it answers the CONNECT
// handshake itself and pipes the tunneled bytes to the origin.
func startBenchRelay(b *testing.B, originAddr string) string {
	b.Helper()
	var listenConfig net.ListenConfig
	listener, err := listenConfig.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatalf("relay listen: %v", err)
	}
	b.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go serveBenchRelayConn(conn, originAddr)
		}
	}()
	return listener.Addr().String()
}

func serveBenchRelayConn(conn net.Conn, originAddr string) {
	defer func() { _ = conn.Close() }()
	reader := bufio.NewReaderSize(conn, 16<<10)
	head := make([]byte, 0, 512)
	for {
		line, err := reader.ReadSlice('\n')
		if err != nil {
			return
		}
		head = append(head, line...)
		if len(line) == 2 && line[0] == '\r' {
			break
		}
	}
	if !bytes.HasPrefix(head, []byte("CONNECT ")) {
		return
	}
	upstream, err := benchDialer.Dial("tcp", originAddr)
	if err != nil {
		return
	}
	defer func() { _ = upstream.Close() }()
	if _, err := conn.Write(benchTunnelEstablished); err != nil {
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(conn, upstream)
	}()
	_, _ = io.Copy(upstream, reader)
	_ = upstream.Close()
	<-done
}
