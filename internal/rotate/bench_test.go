package rotate

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"assay/internal/model"
	"assay/internal/pool"
)

// This file holds the Task 7 profiling benchmarks for the slot ring and the
// mixed listener (design §6): the protocol sniff, the per-destination cursor
// plus slot acquisition, and the first-flight relay paths. The UDP association
// relay lives in bench_udp_test.go. Nothing here touches the network outside
// the process: in-process doubles stand in for the core and the exits, so the
// numbers measure the proxy's own work.

// benchAddr is a net.Addr for connections that never leave the process.
type benchAddr struct{}

func (benchAddr) Network() string { return "bench" }
func (benchAddr) String() string  { return "bench" }

// sniffConn serves a fixed payload to SniffProtocol without a real socket:
// the benchmark isolates the sniff's classification work from syscall and
// scheduling noise. Every reset rewinds to the first byte without allocating.
type sniffConn struct {
	buf []byte
	pos int
}

func (c *sniffConn) Read(p []byte) (int, error) {
	if c.pos >= len(c.buf) {
		return 0, io.EOF
	}
	n := copy(p, c.buf[c.pos:])
	c.pos += n
	return n, nil
}

func (c *sniffConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *sniffConn) Close() error                     { return nil }
func (c *sniffConn) LocalAddr() net.Addr              { return benchAddr{} }
func (c *sniffConn) RemoteAddr() net.Addr             { return benchAddr{} }
func (c *sniffConn) SetDeadline(time.Time) error      { return nil }
func (c *sniffConn) SetReadDeadline(time.Time) error  { return nil }
func (c *sniffConn) SetWriteDeadline(time.Time) error { return nil }

// BenchmarkMixedPortSniff measures the first-byte protocol classification the
// readiness listener performs before the pins are applied (the supervisor's
// SniffProtocol call). It never reads past the first byte, so the benchmark
// feeds exactly one byte per iteration.
func BenchmarkMixedPortSniff(b *testing.B) {
	cases := []struct {
		name  string
		first byte
		want  ProtocolKind
	}{
		{name: "socks5", first: socks5Version, want: ProtocolSOCKS5},
		{name: "http_get", first: 'G', want: ProtocolHTTP},
	}
	deadline := time.Unix(1, 0)
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			conn := &sniffConn{buf: []byte{tc.first}}
			for b.Loop() {
				conn.pos = 0
				kind, _, err := SniffProtocol(conn, deadline)
				if err != nil {
					b.Fatalf("sniff %s: %v", tc.name, err)
				}
				if kind != tc.want {
					b.Fatalf("sniff %s: got kind %v, want %v", tc.name, kind, tc.want)
				}
			}
		})
	}
}

// benchEngine builds a fully pinned engine over the shared fakeCore, ready for
// hit benchmarks. Setup pin calls happen here; the measured loops must add none.
func benchEngine(b *testing.B, slots int) (*Engine, *fakeCore) {
	b.Helper()
	core := &fakeCore{}
	secret := filepath.Join(b.TempDir(), "slot-secret")
	engine, err := New(EngineConfig{
		Slots:            slots,
		Mode:             ModePerHit,
		BalancerPrefix:   "rot_",
		Selector:         pool.Selector{Service: pool.ServiceAll},
		SecretFile:       secret,
		FirstByteTimeout: DefaultFirstByteTimeout,
		RepinInterval:    DefaultRepinInterval,
	}, EngineDeps{Core: core, Clock: realClock{}, LogOut: io.Discard})
	if err != nil {
		b.Fatalf("engine: %v", err)
	}
	nodes := make([]model.SelectedNode, 0, slots)
	tags := make([]string, 0, slots)
	for i := range slots {
		tag := fmt.Sprintf("pool-bench-%02d", i+1)
		nodes = append(nodes, model.SelectedNode{Tag: tag, Key: tag + "-key", RTTMs: float64(10 * (i + 1))})
		tags = append(tags, tag)
	}
	engine.Update(&model.Selection{Nodes: nodes}, nil, tags)
	if err := engine.ReapplyPins(context.Background()); err != nil {
		b.Fatalf("reapply pins: %v", err)
	}
	return engine, core
}

// runHit drives one full rotation hit: start, take a slot, report delivery.
func runHit(engine *Engine, key string) {
	hit := engine.StartHit(key)
	slot, err := hit.NextSlot()
	if err != nil {
		return
	}
	hit.Report(slot, AttemptDelivered)
}

// BenchmarkStartHitNextSlot measures the per-destination cursor and slot
// acquisition (design §6: "the cursor, slot acquisition"). The override-count
// metric must stay zero: slot acquisition reads pinned state only and must
// never touch the core API inside the measured loop.
func BenchmarkStartHitNextSlot(b *testing.B) {
	for _, slots := range []int{4, 8, 64} {
		b.Run(fmt.Sprintf("slots=%d/keys=16", slots), func(b *testing.B) {
			engine, core := benchEngine(b, slots)
			keys := make([]string, 16)
			for i := range keys {
				keys[i] = RotationKey(fmt.Sprintf("dest-%02d.example.test", i), "443")
			}
			before := len(core.Calls())
			i := 0
			for b.Loop() {
				runHit(engine, keys[i%len(keys)])
				i++
			}
			reportBenchOverrides(b, core, before)
		})
	}
	// Unique destinations push the cursor map against its bound: the steady
	// state inserts one key and evicts one key per hit through the trim path.
	b.Run("slots=8/keys=unique", func(b *testing.B) {
		engine, core := benchEngine(b, 8)
		before := len(core.Calls())
		i := 0
		for b.Loop() {
			runHit(engine, RotationKey(fmt.Sprintf("dest-%d.unique.example.test", i), "443"))
			i++
		}
		reportBenchOverrides(b, core, before)
	})
}

// reportBenchOverrides reports the total OverrideBalancerTarget calls observed
// inside the measured window and fails the benchmark when any happened.
func reportBenchOverrides(b *testing.B, core *fakeCore, before int) {
	b.Helper()
	overrides := len(core.Calls()) - before
	b.ReportMetric(float64(overrides), "overrides")
	if overrides != 0 {
		b.Fatalf("OverrideBalancerTarget called %d times inside the measured loop", overrides)
	}
}

// benchProxy boots the real Server over a pinned engine with the in-process
// benchUpstream behind the Dial seam, listening on an ephemeral loopback
// port. It is the client-facing half of the relay benchmarks.
func benchProxy(b *testing.B, up *benchUpstream, slots int) net.Addr {
	b.Helper()
	engine, _ := benchEngine(b, slots)
	dial := func(dialCtx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(dialCtx, "tcp", up.addr())
	}
	server := NewServer(engine, ServerOptions{LogOut: io.Discard, Dial: dial})
	var lc net.ListenConfig
	listener, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatalf("listen: %v", err)
	}
	serveCtx, cancel := context.WithCancel(context.Background())
	serveDone := make(chan error, 1)
	go func() { serveDone <- server.Serve(serveCtx, serveCtx, listener) }()
	b.Cleanup(func() {
		cancel()
		_ = listener.Close()
		if err := server.Drain(context.Background()); err != nil {
			b.Errorf("drain: %v", err)
		}
		if err := <-serveDone; err != nil {
			b.Errorf("serve: %v", err)
		}
	})
	return listener.Addr()
}

// benchUpstream is the in-process upstream for the relay benchmarks: one
// persistent loopback listener; every accepted connection serves one CONNECT
// handshake, one forwarded request and closes — the exact shape fakeUpstream
// serves the proxy in the unit tests. A persistent listener (instead of the
// per-dial tcpConnPair) keeps the benchmark's ephemeral-port churn at one
// dial per request: short-lived listeners plus per-iteration client dials
// exhaust the local port range mid-benchmark and the numbers become a kernel
// port-scan measurement.
type benchUpstream struct {
	listener net.Listener
}

func newBenchUpstream(b *testing.B) *benchUpstream {
	b.Helper()
	var lc net.ListenConfig
	listener, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatalf("upstream listen: %v", err)
	}
	up := &benchUpstream{listener: listener}
	go up.serve()
	b.Cleanup(func() { _ = listener.Close() })
	return up
}

func (u *benchUpstream) addr() string { return u.listener.Addr().String() }

func (u *benchUpstream) serve() {
	for {
		conn, err := u.listener.Accept()
		if err != nil {
			return
		}
		go u.handle(conn)
	}
}

// handle answers one CONNECT handshake, consumes one forwarded request and
// writes one scripted response.
func (u *benchUpstream) handle(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	br := bufio.NewReader(conn)
	if _, _, err := readRawHead(br); err != nil {
		return
	}
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
		return
	}
	_, head, err := readRawHead(br)
	if err != nil {
		return
	}
	framing, err := requestFraming(head)
	if err != nil {
		return
	}
	if _, err := readRawBody(br, framing); err != nil {
		return
	}
	_, _ = conn.Write((fakeReply{status: http.StatusOK, body: "ok"}).raw())
}

// BenchmarkFirstFlightRelay measures the CONNECT tunnel and the plain-HTTP
// relay with first-flight retention against the in-process upstream. The
// plain-HTTP sub-benchmark drives keep-alive requests over one client
// connection (one fresh tunnel per hit is the proxy's own design and is
// included); CONNECT needs a fresh connection per hit by protocol shape.
func BenchmarkFirstFlightRelay(b *testing.B) {
	up := newBenchUpstream(b)
	addr := benchProxy(b, up, 8)

	b.Run("plain_http", func(b *testing.B) {
		var d net.Dialer
		d.Timeout = 5 * time.Second
		conn, err := d.DialContext(context.Background(), "tcp", addr.String())
		if err != nil {
			b.Fatalf("dial: %v", err)
		}
		defer func() { _ = conn.Close() }()
		br := bufio.NewReader(conn)
		request := "GET http://example.test/bench HTTP/1.1\r\nHost: example.test\r\n\r\n"
		for b.Loop() {
			if _, err := conn.Write([]byte(request)); err != nil {
				b.Fatalf("write: %v", err)
			}
			resp, err := http.ReadResponse(br, nil)
			if err != nil {
				b.Fatalf("read response: %v", err)
			}
			if _, err := io.Copy(io.Discard, resp.Body); err != nil {
				b.Fatalf("read body: %v", err)
			}
			_ = resp.Body.Close()
		}
	})

	b.Run("connect", func(b *testing.B) {
		// The absolute B/op and allocs/op of this sub-benchmark include the
		// benchmark's own per-iteration client allocations (the dial, the
		// request writes and http.ReadResponse parsing) alongside the proxy's
		// work; only the delta across runs is a meaningful signal.
		connect := "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n"
		inner := "GET /bench HTTP/1.1\r\nHost: example.test\r\n\r\n"
		for b.Loop() {
			var d net.Dialer
			d.Timeout = 5 * time.Second
			conn, err := d.DialContext(context.Background(), "tcp", addr.String())
			if err != nil {
				b.Fatalf("dial: %v", err)
			}
			br := bufio.NewReader(conn)
			if _, err := conn.Write([]byte(connect)); err != nil {
				_ = conn.Close()
				b.Fatalf("write connect: %v", err)
			}
			tunnelResp, err := http.ReadResponse(br, nil)
			if err != nil {
				_ = conn.Close()
				b.Fatalf("read connect response: %v", err)
			}
			_ = tunnelResp.Body.Close()
			if tunnelResp.StatusCode != http.StatusOK {
				_ = conn.Close()
				b.Fatalf("connect refused: %d", tunnelResp.StatusCode)
			}
			if _, err := conn.Write([]byte(inner)); err != nil {
				_ = conn.Close()
				b.Fatalf("write inner: %v", err)
			}
			innerResp, err := http.ReadResponse(br, nil)
			if err != nil {
				_ = conn.Close()
				b.Fatalf("read inner response: %v", err)
			}
			if _, err := io.Copy(io.Discard, innerResp.Body); err != nil {
				_ = conn.Close()
				b.Fatalf("read inner body: %v", err)
			}
			_ = innerResp.Body.Close()
			_ = conn.Close()
		}
	})
}
