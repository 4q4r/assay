package rotate

// Benchmarks for the §14.1 hot-path targets. They are deliberately narrow:
// each one isolates one seam of the request pipeline so a regression can be
// attributed to a single mechanism. Network benchmarks use loopback listeners
// on ephemeral ports and never touch a live Xray core or the production data
// dir. See profiling.md for the recorded numbers and the comparison method.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"slices"
	"testing"
	"time"

	"assay/internal/config"
	"assay/internal/model"
)

// benchCore is the CoreAPI seam for benchmarks: the real implementation
// performs an `xray api bo`-style override, which is an exec plus a local gRPC
// call and must not dominate a bookkeeping measurement. These benchmarks
// therefore measure the engine's own work; the exec latency is out of scope
// here and documented in profiling.md.
type benchCore struct{}

func (benchCore) OverrideBalancerTarget(context.Context, string, string) error { return nil }
func (benchCore) ListOutbounds(context.Context) ([]string, error)              { return nil, nil }

// benchEngine builds an engine with the benchmark's own temp secret file; the
// production state file is never touched.
func benchEngine(b *testing.B, slots, nodes int) *Engine {
	b.Helper()
	engine, err := New(EngineConfig{
		Slots:          slots,
		MaxConns:       slots * 8,
		AcquireTimeout: time.Second,
		BalancerPrefix: "rot_",
		SecretFile:     filepath.Join(b.TempDir(), "rotate", "slot.secret"),
	}, EngineDeps{Core: benchCore{}, LogOut: io.Discard})
	if err != nil {
		b.Fatalf("engine: %v", err)
	}
	engine.Update(engineSelection(benchNodes(nodes)...), nil, nil)
	return engine
}

func benchNodes(count int) []model.SelectedNode {
	nodes := make([]model.SelectedNode, 0, count)
	for i := range count {
		nodes = append(nodes, engineNode(fmt.Sprintf("pool-bench-%05d", i+1), fmt.Sprintf("key-%d", i), float64(10*(i%50+1))))
	}
	return nodes
}

// resetPickState returns every node to the available ring. It is used only on
// the exhaustion path, outside the timed region: pickLocked is allowed to run
// a whole lap (4096 picks) before one reset, so its cost amortizes to noise.
func resetPickState(engine *Engine) {
	engine.mu.Lock()
	defer engine.mu.Unlock()
	for i := range engine.states {
		engine.states[i].status = nodeAvailable
		engine.states[i].plan = ReturnPlan{}
	}
	clear(engine.used)
	engine.cursor = 0
}

// BenchmarkExprEval measures the compiled return-policy predicate walk
// (§8.2 / §14.1: allocation-free evaluation).
func BenchmarkExprEval(b *testing.B) {
	contentType := "text/html"
	present := true
	blocked := "captcha"
	expr, err := Compile(config.RawExpr{All: []config.RawExpr{
		{StatusIn: []int{403, 429}},
		{Header: &config.PredicateConfig{Name: "Content-Type", ValueEquals: &contentType}},
		{Cookie: &config.PredicateConfig{Name: "sid", Present: &present}},
		{Not: &config.RawExpr{BodyContains: &blocked}},
	}})
	if err != nil {
		b.Fatalf("compile: %v", err)
	}
	facts := Facts{
		Status:     403,
		Headers:    http.Header{"Content-Type": []string{"text/html"}, "Server": []string{"bench"}},
		Cookies:    []*http.Cookie{{Name: "sid", Value: "abc"}},
		BodyPrefix: []byte("challenge page"),
		TTFB:       20 * time.Millisecond,
		Total:      35 * time.Millisecond,
	}
	b.ReportAllocs()
	for b.Loop() {
		if !expr.Eval(facts) {
			b.Fatal("expression did not match the prepared facts")
		}
	}
}

// BenchmarkPick measures the ring scan under the engine lock
// (§14.1: O(1) amortized ≤200 ns).
func BenchmarkPick(b *testing.B) {
	const poolSize = 4096
	engine := benchEngine(b, 1, poolSize)
	b.ReportAllocs()
	for b.Loop() {
		engine.mu.Lock()
		_, ok := engine.pickLocked()
		engine.mu.Unlock()
		if !ok {
			b.StopTimer()
			resetPickState(engine)
			b.StartTimer()
		}
	}
}

// BenchmarkAcquireRelease measures the public slot lifecycle: free-slot
// acquire, pick, epoch binding, override call and the release plan. The
// override RPC is a no-op (benchCore), so this is the bookkeeping cost the
// design budgets; real core API exec latency is not included.
func BenchmarkAcquireRelease(b *testing.B) {
	engine := benchEngine(b, 1, 256)
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		slot, err := engine.Acquire(ctx, "bench-session")
		if err != nil {
			b.Fatalf("acquire: %v", err)
		}
		engine.Release(slot)
	}
}

// BenchmarkReturn isolates the release-policy planning. Release itself cannot
// be benchmarked in isolation: a Slot is epoch-bound and single-use, so every
// Release needs a preceding Acquire — that full lifecycle is
// BenchmarkAcquireRelease. This benchmark measures the per-release plan that
// Release applies.
func BenchmarkReturn(b *testing.B) {
	engine := benchEngine(b, 1, 8)
	b.ReportAllocs()
	for b.Loop() {
		_ = engine.planForRelease("", nil)
	}
}

// BenchmarkReplayBuffer measures one request's replay retention: a fresh
// 1 MiB buffer fed in 64 KiB chunks, which is the production per-request
// shape (§9.2). SetBytes reports the retained payload.
func BenchmarkReplayBuffer(b *testing.B) {
	chunk := make([]byte, 64<<10)
	const total = 1 << 20
	b.SetBytes(total)
	b.ReportAllocs()
	for b.Loop() {
		buffer := newReplayBuffer(total)
		for written := 0; written < total; written += len(chunk) {
			if _, err := buffer.Write(chunk); err != nil {
				b.Fatalf("replay write: %v", err)
			}
		}
		if len(buffer.Body()) != total {
			b.Fatalf("retained %d bytes, want %d", len(buffer.Body()), total)
		}
	}
}

// --- HTTP harness ---------------------------------------------------------

// benchTunnelEstablished is the in-rot inbound's answer to the proxy's CONNECT
// handshake; every upstream leg starts with it (§9.7).
var benchTunnelEstablished = []byte("HTTP/1.1 200 Connection established\r\n\r\n")

// benchOriginResponse builds the fixed origin reply for one body size: no Date
// header, no chunking, so the proxy's copy path is deterministic.
func benchOriginResponse(bodySize int) []byte {
	head := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: keep-alive\r\n\r\n", bodySize)
	response := make([]byte, 0, len(head)+bodySize)
	response = append(response, head...)
	response = append(response, bytes.Repeat([]byte("x"), bodySize)...)
	return response
}

// startBenchOrigin runs an allocation-light origin/in-rot inbound. It parses
// only the header terminator: the benchmark request carries no body, so the
// origin's own allocations stay at the net package's and do not mask the
// proxy's allocation count.
func startBenchOrigin(b *testing.B, bodySize int) string {
	b.Helper()
	var listenConfig net.ListenConfig
	listener, err := listenConfig.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatalf("origin listen: %v", err)
	}
	b.Cleanup(func() { _ = listener.Close() })
	response := benchOriginResponse(bodySize)
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go serveBenchOriginConn(conn, response)
		}
	}()
	return listener.Addr().String()
}

func serveBenchOriginConn(conn net.Conn, response []byte) {
	defer func() { _ = conn.Close() }()
	buffer := make([]byte, 16<<10)
	used := 0
	tunneled := false
	for {
		if index := bytes.Index(buffer[:used], []byte("\r\n\r\n")); index >= 0 {
			head := buffer[:index]
			rest := copy(buffer, buffer[index+4:used])
			used = rest
			// The proxy opens every upstream leg with CONNECT (it dials the
			// in-rot http inbound, not the origin directly); answer the tunnel
			// handshake first, then speak plain HTTP inside it.
			if !tunneled && bytes.HasPrefix(head, []byte("CONNECT ")) {
				tunneled = true
				if _, err := conn.Write(benchTunnelEstablished); err != nil {
					return
				}
				continue
			}
			if _, err := conn.Write(response); err != nil {
				return
			}
			continue
		}
		if used == len(buffer) {
			return
		}
		read, err := conn.Read(buffer[used:])
		if err != nil {
			return
		}
		used += read
	}
}

// benchClient is a zero-allocation HTTP/1.1 response reader: the proxy path
// and the direct path are measured with the same client, so the delta is the
// proxy's own cost.
type benchClient struct {
	conn net.Conn
	br   *bufio.Reader
}

// benchDialer bounds every client dial: a stalled SYN (accept queue pressure
// under a saturating run) must fail the benchmark in ten seconds, not wait out
// the kernel's retransmission ladder.
var benchDialer = net.Dialer{Timeout: 10 * time.Second}

func newBenchClient(b *testing.B, addr string) *benchClient {
	b.Helper()
	conn, err := benchDialer.Dial("tcp", addr)
	if err != nil {
		b.Fatalf("client dial: %v", err)
	}
	if err := conn.SetDeadline(time.Now().Add(120 * time.Second)); err != nil {
		b.Fatalf("client deadline: %v", err)
	}
	b.Cleanup(func() { _ = conn.Close() })
	return &benchClient{conn: conn, br: bufio.NewReaderSize(conn, 16<<10)}
}

func (c *benchClient) roundTrip(request []byte, scratch []byte) error {
	if _, err := c.conn.Write(request); err != nil {
		return err
	}
	return readResponseHead(c.br, scratch)
}

// readResponseHead consumes one response without allocating: header lines are
// read from the bufio buffer, Content-Length is parsed digit by digit, and the
// body is discarded into scratch. Any status other than 200 is reported as an
// error with the body prefix: a benchmark that silently measures error pages
// would report a healthy p99 for failed requests.
func readResponseHead(br *bufio.Reader, scratch []byte) error {
	status := 0
	length := 0
	for {
		line, err := br.ReadSlice('\n')
		if err != nil {
			return err
		}
		if len(line) == 2 && line[0] == '\r' {
			break
		}
		if status == 0 && hasPrefixFold(line, "http/") {
			status = parseStatus(line)
		}
		if hasPrefixFold(line, "content-length:") {
			length = parseDecimal(line[len("content-length:"):])
		}
	}
	if length > len(scratch) {
		return fmt.Errorf("status %d: response body %d exceeds scratch %d", status, length, len(scratch))
	}
	if _, err := io.ReadFull(br, scratch[:length]); err != nil {
		return err
	}
	if status != http.StatusOK {
		body := scratch[:length]
		if len(body) > 64 {
			body = body[:64]
		}
		return fmt.Errorf("status %d body %q", status, body)
	}
	return nil
}

// parseStatus reads the three-digit status code from a status line.
func parseStatus(line []byte) int {
	space := bytes.IndexByte(line, ' ')
	if space < 0 || len(line) < space+4 {
		return 0
	}
	return parseDecimal(line[space+1 : space+4])
}

func hasPrefixFold(line []byte, prefix string) bool {
	if len(line) < len(prefix) {
		return false
	}
	for i := range len(prefix) {
		got := line[i]
		want := prefix[i]
		if got >= 'A' && got <= 'Z' {
			got += 'a' - 'A'
		}
		if got != want {
			return false
		}
	}
	return true
}

func parseDecimal(field []byte) int {
	value := 0
	for _, digit := range field {
		if digit == ' ' || digit == '\t' {
			continue
		}
		if digit < '0' || digit > '9' {
			return value
		}
		value = value*10 + int(digit-'0')
	}
	return value
}

// benchGoroutineCheck registers a teardown assertion: once every harness
// cleanup has run, the process must be back at its pre-benchmark goroutine
// count (§14.1: constant per connection, 0 leaked). Cleanups run LIFO, so a
// benchmark that calls this first runs the check last. Set
// ASSAY_BENCH_GOROUTINE_PROFILE to a path to dump live stacks on failure.
func benchGoroutineCheck(b *testing.B) {
	b.Helper()
	baseline := runtime.NumGoroutine()
	b.Cleanup(func() {
		deadline := time.Now().Add(10 * time.Second)
		for {
			if runtime.NumGoroutine() <= baseline {
				return
			}
			if time.Now().After(deadline) {
				if path := os.Getenv("ASSAY_BENCH_GOROUTINE_PROFILE"); path != "" {
					dumpGoroutineProfile(path)
				}
				b.Errorf("goroutine leak after teardown: baseline %d, now %d", baseline, runtime.NumGoroutine())
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
	})
}

func dumpGoroutineProfile(path string) {
	file, err := os.Create(path)
	if err != nil {
		return
	}
	defer func() { _ = file.Close() }()
	_ = pprof.Lookup("goroutine").WriteTo(file, 1)
}

func reportPercentiles(b *testing.B, samples []time.Duration, _ int) {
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
	b.ReportMetric(float64(len(samples))/b.Elapsed().Seconds(), "req/s")
}

var benchRequest = []byte("GET http://origin.bench/bench HTTP/1.1\r\nHost: origin.bench\r\n\r\n")

// benchTunnelRequest is the exact CONNECT handshake the proxy performs on
// every upstream leg. The direct-tunnel baseline repeats it without the proxy
// so the comparison isolates the rotation layer, not the upstream shape.
var benchTunnelRequest = []byte("CONNECT origin.bench:80 HTTP/1.1\r\nHost: origin.bench\r\nProxy-Authorization: Basic " +
	base64.StdEncoding.EncodeToString([]byte("bench:bench")) + "\r\n\r\n")

// BenchmarkDirectHTTP is the keep-alive floor: one client connection to the
// origin, one request per iteration, no proxy, no per-request dial.
func BenchmarkDirectHTTP(b *testing.B) {
	benchGoroutineCheck(b)
	originAddr := startBenchOrigin(b, 2)
	client := newBenchClient(b, originAddr)
	scratch := make([]byte, 4<<10)
	samples := make([]time.Duration, 0, 1<<14)
	b.ReportAllocs()
	for b.Loop() {
		started := time.Now()
		if err := client.roundTrip(benchRequest, scratch); err != nil {
			b.Fatalf("round trip: %v", err)
		}
		samples = append(samples, time.Since(started))
	}
	reportPercentiles(b, samples, 2)
}

// BenchmarkDirectTunnelHTTP is the §14.1 comparison baseline: the client
// performs the same per-request work as the proxy path (fresh TCP connection,
// CONNECT handshake, plain request, response, close) with no rotation layer.
func BenchmarkDirectTunnelHTTP(b *testing.B) {
	for _, size := range []struct {
		name string
		body int
	}{{"2B", 2}, {"64KiB", 64 << 10}} {
		b.Run(size.name, func(b *testing.B) {
			benchGoroutineCheck(b)
			originAddr := startBenchOrigin(b, size.body)
			scratch := make([]byte, max(size.body, 4<<10))
			samples := make([]time.Duration, 0, 1<<13)
			b.SetBytes(int64(size.body))
			b.ReportAllocs()
			for b.Loop() {
				started := time.Now()
				client, err := benchDialer.Dial("tcp", originAddr)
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

// startBenchProxy wires a real rotation server against the bench origin on an
// ephemeral listener and returns its address plus the engine.
func startBenchProxy(b *testing.B, slots int, originAddr string) string {
	b.Helper()
	engine := benchEngine(b, slots, 4)
	cfg := testProxyConfig()
	cfg.Slots = slots
	cfg.MaxConns = slots * 4
	cfg.IdleTimeout = config.Duration{Duration: 60 * time.Second}
	cfg.HandshakeTimeout = config.Duration{Duration: 30 * time.Second}
	var listenConfig net.ListenConfig
	listener, err := listenConfig.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatalf("proxy listen: %v", err)
	}
	server := NewServer(engine, cfg, nil, ServerOptions{
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var dialer net.Dialer
			return dialer.DialContext(ctx, network, originAddr)
		},
		LogOut: io.Discard,
	})
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = server.Serve(ctx, ctx, listener)
	}()
	b.Cleanup(func() {
		cancel()
		_ = listener.Close()
		<-served
		drainCtx, drainCancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer drainCancel()
		_ = server.Drain(drainCtx)
	})
	return listener.Addr().String()
}

// BenchmarkHTTPProxy measures one established client session: the slot is
// acquired once, and every iteration is one plain-HTTP request. Because the
// proxy deliberately reuses no http.Transport (§14.4), each request opens a
// fresh origin connection; that per-request tunnel cost is part of the result
// and is exactly what the design accepts.
func BenchmarkHTTPProxy(b *testing.B) {
	for _, size := range []struct {
		name string
		body int
	}{{"2B", 2}, {"64KiB", 64 << 10}} {
		b.Run(size.name, func(b *testing.B) {
			benchGoroutineCheck(b)
			originAddr := startBenchOrigin(b, size.body)
			proxyAddr := startBenchProxy(b, 1, originAddr)
			client := newBenchClient(b, proxyAddr)
			scratch := make([]byte, max(size.body, 4<<10))
			samples := make([]time.Duration, 0, 1<<13)
			b.SetBytes(int64(size.body))
			b.ReportAllocs()
			for b.Loop() {
				started := time.Now()
				if err := client.roundTrip(benchRequest, scratch); err != nil {
					b.Fatalf("round trip: %v", err)
				}
				samples = append(samples, time.Since(started))
			}
			reportPercentiles(b, samples, size.body)
		})
	}
}

// BenchmarkHTTPProxyNewSession measures the separate §14.1 target: a complete
// new client session (TCP connect, slot acquire, request, response, close).
func BenchmarkHTTPProxyNewSession(b *testing.B) {
	benchGoroutineCheck(b)
	const bodySize = 2
	originAddr := startBenchOrigin(b, bodySize)
	proxyAddr := startBenchProxy(b, 4, originAddr)
	scratch := make([]byte, 4<<10)
	samples := make([]time.Duration, 0, 1<<12)
	b.ReportAllocs()
	for b.Loop() {
		started := time.Now()
		conn, dialErr := benchDialer.Dial("tcp", proxyAddr)
		if dialErr != nil {
			b.Fatalf("client dial: %v", dialErr)
		}
		if deadlineErr := conn.SetDeadline(time.Now().Add(60 * time.Second)); deadlineErr != nil {
			b.Fatalf("client deadline: %v", deadlineErr)
		}
		client := &benchClient{conn: conn, br: bufio.NewReaderSize(conn, 16<<10)}
		if err := client.roundTrip(benchRequest, scratch); err != nil {
			_ = conn.Close()
			b.Fatalf("round trip: %v", err)
		}
		samples = append(samples, time.Since(started))
		if err := conn.Close(); err != nil {
			b.Fatalf("client close: %v", err)
		}
	}
	reportPercentiles(b, samples, bodySize)
}
