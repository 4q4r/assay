//go:build e2e

package rotate

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"assay/internal/model"
	"assay/internal/pool"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestMixedListenerWorkloadE2E closes the two end-to-end cases the
// verification contract lost with an earlier task's deleted file (ledger
// R48): hits cycled across the pinned slots through the mixed listener, and
// UDP passed through a SOCKS5 UDP ASSOCIATE whose reply carries the origin's
// address. It boots the reduced configuration on the pinned core exactly like
// the other fixture tests, keeps every hop on loopback, and doubles as the
// pprof workload for the Task 7 profiling pass.
func TestMixedListenerWorkloadE2E(t *testing.T) {
	runModesWorkload(t, ModePerHit, 0)
}

// TestModesWorkloadE2E drives the same workload in every rotation mode, one
// subtest per mode (plan Task 7): per-hit keeps the strict rotation-order
// assertions, common and per-ip assert the mode's own shape — one shared exit
// in common, one sticky client exit in per-ip — without the rotation-order
// contract. The rounds knob (ASSAY_ROTATE_WORKLOAD_ROUNDS) keeps working in
// every mode.
func TestModesWorkloadE2E(t *testing.T) {
	for _, mode := range []Mode{ModePerHit, ModeCommon, ModePerIP} {
		t.Run(string(mode), func(t *testing.T) {
			// per-ip identifies the client by its source address; the other
			// modes need no identity, so the workload dials unbound.
			source := byte(0)
			if mode == ModePerIP {
				source = 2
			}
			runModesWorkload(t, mode, source)
		})
	}
}

// runModesWorkload boots the two-slot fixture and drives the workload in the
// given mode. source != 0 binds every client connection to 127.0.0.source
// (the per-ip client identity); 0 dials without an explicit source.
func runModesWorkload(t *testing.T, mode Mode, source byte) {
	t.Helper()
	if source != 0 && runtime.GOOS != "linux" {
		t.Skip("client source addresses need Linux loopback semantics")
	}
	fixture := e2eNewFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 55*time.Second)
	defer cancel()

	var logs safeLog
	engine, err := New(EngineConfig{
		Slots:            2,
		Mode:             mode,
		BalancerPrefix:   "rot_",
		Selector:         pool.Selector{Service: pool.ServiceAll},
		SecretFile:       fixture.secretPath,
		FirstByteTimeout: 2 * time.Second,
		RepinInterval:    10 * time.Second,
	}, EngineDeps{Core: HotapplyCore{Client: fixture.client}, Clock: realClock{}, LogOut: &logs})
	require.NoError(t, err)
	engine.Update(&model.Selection{Nodes: []model.SelectedNode{
		{Tag: "pool-test-01", Key: "workload-a", RTTMs: 10},
		{Tag: "pool-test-02", Key: "workload-b", RTTMs: 20},
	}}, nil, []string{"pool-test-01", "pool-test-02"})
	require.NoErrorf(t, engine.ReapplyPins(ctx), "core log:\n%s", fixture.stderr.tail())

	srv := NewServer(engine, ServerOptions{LogOut: &logs, Dial: func(dialCtx context.Context, _, address string) (net.Conn, error) {
		// Only the proxy's own HTTP/CONNECT upstream is re-pointed at the
		// fixture's slot inbound; every other dial — the UDP association's
		// control connection to in-rot-udp — must reach its own address.
		if address != net.JoinHostPort("127.0.0.1", strconv.Itoa(InternalHTTPPort)) {
			return (&net.Dialer{}).DialContext(dialCtx, "tcp", address)
		}
		return (&net.Dialer{}).DialContext(dialCtx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(fixture.rotPort)))
	}})
	// The association relay must reach the core's in-rot-udp SOCKS inbound on
	// the fixture's reserved port, not the compiled-in default.
	srv.internalUDPPort = fixture.udpPort
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srvDone := make(chan error, 1)
	serveCtx, serveCancel := context.WithCancel(context.Background())
	go func() { srvDone <- srv.Serve(serveCtx, serveCtx, ln) }()
	t.Cleanup(func() {
		serveCancel()
		_ = ln.Close()
		if err := <-srvDone; err != nil {
			t.Errorf("serve: %v", err)
		}
	})

	// The hit phases run once by default. workloadRounds is the profiling
	// repetition knob: setting ASSAY_ROTATE_WORKLOAD_ROUNDS=N (an integer in
	// 1..100) repeats the plain-HTTP and CONNECT phases N times so a profiling
	// run collects seconds-scale CPU and heap samples. The default e2e run —
	// and CI, which never passes -tags e2e — never sets it.
	rounds := workloadRounds(t)

	// Phase 1: plain-HTTP hits through the mixed listener. Every fresh
	// connection is one hit. In per-hit mode consecutive hits must walk the
	// pinned exit set in rotation order; in common and per-ip the single
	// client (or the shared exit) keeps one exit for every hit.
	const httpHits = 200
	// Phase 2: CONNECT hits tunnel through the same pinned exits. The tunnel
	// payload is a plain GET the fixture exit's upstream answers, so the
	// response's X-Exit names the slot's exit.
	const connectHits = 200
	proxyURL := &url.URL{Scheme: "http", Host: ln.Addr().String()}
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(proxyURL),
			DisableKeepAlives: true,
			DialContext:       sourceDialContext(source),
		},
		Timeout: 10 * time.Second,
	}
	t.Cleanup(client.CloseIdleConnections)
	totalHits := 0
	for round := range rounds {
		httpExits := make([]string, 0, httpHits)
		for i := range httpHits {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://example.test/exit", nil)
			require.NoError(t, err)
			resp, err := client.Do(req)
			if err != nil {
				// The core log is a 64 KiB copy; format it only on the failure path.
				require.NoErrorf(t, err, "plain hit %d (round %d) failed; core log:\n%s", i, round, fixture.stderr.tail())
			}
			body, readErr := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			require.NoError(t, readErr)
			if resp.StatusCode != http.StatusOK {
				require.Failf(t, "unexpected status", "plain hit %d (round %d): status %d body %q; core log:\n%s",
					i, round, resp.StatusCode, body, fixture.stderr.tail())
			}
			httpExits = append(httpExits, resp.Header.Get("X-Exit"))
		}
		assertWorkloadExits(t, mode, httpExits, "plain_http", fixture.stderr.tail())

		connectExits := make([]string, 0, connectHits)
		for i := range connectHits {
			connectExits = append(connectExits, connectWorkloadHit(ctx, t, ln.Addr().String(), i, fixture, source))
		}
		assertWorkloadExits(t, mode, connectExits, "connect", fixture.stderr.tail())
		totalHits += httpHits + connectHits
	}

	// Phase 3: one SOCKS5 UDP ASSOCIATE round trip. The slot balancers are
	// re-pointed at the fixture's SOCKS UDP exits (the hit phases are
	// complete, so the overrides are free to move).
	require.NoErrorf(t, fixture.client.OverrideBalancerTarget(ctx, "rot_0", "pool-udp-01"), "core log:\n%s", fixture.stderr.tail())
	require.NoErrorf(t, fixture.client.OverrideBalancerTarget(ctx, "rot_1", "pool-udp-02"), "core log:\n%s", fixture.stderr.tail())

	payload, replySource := udpAssociateWorkloadRoundTrip(ctx, t, ln.Addr().String(), fixture, source)
	assert.Equal(t, fixture.echoAddr.String(), replySource.String(),
		"the reply must carry the origin's (echo's) address")
	assert.Contains(t, string(payload), "echo=ping-workload",
		"the echo must return the original payload")
	exitPayload := string(payload)
	if mode == ModePerHit {
		// The cursor hands the association any pinned slot; the datagram
		// leaves through one of the two pinned UDP exits.
		assert.True(t,
			strings.Contains(exitPayload, "exit=127.0.0.2") || strings.Contains(exitPayload, "exit=127.0.0.3"),
			"the datagram must leave through one of the pinned UDP exits; payload %q", exitPayload)
	} else {
		// Common and per-ip own slot 0: the association's datagram leaves
		// through udp-exit-01 bound to 127.0.0.2.
		assert.Contains(t, exitPayload, "exit=127.0.0.2",
			"the datagram must leave through slot 0's UDP exit; payload %q", exitPayload)
	}

	counters := engine.Counters()
	assert.GreaterOrEqual(t, counters.Hits, uint64(totalHits),
		"every hit must be counted")
	assert.EqualValues(t, 0, counters.Retries, "a healthy workload must not retry")
	assert.EqualValues(t, 0, counters.HitsFailed, "a healthy workload must not fail hits")
	assert.EqualValues(t, 1, counters.UDPAssociations, "exactly one association")
}

// sourceDialContext returns a DialContext that binds client connections to
// 127.0.0.source when source != 0, and the default dialer otherwise.
func sourceDialContext(source byte) func(ctx context.Context, network, address string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		var d net.Dialer
		if source != 0 {
			d.LocalAddr = &net.TCPAddr{IP: net.IPv4(127, 0, 0, source)}
		}
		return d.DialContext(ctx, network, address)
	}
}

// assertWorkloadExits checks one phase's exit sequence. per-hit keeps the
// strict rotation-order assertion; common and per-ip assert the mode's
// stability instead: every hit of the single client (or shared exit) lands on
// the same exit.
func assertWorkloadExits(t *testing.T, mode Mode, exits []string, phase, coreLog string) {
	t.Helper()
	if mode == ModePerHit {
		assertRotationOrder(t, exits, phase, coreLog)
		return
	}
	unique := make(map[string]struct{}, 2)
	for i, exit := range exits {
		require.NotEmptyf(t, exit, "%s hit %d carried no exit; core log:\n%s", phase, i, coreLog)
		unique[exit] = struct{}{}
	}
	require.Lenf(t, unique, 1, "%s hits must keep one exit in %s mode, got %v; core log:\n%s",
		phase, mode, unique, coreLog)
}

// workloadRounds reads the profiling repetition knob documented at the call
// site: one round unless ASSAY_ROTATE_WORKLOAD_ROUNDS says otherwise.
func workloadRounds(t *testing.T) int {
	t.Helper()
	raw := os.Getenv("ASSAY_ROTATE_WORKLOAD_ROUNDS")
	if raw == "" {
		return 1
	}
	rounds, err := strconv.Atoi(raw)
	if err != nil || rounds < 1 || rounds > 100 {
		t.Fatalf("ASSAY_ROTATE_WORKLOAD_ROUNDS must be an integer in 1..100, got %q", raw)
	}
	return rounds
}

// assertRotationOrder checks that every hit landed on the pinned exit set and
// that consecutive hits alternated between the two exits in rotation order
// (slot 0 first: the ring starts at the first pinned slot). Strict
// alternation requires a healthy pinned core: a single zero-byte close or
// first-byte timeout makes the hit retry on the next slot by design, which
// re-orders the sequence — so this assertion is only valid while the
// workload's counters stay clean, which the caller asserts alongside it
// (Retries == 0 and HitsFailed == 0).
func assertRotationOrder(t *testing.T, exits []string, phase, coreLog string) {
	t.Helper()
	for i, exit := range exits {
		want := "exit-01"
		if i%2 == 1 {
			want = "exit-02"
		}
		require.Equalf(t, want, exit, "%s hit %d landed on %q, rotation order violated; core log:\n%s", phase, i, exit, coreLog)
	}
}

// connectWorkloadHit drives one client CONNECT through the mixed listener and
// returns the X-Exit the tunneled response carries. source != 0 binds the
// client connection to 127.0.0.source. The fixture's core log is a 64 KiB
// copy, so it is formatted only on failure paths.
func connectWorkloadHit(ctx context.Context, t *testing.T, addr string, index int, fixture *e2eFixture, source byte) string {
	t.Helper()
	var d net.Dialer
	if source != 0 {
		d.LocalAddr = &net.TCPAddr{IP: net.IPv4(127, 0, 0, source)}
	}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		require.Failf(t, "connect dial failed", "connect hit %d; core log:\n%s", index, fixture.stderr.tail())
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	_, err = io.WriteString(conn, "CONNECT example.test:80 HTTP/1.1\r\nHost: example.test:80\r\n\r\n")
	if err != nil {
		require.Failf(t, "connect write failed", "connect hit %d: %v", index, err)
	}
	br := bufio.NewReader(conn)
	tunnelResp, err := http.ReadResponse(br, nil)
	if err != nil {
		require.Failf(t, "connect reply read failed", "connect hit %d: %v; core log:\n%s", index, err, fixture.stderr.tail())
	}
	_ = tunnelResp.Body.Close()
	if tunnelResp.StatusCode != http.StatusOK {
		require.Failf(t, "connect tunnel refused", "connect hit %d: %d; core log:\n%s",
			index, tunnelResp.StatusCode, fixture.stderr.tail())
	}

	_, err = io.WriteString(conn, "GET /exit HTTP/1.1\r\nHost: example.test\r\n\r\n")
	if err != nil {
		require.Failf(t, "tunnel write failed", "connect hit %d: %v", index, err)
	}
	innerResp, err := http.ReadResponse(br, nil)
	if err != nil {
		require.Failf(t, "tunnel response read failed", "connect hit %d: %v; core log:\n%s", index, err, fixture.stderr.tail())
	}
	body, readErr := io.ReadAll(innerResp.Body)
	_ = innerResp.Body.Close()
	if readErr != nil {
		require.Failf(t, "tunnel body read failed", "connect hit %d: %v", index, readErr)
	}
	if innerResp.StatusCode != http.StatusOK {
		require.Failf(t, "unexpected tunneled status", "connect hit %d: status %d body %q; core log:\n%s",
			index, innerResp.StatusCode, body, fixture.stderr.tail())
	}
	return innerResp.Header.Get("X-Exit")
}

// udpAssociateWorkloadRoundTrip opens one SOCKS5 UDP ASSOCIATE through the
// mixed listener, sends one datagram to the shared echo and returns the reply
// payload with its source address. source != 0 binds the control connection
// and the client's UDP socket to 127.0.0.source (the per-ip client identity
// whose datagrams the association accepts).
func udpAssociateWorkloadRoundTrip(ctx context.Context, t *testing.T, addr string, fixture *e2eFixture, source byte) ([]byte, *net.UDPAddr) {
	t.Helper()
	if source != 0 && runtime.GOOS != "linux" {
		t.Skip("client source addresses need Linux loopback semantics")
	}
	var d net.Dialer
	if source != 0 {
		d.LocalAddr = &net.TCPAddr{IP: net.IPv4(127, 0, 0, source)}
	}
	control, err := d.DialContext(ctx, "tcp", addr)
	require.NoErrorf(t, err, "associate dial failed; core log:\n%s", fixture.stderr.tail())
	defer func() { _ = control.Close() }()
	_ = control.SetDeadline(time.Now().Add(10 * time.Second))

	_, err = control.Write([]byte{0x05, 0x01, 0x00})
	require.NoError(t, err)
	method := make([]byte, 2)
	_, err = io.ReadFull(control, method)
	require.NoError(t, err)
	require.Equal(t, []byte{0x05, 0x00}, method, "the listener must accept no-auth")

	_, err = control.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	require.NoError(t, err)
	reply := make([]byte, 4)
	_, err = io.ReadFull(control, reply)
	require.NoErrorf(t, err, "associate reply read failed; core log:\n%s", fixture.stderr.tail())
	require.Equal(t, byte(0x05), reply[0])
	require.Equal(t, byte(0x00), reply[1], "associate reply code")
	require.Equal(t, byte(0x01), reply[3], "the bind address must be IPv4")
	addrBuf := make([]byte, 4)
	_, err = io.ReadFull(control, addrBuf)
	require.NoError(t, err)
	portBuf := make([]byte, 2)
	_, err = io.ReadFull(control, portBuf)
	require.NoError(t, err)
	relayAddr := &net.UDPAddr{
		IP:   net.IPv4(addrBuf[0], addrBuf[1], addrBuf[2], addrBuf[3]),
		Port: int(binary.BigEndian.Uint16(portBuf)),
	}

	var clientUDP *net.UDPConn
	if source != 0 {
		clientUDP, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, source), Port: 0})
		require.NoError(t, err)
		t.Cleanup(func() { _ = clientUDP.Close() })
	} else {
		clientUDP = mustUDPListener(t)
	}
	frame := encodeSOCKS5UDPDatagram(fixture.echoAddr, []byte("ping-workload"))
	_, err = clientUDP.WriteToUDP(frame, relayAddr)
	require.NoError(t, err)
	_ = clientUDP.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 4096)
	n, _, err := clientUDP.ReadFromUDP(buf)
	require.NoErrorf(t, err, "no UDP reply; core log:\n%s", fixture.stderr.tail())
	payload, replySource, frag, ok := decodeSOCKS5UDPDatagram(ctx, buf[:n])
	require.True(t, ok, "reply datagram not decodable")
	require.EqualValues(t, 0, frag, "reply must not be fragmented")
	require.NotNil(t, replySource)
	return payload, replySource
}
