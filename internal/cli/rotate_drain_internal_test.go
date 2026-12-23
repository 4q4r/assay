package cli

// Shutdown-drain and readiness-snapshot pins.
//
// The supervisor is started hermetically: the core is a fake gate/CoreAPI pair,
// the client listener binds 127.0.0.1:0 and the internal CONNECT proxy is a
// loopback fake the test owns, so no production port (18500-18999) and no unit
// file is touched.

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"assay/internal/config"
	"assay/internal/model"
	"assay/internal/rotate"
	"assay/internal/store"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func startInternalUpstreamOnPort(t *testing.T, port int, onTunnel func(net.Conn, *bufio.Reader)) *net.TCPListener {
	t.Helper()
	raw, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Skipf("cannot bind fixed rotation internal port %d on this host: %v", port, err)
	}
	listener := raw.(*net.TCPListener)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				br := bufio.NewReader(conn)
				if !readTestHead(br) {
					return
				}
				if _, writeErr := io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n"); writeErr != nil {
					return
				}
				onTunnel(conn, br)
			}()
		}
	}()
	return listener
}

// readTestHead consumes one HTTP head and reports whether it was complete.
func readTestHead(br *bufio.Reader) bool {
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return false
		}
		if line == "\r\n" || line == "\n" {
			return true
		}
	}
}

// connectRotationProxy dials the rotation listener and performs the CONNECT
// handshake, retrying while the readiness snapshot is still not-ready. It
// returns the open tunnel and a reader positioned after the 200 head.
func connectRotationProxy(t *testing.T, addr string) (net.Conn, *bufio.Reader) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(context.Background(), "tcp", addr)
		if err != nil {
			time.Sleep(20 * time.Millisecond)
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, writeErr := io.WriteString(conn,
			"CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n"); writeErr != nil {
			_ = conn.Close()
			continue
		}
		br := bufio.NewReader(conn)
		line, readErr := br.ReadString('\n')
		if readErr == nil && strings.Contains(line, " 200 ") {
			if !readTestHead(br) {
				_ = conn.Close()
				continue
			}
			_ = conn.SetDeadline(time.Time{})
			return conn, br
		}
		_ = conn.Close()
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the rotation proxy never answered the CONNECT handshake")
	return nil, nil
}

// startRotationTestSupervisor builds a supervisor over one ready pool node the
// caller can acquire a slot from. The internal CONNECT proxy is the supplied
// fake.
func startRotationTestSupervisor(t *testing.T, gate rotationCoreGate, internalPort int) (*rotationSupervisor, *syncWriter) {
	t.Helper()
	cfg := rotateTestConfig(t)
	seedVerifiedRotationFixture(t, cfg, []model.SelectedNode{{
		Tag: "pool-de-01", Key: "key-de-01", Country: "de", RTTMs: 20,
	}}, map[string]*model.GeoRecord{
		"key-de-01": {Scheme: "vless", Host: "de.example", Port: 443, Alive: true},
	}, []string{"pool-de-01"})
	out := &syncWriter{}
	sup, err := newRotationSupervisor(cfg, rotationSupervisorDeps{
		core: &fakeRotationCore{tags: []string{"pool-de-01"}},
		gate: gate,
	}, out)
	require.NoError(t, err)
	t.Cleanup(sup.Stop)
	// Rewrite internal upstream dial to the ephemeral fake upstream so tests do
	// not depend on the fixed 10812 port (which may be occupied on the host).
	if internalPort > 0 && internalPort != rotate.InternalHTTPPort {
		origDial := sup.serverDialForTest()
		sup.setServerDialForTest(func(ctx context.Context, network, address string) (net.Conn, error) {
			if address == net.JoinHostPort("127.0.0.1", strconv.Itoa(rotate.InternalHTTPPort)) {
				address = net.JoinHostPort("127.0.0.1", strconv.Itoa(internalPort))
			}
			return origDial(ctx, network, address)
		})
	}
	return sup, out
}

func seedVerifiedRotationFixture(t *testing.T, cfg *config.Config, nodes []model.SelectedNode, geoByKey map[string]*model.GeoRecord, liveTags []string) {
	t.Helper()
	p := newPaths(cfg)
	livePath := ownLivePath(p)
	require.NoError(t, os.MkdirAll(filepath.Dir(livePath), 0o750))
	liveRaw := []byte(`{"outbounds":[],"routing":{"rules":[]}}`)
	require.NoError(t, os.WriteFile(livePath, liveRaw, 0o600))
	sel := model.Selection{Nodes: nodes}
	require.NoError(t, store.WriteLiveProvenance(ownLiveProvenancePath(p), &model.LiveProvenance{
		Schema:     model.LiveProvenanceSchema,
		LiveSHA256: store.LiveProvenanceDigest(liveRaw),
		Source:     model.LiveProvenanceSourceActivation,
		WrittenAt:  time.Now().UTC(),
		Selection:  sel,
	}))
	storeNodes := make([]*model.Node, 0, len(nodes))
	geoRecs := make([]*model.GeoRecord, 0, len(nodes))
	for _, n := range nodes {
		storeNodes = append(storeNodes, &model.Node{Scheme: "vless", Host: n.Key + ".example", Port: 443, Key: n.Key})
		if rec := geoByKey[n.Key]; rec != nil {
			r := *rec
			if r.Scheme == "" {
				r.Scheme = "vless"
				r.Host = n.Key + ".example"
				r.Port = 443
			}
			geoRecs = append(geoRecs, &r)
		}
	}
	require.NoError(t, store.WriteNodes(p.nodes, storeNodes))
	require.NoError(t, store.WriteGeo(p.geoBase, geoRecs))
	_ = liveTags
}

// waitRotationReady waits until the supervisor's readiness poller publishes a
// healthy snapshot. startReadinessPoll publishes it asynchronously after
// newRotationSupervisor returns, and the listener answers 503 until it lands,
// so a one-shot dial can be refused before any session registers (CI run
// 49643842546, TestWatchStopAbortsWedgedSessionAtBound). The wait only reads
// the published snapshot: a broken poller times out here loudly instead of
// letting the dial race it.
func waitRotationReady(t *testing.T, sup *rotationSupervisor) {
	t.Helper()
	require.Eventually(t, func() bool {
		return sup.listener.ready.Load()
	}, 5*time.Second, 5*time.Millisecond,
		"the readiness poller must publish a healthy snapshot before the test dials")
}

// TestWatchStopDrainsInFlightSession pins the stop drain: Stop must stop
// accepting, then WAIT for the sessions already accepted, and the session ctx
// must stay alive through that wait so an in-flight request still completes.
// The pre-fix code cancelled the shared session context first and returned as
// soon as the ACCEPT loop ended, so it returned with the handler still blocked.
func TestWatchStopDrainsInFlightSession(t *testing.T) {
	requestSeen := make(chan struct{})
	release := make(chan struct{})
	releaseSession := sync.OnceFunc(func() { close(release) })
	defer releaseSession()

	upstream := startInternalUpstreamOnPort(t, 0, func(conn net.Conn, br *bufio.Reader) {
		if !readTestHead(br) {
			return
		}
		close(requestSeen)
		<-release
		_, _ = io.WriteString(conn,
			"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
	})
	internalPort := upstream.Addr().(*net.TCPAddr).Port

	gate := &fakeRotationGate{}
	gate.healthy.Store(true)
	sup, _ := startRotationTestSupervisor(t, gate, internalPort)
	waitRotationReady(t, sup)

	client, clientBR := connectRotationProxy(t, sup.listener.Addr().String())
	defer func() { _ = client.Close() }()
	_, err := io.WriteString(client,
		"GET / HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n")
	require.NoError(t, err)
	select {
	case <-requestSeen:
	case <-time.After(5 * time.Second):
		t.Fatal("the client request never reached the internal tunnel")
	}

	stopDone := make(chan struct{})
	go func() {
		sup.Stop()
		close(stopDone)
	}()

	select {
	case <-stopDone:
		t.Fatal("Stop returned while a client session was still in flight: " +
			"the drain must wait for accepted sessions, not only the accept loop")
	case <-time.After(300 * time.Millisecond):
	}

	releaseSession()
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err := http.ReadResponse(clientBR, &http.Request{Method: http.MethodGet})
	require.NoError(t, err, "the in-flight session must survive the beginning of Stop")
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "hello", string(body), "the in-flight response still reaches the client")

	select {
	case <-stopDone:
	case <-time.After(5*time.Second + time.Second):
		t.Fatal("Stop never returned after the drained session finished")
	}
}

// slowRotationGate is the readiness double: every health pull takes delay.
type slowRotationGate struct {
	delay time.Duration
	calls atomic.Int64
	gen   atomic.Uint64
	ch    chan uint64
	once  sync.Once
}

func (g *slowRotationGate) Healthy(ctx context.Context) error {
	g.calls.Add(1)
	timer := time.NewTimer(g.delay)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
	}
	return errors.New("core: not ready")
}

func (g *slowRotationGate) Generation() uint64 { return g.gen.Load() }
func (g *slowRotationGate) GenerationChanges() <-chan uint64 {
	g.once.Do(func() {
		if g.ch == nil {
			g.ch = make(chan uint64, 1)
		}
	})
	return g.ch
}

// TestWatchReadinessAcceptsAreNotSerializedBehindHealth pins the readiness
// snapshot: Accept answers from a cached snapshot, so one slow health round trip can
// never hold every connection in the backlog. Two clients dial concurrently
// against a 750 ms gate; both refusals must arrive without waiting for it.
func TestWatchReadinessAcceptsAreNotSerializedBehindHealth(t *testing.T) {
	upstream := startInternalUpstreamOnPort(t, 0, func(net.Conn, *bufio.Reader) {})
	gate := &slowRotationGate{delay: 750 * time.Millisecond}
	sup, _ := startRotationTestSupervisor(t, gate, upstream.Addr().(*net.TCPAddr).Port)
	addr := sup.listener.Addr().String()

	const clients = 2
	latencies := make([]time.Duration, clients)
	var wg sync.WaitGroup
	for index := range clients {
		wg.Go(func() {
			started := time.Now()
			conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(context.Background(), "tcp", addr)
			if err != nil {
				latencies[index] = 5 * time.Second
				return
			}
			defer func() { _ = conn.Close() }()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			if _, writeErr := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: rotation\r\n\r\n"); writeErr != nil {
				latencies[index] = 5 * time.Second
				return
			}
			line, readErr := bufio.NewReader(conn).ReadString('\n')
			if readErr != nil || !strings.Contains(line, "503") {
				latencies[index] = 5 * time.Second
				return
			}
			latencies[index] = time.Since(started)
		})
	}
	wg.Wait()

	for index, latency := range latencies {
		assert.Lessf(t, latency, 400*time.Millisecond,
			"client %d waited %.1f ms behind the health round trip: Accept must answer from the cached snapshot",
			index, float64(latency)/float64(time.Millisecond))
	}
}

// TestWatchStopAbortsWedgedSessionAtBound pins the other stop-drain half: a
// session that never sends a byte is aborted when the stop bound
// expires, Stop still returns, and nothing the supervisor started survives it.
func TestWatchStopAbortsWedgedSessionAtBound(t *testing.T) {
	upstream := startInternalUpstreamOnPort(t, 0, func(net.Conn, *bufio.Reader) {})
	gate := &fakeRotationGate{}
	gate.healthy.Store(true)

	baseline := runtime.NumGoroutine()
	sup, out := startRotationTestSupervisor(t, gate, upstream.Addr().(*net.TCPAddr).Port)
	sup.grace = 200 * time.Millisecond
	waitRotationReady(t, sup)

	client, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(context.Background(), "tcp", sup.listener.Addr().String())
	require.NoError(t, err)
	defer func() { _ = client.Close() }()
	require.Eventually(t, func() bool {
		active, _ := sup.server.Sessions().Counts()
		return active == 1
	}, 5*time.Second, 5*time.Millisecond, "the wedged client must register a session")

	started := time.Now()
	sup.Stop()
	elapsed := time.Since(started)
	t.Logf("drain bound: Stop returned after %.1f ms (bound 200 ms)", float64(elapsed)/float64(time.Millisecond))
	assert.GreaterOrEqual(t, elapsed, 200*time.Millisecond,
		"Stop must wait for the bound before aborting a live session")
	assert.Less(t, elapsed, 2*time.Second, "Stop must not wait past the bound")
	assert.Contains(t, out.String(), "TCP drain timed out after 200ms")
	assert.NotContains(t, out.String(), "engine shutdown timed out")

	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, readErr := client.Read(make([]byte, 1))
	require.Error(t, readErr, "the wedged connection is closed at the bound")

	require.Eventually(t, func() bool {
		active, _ := sup.server.Sessions().Counts()
		return active == 0
	}, 2*time.Second, 5*time.Millisecond, "the aborted session unregisters")

	for _, done := range []struct {
		name string
		ch   chan struct{}
	}{
		{"accept loop", sup.serveDone},
		{"readiness poller", sup.readyDone},
		{"engine", sup.engineDone},
	} {
		select {
		case <-done.ch:
		case <-time.After(time.Second):
			t.Fatalf("the %s goroutine survived Stop", done.name)
		}
	}
	_, dialErr := (&net.Dialer{Timeout: 500 * time.Millisecond}).DialContext(context.Background(), "tcp", sup.listener.Addr().String())
	require.Error(t, dialErr, "the client listener is closed")
	_, statErr := os.Stat(sup.control.SocketPath())
	require.ErrorIs(t, statErr, os.ErrNotExist, "the control socket is unlinked")

	// Goroutine measurement: close the fake upstream, then require the process
	// count to fall back to the pre-supervisor baseline (+1 for scheduling
	// slack). The accept loop, poller, engine, control serve and session
	// goroutines all have to be gone.
	_ = upstream.Close()
	after := runtime.NumGoroutine()
	require.Eventuallyf(t, func() bool {
		after = runtime.NumGoroutine()
		return after <= baseline+1
	}, 3*time.Second, 10*time.Millisecond,
		"goroutines leaked: baseline %d, after Stop %d", baseline, after)
	t.Logf("goroutines: baseline %d, after Stop %d", baseline, after)
}
