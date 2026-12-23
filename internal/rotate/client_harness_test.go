package rotate

import (
	"bufio"
	"context"
	"encoding/base64"
	"io"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// dialFunc is the upstream dial seam the client harness wires into the server.
type dialFunc = func(ctx context.Context, network, address string) (net.Conn, error)

// clientHarness drives the real mixed-port Server over a loopback TCP
// listener with real per-client source addresses. net.Pipe-based harnesses
// cannot express client identity (their addresses are nil), so the
// client-mode proxy tests run on real sockets only (impl-map §3: on Linux,
// any 127.x.y.z address is a valid local source, so one listener serves many
// distinct clients).
type clientHarness struct {
	listener net.Listener
	server   *Server
	engine   *Engine
	core     *fakeCore
	up       *fakeUpstream // set only when the harness owns the fake upstream
	udpExit  *socksExit    // the SOCKS5 UDP-associate upstream every ASSOCIATE dial reaches
	logs     *safeLog
	addr     string
}

// newClientHarness binds the mixed listener on 127.0.0.1:0 over slots slots,
// publishing one node per slot, and dials the TCP upstream through up.
//
//nolint:unparam // the plan's harness signature fixes the slots parameter
func newClientHarness(t *testing.T, mode Mode, slots int, up *fakeUpstream) *clientHarness {
	t.Helper()
	if up == nil {
		up = &fakeUpstream{tcp: true}
	}
	h := newClientHarnessOn(t, mode, slots, slots, up.dial, "127.0.0.1")
	h.up = up
	return h
}

// newClientHarnessOn builds the harness with explicit node and slot counts
// (nodes > slots leaves the spare nodes unpinned) and an explicit TCP
// upstream dial seam, binding the listener on listenIP:0.
func newClientHarnessOn(
	t *testing.T,
	mode Mode,
	slots, nodes int,
	httpDial dialFunc,
	listenIP string,
) *clientHarness {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("client source addresses need Linux loopback semantics")
	}
	core := &fakeCore{}
	engine := testEngineMode(t, core, slots, mode, newFakeClock())
	// Letter tags a..f match the plan's node naming (nodes a..f at RTT
	// order), and the recorded core calls read rot_<i>-><node>.
	names := make([]string, 0, nodes)
	for i := range nodes {
		names = append(names, string(rune('a'+i)))
	}
	engine.Update(sel(names...), nil, live(names...))
	// Update alone pins the slots (Task 1's modeSetup convention); an extra
	// ReapplyPins would re-execute every override and double the recorded
	// core calls the tests count.
	return newClientHarnessEngine(t, engine, core, httpDial, listenIP, nil)
}

// newClientHarnessEngine builds the harness around a caller-built engine:
// the UDP activity tests need their own client_idle and clock, which
// testEngineMode cannot express. A nil udpExit selects the default exit
// double (authenticated, echoing). The server logs to a buffer of its own.
func newClientHarnessEngine(
	t *testing.T,
	engine *Engine,
	core *fakeCore,
	httpDial dialFunc,
	listenIP string,
	udpExit *socksExit,
) *clientHarness {
	t.Helper()
	return newClientHarnessEngineWithLogs(t, engine, core, httpDial, listenIP, udpExit, nil)
}

// newClientHarnessEngineWithLogs is newClientHarnessEngine with the server's
// log buffer chosen by the caller: the journal tests hand in the engine's
// own buffer, so the lines of both land in one journal. A nil logs gets a
// fresh buffer.
func newClientHarnessEngineWithLogs(
	t *testing.T,
	engine *Engine,
	core *fakeCore,
	httpDial dialFunc,
	listenIP string,
	udpExit *socksExit,
	logs *safeLog,
) *clientHarness {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("client source addresses need Linux loopback semantics")
	}
	if logs == nil {
		logs = &safeLog{}
	}
	if udpExit == nil {
		udpExit = newSOCKSExit(t, socksExitOptions{requireAuth: true, echo: true})
	}
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		// The ASSOCIATE upstream dial targets the fixed internal UDP port;
		// route it to the SOCKS5 UDP-associate exit double, everything else
		// to the HTTP upstream.
		if _, port, perr := net.SplitHostPort(address); perr == nil && port == strconv.Itoa(InternalUDPPort) {
			return (&net.Dialer{}).DialContext(ctx, network, udpExit.Addr())
		}
		return httpDial(ctx, network, address)
	}
	server := NewServer(engine, ServerOptions{LogOut: logs, Dial: dial})
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", net.JoinHostPort(listenIP, "0"))
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = server.Serve(ctx, ctx, listener)
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
		drainCtx, drainCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer drainCancel()
		if err := server.Drain(drainCtx); err != nil {
			active, _ := server.Sessions().Counts()
			t.Fatalf("client harness drain: %v (active sessions=%d)", err, active)
		}
	})
	return &clientHarness{
		listener: listener,
		server:   server,
		engine:   engine,
		core:     core,
		udpExit:  udpExit,
		logs:     logs,
		addr:     listener.Addr().String(),
	}
}

// dial connects to the harness listener from source 127.0.0.n.
func (h *clientHarness) dial(t *testing.T, n byte) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := (&net.Dialer{
		LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, n)},
	}).DialContext(t.Context(), "tcp", h.addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	return conn, bufio.NewReader(conn)
}

// upstreamUsers returns the recorded CONNECT Proxy-Authorization users of
// the fake upstream, one per upstream dial, in dial order. Each user names
// the slot the hit used (rot-<i>).
func upstreamUsers(t *testing.T, up *fakeUpstream) []string {
	t.Helper()
	up.mu.Lock()
	defer up.mu.Unlock()
	users := make([]string, 0, len(up.connect))
	for _, c := range up.connect {
		users = append(users, connectUser(c))
	}
	return users
}

// connectUser extracts the basic-auth user of an upstream CONNECT head: the
// Proxy-Authorization field decoded, before the colon.
func connectUser(head *Head) string {
	auth, ok := headFieldValue(head.Fields, "Proxy-Authorization")
	if !ok {
		return ""
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(auth, "Basic "))
	if err != nil {
		return ""
	}
	parts := strings.SplitN(string(decoded), ":", 2)
	return parts[0]
}

// udpFrames reports how many datagram frames the ASSOCIATE exit double has
// relayed upstream.
func (h *clientHarness) udpFrames() int {
	//nolint:dogsled // the exit double's snapshot is a fixed five-value record
	_, _, _, frames, _ := h.udpExit.Snapshot()
	return frames
}

// sendGet writes one absolute-form GET request.
func sendGet(t *testing.T, conn net.Conn, target, host string) {
	t.Helper()
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := io.WriteString(conn, "GET "+target+" HTTP/1.1\r\nHost: "+host+"\r\n\r\n")
	require.NoError(t, err)
}

// failoverUpstream is the upstream double for the client-mode failover
// tests. Every dial is one tunnel over a net.Pipe pair; the CONNECT head's
// Proxy-Authorization user is recorded per attempt. An attempt in dead
// closes before the first response byte; an attempt in blocking holds its
// dial until release is closed, then closes before the first response byte
// too (the client's hit never delivers through it).
type failoverUpstream struct {
	mu       sync.Mutex
	attempts int
	users    []string
	dead     map[int]bool
	blocking map[int]bool
	release  chan struct{}
	started  chan int
}

func newFailoverUpstream(dead, blocking map[int]bool) *failoverUpstream {
	return &failoverUpstream{
		dead:     dead,
		blocking: blocking,
		release:  make(chan struct{}),
		started:  make(chan int, 16),
	}
}

func (f *failoverUpstream) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	f.mu.Lock()
	attempt := f.attempts
	f.attempts++
	f.mu.Unlock()
	f.started <- attempt
	if f.blocking[attempt] {
		select {
		case <-f.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	proxySide, upstreamSide := net.Pipe()
	go f.serve(upstreamSide, attempt)
	return proxySide, nil
}

func (f *failoverUpstream) serve(conn net.Conn, attempt int) {
	defer func() { _ = conn.Close() }()
	br := bufio.NewReader(conn)
	_, head, err := readRawHead(br)
	if err != nil {
		return
	}
	f.mu.Lock()
	f.users = append(f.users, connectUser(head))
	f.mu.Unlock()
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
		return
	}
	if _, _, err := readRawHead(br); err != nil {
		return
	}
	if f.dead[attempt] || f.blocking[attempt] {
		return // close before the first response byte
	}
	_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
}

// Users returns the recorded CONNECT users in dial order.
func (f *failoverUpstream) Users() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.users...)
}

// waitStarted waits until want upstream dials have begun.
func (f *failoverUpstream) waitStarted(t *testing.T, want int) {
	t.Helper()
	for range want {
		select {
		case <-f.started:
		case <-time.After(2 * time.Second):
			t.Fatal("an upstream dial did not start in time")
		}
	}
}

// releaseBlocking lets every blocked dial proceed.
func (f *failoverUpstream) releaseBlocking() { close(f.release) }

// socksAssociate performs the no-auth method negotiation and one UDP
// ASSOCIATE request on conn, returning the relay address the reply carries.
// The connection's deadline is cleared afterwards: an association lives as
// long as the test needs, past the dial deadline.
func socksAssociate(t *testing.T, conn net.Conn, br *bufio.Reader) *net.UDPAddr {
	t.Helper()
	_, err := conn.Write([]byte{socks5Version, 0x01, socks5MethodNoAuth})
	require.NoError(t, err)
	handshake := make([]byte, 2)
	_, err = io.ReadFull(br, handshake)
	require.NoError(t, err)
	require.Equal(t, []byte{socks5Version, socks5MethodNoAuth}, handshake)
	_, err = conn.Write([]byte{
		socks5Version, socks5CmdAssociate, 0x00, socks5AtypIPv4, 127, 0, 0, 1, 0x00, 0x00,
	})
	require.NoError(t, err)
	reply := make([]byte, 10)
	_, err = io.ReadFull(br, reply)
	require.NoError(t, err)
	require.EqualValues(t, socks5ReplyOK, reply[1], "the ASSOCIATE must succeed")
	require.NoError(t, conn.SetDeadline(time.Time{}))
	port := int(reply[8])<<8 | int(reply[9])
	return &net.UDPAddr{IP: net.IP(reply[4:8]), Port: port}
}
