//go:build e2e

package rotate

// Mode end-to-end coverage on the pinned core (plan Task 7, design §4): the
// per-ip client identity, the /rotate endpoint, the dead-exit failover, the
// proxy pair and the client-scoped UDP association, all through the real
// mixed listener and the real xray chain. Client identity uses the Linux
// loopback 127.0.0.n source addresses, guarded by runtime.GOOS.

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"testing"
	"time"

	"assay/internal/model"
	"assay/internal/pool"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// e2eRotateKeyText is the closed /rotate key of the mode tests.
const e2eRotateKeyText = "e2e-rotate-key"

// e2eModesOptions are the mode-harness knobs: the fixture slot count, the
// proxy pair and the /rotate keys.
type e2eModesOptions struct {
	slots    int
	authUser string
	authPass string
	keys     []RotateKey
}

// e2eModesHarness wires the real mixed listener in front of a per-ip engine
// over the fixture's pinned core: the proxy dials the fixture's slot inbound
// for its own upstream and the fixture's UDP inbound for associations.
type e2eModesHarness struct {
	fixture *e2eFixture
	engine  *Engine
	logs    *safeLog
	addr    string
}

// e2eNewModesHarness boots the fixture, builds the per-ip engine over the
// fixture's exits and serves the mixed listener on 127.0.0.1:0.
func e2eNewModesHarness(t *testing.T, o e2eModesOptions) *e2eModesHarness {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("client source addresses need Linux loopback semantics")
	}
	fixture := e2eNewFixtureN(t, o.slots)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var logs safeLog
	engine, err := New(EngineConfig{
		Slots:            o.slots,
		Mode:             ModePerIP,
		BalancerPrefix:   "rot_",
		Selector:         pool.Selector{Service: pool.ServiceAll},
		SecretFile:       fixture.secretPath,
		FirstByteTimeout: 2 * time.Second,
		RepinInterval:    10 * time.Second,
	}, EngineDeps{Core: HotapplyCore{Client: fixture.client}, Clock: realClock{}, LogOut: &logs})
	require.NoError(t, err)
	nodes := make([]model.SelectedNode, 0, o.slots)
	tags := make([]string, 0, o.slots)
	for index := range o.slots {
		tag := fmt.Sprintf("pool-test-%02d", index+1)
		nodes = append(nodes, model.SelectedNode{Tag: tag, Key: tag + "-key", RTTMs: float64(10 * (index + 1))})
		tags = append(tags, tag)
	}
	engine.Update(&model.Selection{Nodes: nodes}, nil, tags)
	require.NoErrorf(t, engine.ReapplyPins(ctx), "core log:\n%s", fixture.stderr.tail())

	srv := NewServer(engine, ServerOptions{
		LogOut:       &logs,
		AuthUser:     o.authUser,
		AuthPassword: o.authPass,
		Keys:         o.keys,
		Dial: func(dialCtx context.Context, _, address string) (net.Conn, error) {
			// Only the proxy's own HTTP/CONNECT upstream is re-pointed at
			// the fixture's slot inbound; every other dial — the UDP
			// association's control connection to in-rot-udp — must reach
			// its own address.
			if address != net.JoinHostPort("127.0.0.1", strconv.Itoa(InternalHTTPPort)) {
				return (&net.Dialer{}).DialContext(dialCtx, "tcp", address)
			}
			return (&net.Dialer{}).DialContext(dialCtx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(fixture.rotPort)))
		},
	})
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
	return &e2eModesHarness{fixture: fixture, engine: engine, logs: &logs, addr: ln.Addr().String()}
}

// e2eHit drives one plain-HTTP GET through the mixed listener from source
// 127.0.0.source (0 = no explicit source) with the optional proxy pair. The
// caller closes the body.
func e2eHit(ctx context.Context, t *testing.T, addr string, source byte, user, pass string) *http.Response {
	t.Helper()
	proxyURL := &url.URL{Scheme: "http", Host: addr}
	transport := &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		DisableKeepAlives: true,
		DialContext:       sourceDialContext(source),
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://example.test/exit", nil)
	require.NoError(t, err)
	if user != "" {
		req.Header.Set("Proxy-Authorization", proxyAuthField(user, pass))
	}
	resp, err := client.Do(req)
	require.NoErrorf(t, err, "proxied hit from source %d failed", source)
	return resp
}

// e2eRotate drives one GET /rotate?key=... through the mixed listener from
// source 127.0.0.source and returns the status with the decoded reply body.
func e2eRotate(ctx context.Context, t *testing.T, addr string, source byte, key string) (int, rotateReply, string) {
	t.Helper()
	proxyURL := &url.URL{Scheme: "http", Host: addr}
	transport := &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		DisableKeepAlives: true,
		DialContext:       sourceDialContext(source),
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second}
	target := "http://" + addr + "/rotate?key=" + url.QueryEscape(key)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	require.NoError(t, err)
	resp, err := client.Do(req)
	require.NoErrorf(t, err, "rotate request from source %d failed", source)
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	var reply rotateReply
	if resp.StatusCode == http.StatusOK {
		require.NoErrorf(t, json.Unmarshal(raw, &reply), "rotate reply not JSON: %q", raw)
	}
	return resp.StatusCode, reply, string(raw)
}

// TestPerIPE2ETwoClientsTwoExits pins the per-ip assignment end to end: two
// clients on two loopback source addresses leave through two different exits
// through real tunnels, and both keep their own exit across hits.
func TestPerIPE2ETwoClientsTwoExits(t *testing.T) {
	h := e2eNewModesHarness(t, e2eModesOptions{slots: 3})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// The assignment order: the first client takes the first slot.
	resp := e2eHit(ctx, t, h.addr, 2, "", "")
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.NoError(t, err)
	require.Equalf(t, http.StatusOK, resp.StatusCode, "client 127.0.0.2 hit: %s", body)
	require.Equal(t, "exit-01", resp.Header.Get("X-Exit"),
		"client 127.0.0.2 must leave through slot 0's exit")
	resp = e2eHit(ctx, t, h.addr, 3, "", "")
	body, err = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.NoError(t, err)
	require.Equalf(t, http.StatusOK, resp.StatusCode, "client 127.0.0.3 hit: %s", body)
	require.Equal(t, "exit-02", resp.Header.Get("X-Exit"),
		"client 127.0.0.3 must leave through slot 1's exit")

	// Stickiness: repeated hits keep each client's own exit.
	for range 2 {
		resp = e2eHit(ctx, t, h.addr, 2, "", "")
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, "exit-01", resp.Header.Get("X-Exit"), "127.0.0.2 keeps its exit")
		resp = e2eHit(ctx, t, h.addr, 3, "", "")
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, "exit-02", resp.Header.Get("X-Exit"), "127.0.0.3 keeps its exit")
	}

	// The engine's records name the owners and their nodes.
	slots := h.engine.LiveSlots()
	require.Len(t, slots, 3)
	assert.Equal(t, "127.0.0.2", slots[0].Owner)
	assert.Equal(t, "pool-test-01", slots[0].Tag)
	assert.Equal(t, "127.0.0.3", slots[1].Owner)
	assert.Equal(t, "pool-test-02", slots[1].Tag)
	assert.Empty(t, slots[2].Owner, "the rotation spare stays free")
}

// TestPerIPE2ERotateChangesOnlyTheCaller pins the /rotate endpoint end to
// end: one client's key-authorized request moves only that client to the
// free exit and leaves the other client's exit untouched.
func TestPerIPE2ERotateChangesOnlyTheCaller(t *testing.T) {
	h := e2eNewModesHarness(t, e2eModesOptions{slots: 3, keys: []RotateKey{{Key: e2eRotateKeyText}}})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Both clients assign their exits first.
	resp := e2eHit(ctx, t, h.addr, 2, "", "")
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "exit-01", resp.Header.Get("X-Exit"))
	resp = e2eHit(ctx, t, h.addr, 3, "", "")
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "exit-02", resp.Header.Get("X-Exit"))

	// The key-authorized rotate of 127.0.0.2 moves it to the free candidate.
	status, reply, raw := e2eRotate(ctx, t, h.addr, 2, e2eRotateKeyText)
	require.Equalf(t, http.StatusOK, status, "rotate reply: %s", raw)
	assert.True(t, reply.OK)
	assert.Equal(t, ModePerIP, reply.Mode)
	assert.Equal(t, "127.0.0.2", reply.Client, "the reply names the requester")
	assert.Equal(t, "pool-test-03", reply.Node, "the free candidate no slot holds")
	assert.False(t, reply.Shared, "the pool has a free node")
	assert.EqualValues(t, 1, reply.Rotations)

	// The caller's next hit leaves through the new exit; the other client's
	// exit is untouched.
	resp = e2eHit(ctx, t, h.addr, 2, "", "")
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "exit-03", resp.Header.Get("X-Exit"), "the caller uses its new exit")
	resp = e2eHit(ctx, t, h.addr, 3, "", "")
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "exit-02", resp.Header.Get("X-Exit"), "the other client's exit is unchanged")
}

// TestPerIPE2EDeadExitFailover pins the dead-exit contract on the real core:
// slot 0's exit is a closed port, the client's first hit fails over to the
// healthy candidate, and the first answering exit becomes the client's exit.
func TestPerIPE2EDeadExitFailover(t *testing.T) {
	h := e2eNewModesHarness(t, e2eModesOptions{slots: 2})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Slot 0's exit is a closed port from now on: the pin stays applied, the
	// exit's listeners are gone (the same failure shape as the pre-closed
	// port of TestClosedPortExitFailsAfterHandshakeE2E).
	h.fixture.exits[0].close()

	// The client's first hit fails over to the healthy candidate.
	resp := e2eHit(ctx, t, h.addr, 2, "", "")
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.NoError(t, err)
	require.Equalf(t, http.StatusOK, resp.StatusCode, "failover hit: %s", body)
	require.Equal(t, "exit-02", resp.Header.Get("X-Exit"),
		"the dead exit's hit must leave through the healthy candidate")

	// The first answering candidate became the client's exit (design §4.4).
	resp = e2eHit(ctx, t, h.addr, 2, "", "")
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "exit-02", resp.Header.Get("X-Exit"), "the promoted exit stays the client's exit")

	// Engine evidence: the dead exit's slot is evicted, the client owns the
	// healthy slot.
	slots := h.engine.LiveSlots()
	require.Len(t, slots, 2)
	assert.False(t, slots[0].Pinned, "the dead exit's slot is evicted")
	assert.Equal(t, "127.0.0.2", slots[1].Owner)
	assert.Equal(t, "pool-test-02", slots[1].Tag)
}

// TestProxyAuthE2EWrongPairRefusedBeforeCoreDial pins the pair gate on the
// real chain: the wrong pair is answered 407 with the challenge, the
// connection closes, and nothing reached the core or any exit — the exit
// request counters and the engine's zero hit count are the end-of-chain
// evidence.
func TestProxyAuthE2EWrongPairRefusedBeforeCoreDial(t *testing.T) {
	h := e2eNewModesHarness(t, e2eModesOptions{slots: 2, authUser: "e2e-user", authPass: "e2e-pass"})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// The wrong pair: 407 challenge, nothing dialed.
	resp := e2eHit(ctx, t, h.addr, 2, "e2e-user", "wrong-pass")
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusProxyAuthRequired, resp.StatusCode)
	challenge := resp.Header.Get("Proxy-Authenticate")
	assert.Equal(t, `Basic realm="assay-rotate"`, challenge, "the 407 carries the challenge")
	assert.Zero(t, h.fixture.exits[0].requests.Load(), "nothing may reach exit 0 before the pair is presented")
	assert.Zero(t, h.fixture.exits[1].requests.Load(), "nothing may reach exit 1 before the pair is presented")
	assert.EqualValues(t, 0, h.engine.Counters().Hits,
		"a refused request never opens a hit, so the core sees no dial")
	assert.EqualValues(t, 1, h.engine.Counters().AuthFailures, "one wrong pair counts one failure")

	// The right pair: the request is proxied and reaches the exit.
	resp = e2eHit(ctx, t, h.addr, 2, "e2e-user", "e2e-pass")
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "exit-01", resp.Header.Get("X-Exit"))
	assert.EqualValues(t, 1, h.fixture.exits[0].requests.Load(),
		"the authorized request reaches the exit")
	assert.EqualValues(t, 1, h.engine.Counters().Hits, "the authorized hit is counted")
}

// TestPerIPE2EUDPFromAnotherClientAddress pins the client-scoped UDP
// association end to end: a client on 127.0.0.2 associates against the
// listener on 127.0.0.1, the relay binds the address the client reached the
// proxy on, the client's datagram leaves through slot 0's UDP exit bound to
// 127.0.0.2, and a datagram from another client's address is dropped and
// counted.
func TestPerIPE2EUDPFromAnotherClientAddress(t *testing.T) {
	h := e2eNewModesHarness(t, e2eModesOptions{slots: 2})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// The client's first hit assigns slot 0.
	resp := e2eHit(ctx, t, h.addr, 2, "", "")
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "exit-01", resp.Header.Get("X-Exit"))

	// Slot 0's balancer now points at the UDP exit bound to 127.0.0.2.
	require.NoErrorf(t, h.fixture.client.OverrideBalancerTarget(ctx, "rot_0", "pool-udp-01"),
		"core log:\n%s", h.fixture.stderr.tail())

	// The ASSOCIATE control connection comes from 127.0.0.2.
	var d net.Dialer
	d.LocalAddr = &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2)}
	control, err := d.DialContext(ctx, "tcp", h.addr)
	require.NoError(t, err)
	defer func() { _ = control.Close() }()
	br := bufio.NewReader(control)
	relayAddr := socksAssociate(t, control, br)
	assert.Equal(t, "127.0.0.1", relayAddr.IP.String(),
		"the relay must bind the address the client reached the proxy on")

	// The client's datagram (source 127.0.0.2) leaves through slot 0's UDP exit.
	clientUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 0})
	require.NoError(t, err)
	defer func() { _ = clientUDP.Close() }()
	frame := encodeSOCKS5UDPDatagram(h.fixture.echoAddr, []byte("ping-modes-udp"))
	_, err = clientUDP.WriteToUDP(frame, relayAddr)
	require.NoError(t, err)
	_ = clientUDP.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 4096)
	n, _, err := clientUDP.ReadFromUDP(buf)
	require.NoErrorf(t, err, "no UDP reply; core log:\n%s", h.fixture.stderr.tail())
	payload, _, frag, ok := decodeSOCKS5UDPDatagram(ctx, buf[:n])
	require.True(t, ok, "reply datagram not decodable")
	require.EqualValues(t, 0, frag, "reply must not be fragmented")
	assert.Contains(t, string(payload), "exit=127.0.0.2",
		"slot 0's UDP exit is bound to 127.0.0.2; payload %q", payload)
	assert.Contains(t, string(payload), "echo=ping-modes-udp", "the echo returned the payload")

	// A datagram from another client's address is dropped and counted.
	foreignUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 3), Port: 0})
	require.NoError(t, err)
	defer func() { _ = foreignUDP.Close() }()
	foreignFrame := encodeSOCKS5UDPDatagram(h.fixture.echoAddr, []byte("ping-foreign"))
	_, err = foreignUDP.WriteToUDP(foreignFrame, relayAddr)
	require.NoError(t, err)
	_ = clientUDP.SetReadDeadline(time.Now().Add(time.Second))
	_, _, err = clientUDP.ReadFromUDP(buf)
	require.Error(t, err, "no reply may come back for a foreign datagram")
	require.Eventuallyf(t, func() bool { return h.engine.counters.UDPDrops.Load() == 1 },
		2*time.Second, 20*time.Millisecond,
		"the foreign datagram must be dropped and counted; core log:\n%s", h.fixture.stderr.tail())
}
