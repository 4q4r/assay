package quic

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// socksExitOptions configures the loopback SOCKS5 server that plays in-rot-udp.
type socksExitOptions struct {
	requireAuth     bool
	rejectAuth      bool
	rejectAssociate bool
	selectNoAuth    bool
	echo            bool
}

// socksExit is a minimal SOCKS5 server implementing UDP ASSOCIATE, the in-rot-udp
// seam shape: password auth as rot-<i>, a loopback UDP relay address, and
// per-datagram DST.ADDR/DST.PORT encapsulation.
type socksExit struct {
	options  socksExitOptions
	listener net.Listener
	udp      *net.UDPConn

	closeOnce sync.Once
	done      chan struct{}

	mu          sync.Mutex
	methods     []byte
	username    string
	password    string
	authOK      bool
	frames      int
	target      string
	lastSrc     *net.UDPAddr
	associateNs int
}

func newSOCKSExit(t *testing.T, options socksExitOptions) *socksExit {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	exit := &socksExit{options: options, listener: listener, udp: udp, done: make(chan struct{})}
	t.Cleanup(exit.close)
	go exit.serveTCP()
	go exit.serveUDP()
	return exit
}

func (e *socksExit) close() {
	e.closeOnce.Do(func() {
		close(e.done)
		_ = e.listener.Close()
		_ = e.udp.Close()
	})
}

func (e *socksExit) tcpPort() int { return e.listener.Addr().(*net.TCPAddr).Port }
func (e *socksExit) udpPort() int { return e.udp.LocalAddr().(*net.UDPAddr).Port }

func (e *socksExit) serveTCP() {
	for {
		conn, err := e.listener.Accept()
		if err != nil {
			return
		}
		go e.handleControl(conn)
	}
}

func (e *socksExit) handleControl(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	reader := bufio.NewReader(conn)

	header := make([]byte, 2)
	if _, err := io.ReadFull(reader, header); err != nil {
		return
	}
	if header[0] != 5 {
		return
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(reader, methods); err != nil {
		return
	}
	e.mu.Lock()
	e.methods = append([]byte(nil), methods...)
	e.mu.Unlock()

	selected := byte(0x00)
	if containsByte(methods, 0x02) {
		selected = 0x02
	}
	if e.options.selectNoAuth {
		selected = 0x00
	}
	if e.options.rejectAuth || (e.options.requireAuth && selected == 0x00) {
		selected = 0xff
	}
	if _, err := conn.Write([]byte{5, selected}); err != nil {
		return
	}
	if selected == 0xff {
		return
	}
	if selected == 0x02 {
		if !e.authenticate(reader, conn) {
			return
		}
	}

	request := make([]byte, 4)
	if _, err := io.ReadFull(reader, request); err != nil {
		return
	}
	if request[0] != 5 || request[1] != 3 {
		_, _ = conn.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	target, err := readSOCKSAddr(reader, request[3])
	if err != nil {
		return
	}
	if e.options.rejectAssociate {
		_, _ = conn.Write([]byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	e.mu.Lock()
	e.associateNs++
	e.target = target
	e.mu.Unlock()

	reply := []byte{5, 0, 0, 1}
	reply = append(reply, net.IPv4(127, 0, 0, 1).To4()...)
	reply = binary.BigEndian.AppendUint16(reply, uint16(e.udpPort()))
	if _, err := conn.Write(reply); err != nil {
		return
	}
	// The control connection stays open for the association's lifetime; an
	// EOF here is the flow's teardown.
	_, _ = io.Copy(io.Discard, reader)
}

func (e *socksExit) authenticate(reader *bufio.Reader, conn net.Conn) bool {
	head := make([]byte, 2)
	if _, err := io.ReadFull(reader, head); err != nil {
		return false
	}
	user := make([]byte, int(head[1]))
	if _, err := io.ReadFull(reader, user); err != nil {
		return false
	}
	length, err := reader.ReadByte()
	if err != nil {
		return false
	}
	pass := make([]byte, int(length))
	if _, err := io.ReadFull(reader, pass); err != nil {
		return false
	}
	e.mu.Lock()
	e.username = string(user)
	e.password = string(pass)
	e.mu.Unlock()
	status := byte(0x00)
	if e.options.rejectAuth {
		status = 0x01
	}
	if _, err := conn.Write([]byte{1, status}); err != nil {
		return false
	}
	if status != 0 {
		return false
	}
	e.mu.Lock()
	e.authOK = true
	e.mu.Unlock()
	return true
}

func (e *socksExit) serveUDP() {
	buffer := make([]byte, 65535)
	for {
		n, src, err := e.udp.ReadFromUDP(buffer)
		if err != nil {
			return
		}
		target, payload, err := decapsulateUDP(buffer[:n])
		if err != nil {
			continue
		}
		e.mu.Lock()
		e.frames++
		e.target = target
		e.lastSrc = src
		e.mu.Unlock()
		if e.options.echo {
			reply := encapsulateUDP(target, append([]byte("ECHO:"), payload...))
			if _, err := e.udp.WriteToUDP(reply, src); err != nil {
				return
			}
		}
	}
}

// rebindAndSend replies from a brand new UDP socket, simulating a relay-side
// NAT rebinding: the payload source address changes mid-association.
func (e *socksExit) rebindAndSend(payload []byte) error {
	e.mu.Lock()
	src := e.lastSrc
	target := e.target
	e.mu.Unlock()
	if src == nil {
		return errors.New("socks exit: no observed relay address")
	}
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_, err = conn.WriteToUDP(encapsulateUDP(target, payload), src)
	return err
}

func (e *socksExit) snapshot() ([]byte, string, string, int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]byte(nil), e.methods...), e.username, e.password, e.frames
}

func (e *socksExit) lastTarget() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.target
}

func containsByte(haystack []byte, needle byte) bool {
	return slices.Contains(haystack, needle)
}

// readSOCKSAddr decodes one SOCKS5 address field.
func readSOCKSAddr(reader io.Reader, atyp byte) (string, error) {
	switch atyp {
	case 1:
		raw := make([]byte, 4)
		if _, err := io.ReadFull(reader, raw); err != nil {
			return "", err
		}
		return net.IP(raw).String() + ":", nil
	case 3:
		length := make([]byte, 1)
		if _, err := io.ReadFull(reader, length); err != nil {
			return "", err
		}
		host := make([]byte, int(length[0]))
		if _, err := io.ReadFull(reader, host); err != nil {
			return "", err
		}
		return string(host) + ":", nil
	case 4:
		raw := make([]byte, 16)
		if _, err := io.ReadFull(reader, raw); err != nil {
			return "", err
		}
		return "[" + net.IP(raw).String() + "]:", nil
	default:
		return "", fmt.Errorf("unsupported ATYP %d", atyp)
	}
}

// encapsulateUDP builds the SOCKS5 UDP request header for target.
func encapsulateUDP(target string, payload []byte) []byte {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		host = target
		portStr = "0"
	}
	port, _ := strconv.Atoi(portStr)
	out := []byte{0, 0, 0}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			out = append(out, 1)
			out = append(out, ip4...)
		} else {
			out = append(out, 4)
			out = append(out, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			host = host[:255]
		}
		out = append(out, 3, byte(len(host)))
		out = append(out, host...)
	}
	out = binary.BigEndian.AppendUint16(out, uint16(port))
	return append(out, payload...)
}

// decapsulateUDP splits a SOCKS5 UDP frame into its destination and payload.
func decapsulateUDP(frame []byte) (string, []byte, error) {
	if len(frame) < 4 || frame[0] != 0 || frame[1] != 0 || frame[2] != 0 {
		return "", nil, errors.New("bad UDP request header")
	}
	offset := 4
	var host string
	switch frame[3] {
	case 1:
		if len(frame) < offset+4+2 {
			return "", nil, io.ErrUnexpectedEOF
		}
		host = net.IP(frame[offset : offset+4]).String()
		offset += 4
	case 3:
		if len(frame) < offset+1 {
			return "", nil, io.ErrUnexpectedEOF
		}
		length := int(frame[offset])
		offset++
		if len(frame) < offset+length+2 {
			return "", nil, io.ErrUnexpectedEOF
		}
		host = string(frame[offset : offset+length])
		offset += length
	case 4:
		if len(frame) < offset+16+2 {
			return "", nil, io.ErrUnexpectedEOF
		}
		host = "[" + net.IP(frame[offset:offset+16]).String() + "]"
		offset += 16
	default:
		return "", nil, errors.New("unsupported UDP ATYP")
	}
	port := binary.BigEndian.Uint16(frame[offset : offset+2])
	offset += 2
	return net.JoinHostPort(host, strconv.Itoa(int(port))), frame[offset:], nil
}

// recordingDialer records every RelaySpec and delegates to the real dialer, so
// the test proves both the handler's targeting and the wire handshake.
type recordingDialer struct {
	mu    sync.Mutex
	inner RelayDialer
	specs []RelaySpec
}

func (d *recordingDialer) Dial(ctx context.Context, spec RelaySpec) (Relay, error) { //nolint:ireturn // delegates the Relay seam
	d.mu.Lock()
	d.specs = append(d.specs, spec)
	d.mu.Unlock()
	return d.inner.Dial(ctx, spec)
}

func (d *recordingDialer) lastSpec() (RelaySpec, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.specs) == 0 {
		return RelaySpec{}, false
	}
	return d.specs[len(d.specs)-1], true
}

// listenUDP binds one loopback UDP socket that must stay silent (the "no
// direct UDP" probe target).
func listenUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func assertNoUDPDatagram(t *testing.T, conn *net.UDPConn) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	buffer := make([]byte, 2048)
	if _, _, err := conn.ReadFromUDP(buffer); err == nil {
		t.Fatal("the flow dialed the target directly instead of the SOCKS relay")
	}
}

// TestRelayAssociatesAsRotI pins §15.8.3/§15.8.9: the relay opens one TCP
// control connection to 127.0.0.1:<internal_udp_port>, authenticates as the
// slot's rot-<i> identity, sends UDP ASSOCIATE 0.0.0.0:0, then encapsulates
// every target datagram — no direct dial, no client SOCKS surface.
func TestRelayAssociatesAsRotI(t *testing.T) {
	exit := newSOCKSExit(t, socksExitOptions{requireAuth: true, echo: true})
	target := listenUDP(t)
	targetPort := target.LocalAddr().(*net.UDPAddr).Port

	recorder := &recordingDialer{inner: NewSOCKS5Dialer()}
	flows := &fakeFlows{}
	server := startTestServer(t, Options{
		Flows:           flows,
		RelayDialer:     recorder,
		InternalUDPPort: exit.tcpPort(),
		MaxUDPPayload:   1200,
		IdleTimeout:     time.Minute,
	})

	path := fmt.Sprintf("/udp/127.0.0.1/%d/", targetPort)
	client, response := dialTestStream(t, listenAddr(server), http.MethodConnect, "connect-udp", path, nil)
	require.Equal(t, http.StatusOK, response.StatusCode)
	require.Eventually(t, func() bool { return flows.count() == 1 }, 2*time.Second, 10*time.Millisecond)

	require.NoError(t, client.stream.SendDatagram(datagramWire("hello")))
	require.Eventually(t, func() bool {
		_, _, _, frames := exit.snapshot()
		return frames == 1
	}, 3*time.Second, 10*time.Millisecond, "the relay never associated")

	spec, ok := recorder.lastSpec()
	require.True(t, ok)
	assert.Equal(t, fmt.Sprintf("127.0.0.1:%d", exit.tcpPort()), spec.Addr)
	assert.Equal(t, "rot-0", spec.Username, "the relay authenticates as the slot account")
	assert.Equal(t, "pass-0", spec.Password, "the derived slot password is used verbatim")
	assert.Equal(t, fmt.Sprintf("127.0.0.1:%d", targetPort), spec.Target)

	methods, user, pass, _ := exit.snapshot()
	assert.NotContains(t, methods, byte(0x00), "no-auth is never offered")
	assert.Contains(t, methods, byte(0x02), "only password auth is offered")
	assert.Equal(t, "rot-0", user)
	assert.Equal(t, "pass-0", pass)
	assert.Equal(t, fmt.Sprintf("127.0.0.1:%d", targetPort), exit.lastTarget(),
		"each datagram carries the CONNECT-UDP target in the SOCKS5 UDP header")

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	wire, err := client.stream.ReceiveDatagram(ctx)
	require.NoError(t, err)
	_, n, err := parseContextID(wire)
	require.NoError(t, err)
	assert.Equal(t, "ECHO:hello", string(wire[n:]))
	assertNoUDPDatagram(t, target)
	require.NoError(t, client.stream.Close())
}

// TestDropLogRateLimited pins §15.8.6: drop logging is capped at one line per
// flow per second even under a burst and across mixed drop reasons; the
// counters are untouched because only the log gate is throttled.
func TestDropLogRateLimited(t *testing.T) {
	var logs strings.Builder
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	runner := newFlowRunner(flowRunnerConfig{
		Stats: &serverCounters{},
		Log:   func(format string, args ...any) { _, _ = fmt.Fprintf(&logs, format, args...) },
		Now:   func() time.Time { return now },
	})
	runner.logDrop("event=quic_datagram_dropped reason=peer_max")
	now = now.Add(100 * time.Millisecond)
	runner.logDrop("event=quic_datagram_dropped reason=queue")
	assert.Equal(t, 1, strings.Count(logs.String(), "event=quic_datagram_dropped"),
		"a second drop inside one second is not logged")
	now = now.Add(time.Second)
	runner.logDrop("event=quic_datagram_dropped reason=malformed")
	assert.Equal(t, 2, strings.Count(logs.String(), "event=quic_datagram_dropped"),
		"a drop after the one-second window is logged again")
}

// TestRelayDropsFragmentedAndReservedFrames pins §15.8.4/§15.8.6: a SOCKS5
// UDP frame with RSV != 0 or FRAG != 0 is dropped; the proxy never reassembles
// or guesses, and the association keeps delivering valid frames.
func TestRelayDropsFragmentedAndReservedFrames(t *testing.T) {
	relaySock, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	peer, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = relaySock.Close()
		_ = peer.Close()
	})
	relay := &socksRelay{
		udp:       relaySock,
		relayAddr: peer.LocalAddr().(*net.UDPAddr),
		done:      make(chan struct{}),
	}
	target := []byte{1, 127, 0, 0, 1, 0x1b, 0x58} // ATYP 1, 127.0.0.1:7000
	makeFrame := func(rsv, frag byte, payload string) []byte {
		frame := []byte{rsv, 0, frag}
		frame = append(frame, target...)
		return append(frame, payload...)
	}
	relayAddr := relaySock.LocalAddr().(*net.UDPAddr)
	for _, frame := range [][]byte{
		makeFrame(0, 1, "fragmented"),
		makeFrame(1, 0, "reserved"),
	} {
		_, err := peer.WriteToUDP(frame, relayAddr)
		require.NoError(t, err)
	}
	_, err = peer.WriteToUDP(makeFrame(0, 0, "valid"), relayAddr)
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	payload, err := relay.Receive(ctx)
	require.NoError(t, err)
	assert.Equal(t, "valid", string(payload),
		"fragmented and reserved frames are dropped, never delivered")
}

// TestRelayAssociationFailureClosesFlow pins §15.8.4: an association failure
// is a 503 before 200 and closes the flow; no half-open flow, no direct UDP.
func TestRelayAssociationFailureClosesFlow(t *testing.T) {
	t.Run("auth rejected", func(t *testing.T) {
		exit := newSOCKSExit(t, socksExitOptions{requireAuth: true, rejectAuth: true})
		flows := &fakeFlows{}
		server := startTestServer(t, Options{
			Flows:           flows,
			RelayDialer:     NewSOCKS5Dialer(),
			InternalUDPPort: exit.tcpPort(),
			MaxUDPPayload:   1200,
			IdleTimeout:     time.Minute,
		})
		client, response := dialTestStream(t, listenAddr(server), http.MethodConnect, "connect-udp",
			"/udp/127.0.0.1/7000/", nil)
		assert.Equal(t, http.StatusServiceUnavailable, response.StatusCode)
		assert.Empty(t, response.Header.Get("Capsule-Protocol"), "no half-open flow advertises capsules")
		require.Equal(t, 1, flows.count())
		flow := flows.last()
		require.Eventually(t, func() bool {
			select {
			case <-flow.Done():
				return true
			default:
				return false
			}
		}, time.Second, 10*time.Millisecond)
		assert.Equal(t, "assoc_auth", flow.CloseReason())
		_ = client.stream.Close() // the refused request was reset server-side
	})

	t.Run("no-auth-only server", func(t *testing.T) {
		exit := newSOCKSExit(t, socksExitOptions{selectNoAuth: true})
		flows := &fakeFlows{}
		server := startTestServer(t, Options{
			Flows:           flows,
			RelayDialer:     NewSOCKS5Dialer(),
			InternalUDPPort: exit.tcpPort(),
			MaxUDPPayload:   1200,
			IdleTimeout:     time.Minute,
		})
		client, response := dialTestStream(t, listenAddr(server), http.MethodConnect, "connect-udp",
			"/udp/127.0.0.1/7000/", nil)
		assert.Equal(t, http.StatusServiceUnavailable, response.StatusCode,
			"an association that selects no-auth fails closed")
		require.Equal(t, 1, flows.count())
		flow := flows.last()
		require.Eventually(t, func() bool {
			select {
			case <-flow.Done():
				return true
			default:
				return false
			}
		}, time.Second, 10*time.Millisecond)
		assert.Equal(t, "assoc_auth", flow.CloseReason())
		_ = client.stream.Close() // the refused request was reset server-side
	})

	t.Run("dial failed", func(t *testing.T) {
		flows := &fakeFlows{}
		server := startTestServer(t, Options{
			Flows:         flows,
			RelayDialer:   &fakeDialer{err: errors.New("relay unreachable")},
			MaxUDPPayload: 1200,
			IdleTimeout:   time.Minute,
		})
		client, response := dialTestStream(t, listenAddr(server), http.MethodConnect, "connect-udp",
			"/udp/127.0.0.1/7000/", nil)
		assert.Equal(t, http.StatusServiceUnavailable, response.StatusCode)
		require.Equal(t, 1, flows.count())
		flow := flows.last()
		require.Eventually(t, func() bool {
			select {
			case <-flow.Done():
				return true
			default:
				return false
			}
		}, time.Second, 10*time.Millisecond)
		assert.Equal(t, "assoc_dial", flow.CloseReason())
		_ = client.stream.Close() // the refused request was reset server-side
	})
}

// blockingRelay is a relay whose Send never returns until released: the flow
// must drop the newest datagrams instead of blocking the QUIC reader.
type blockingRelay struct {
	release chan struct{}
	sent    atomic.Int64
	once    sync.Once
	done    chan struct{}
}

func newBlockingRelay() *blockingRelay {
	return &blockingRelay{release: make(chan struct{}), done: make(chan struct{})}
}

func (r *blockingRelay) Send([]byte) error {
	select {
	case <-r.release:
	case <-r.done:
		return errors.New("relay closed")
	}
	r.sent.Add(1)
	return nil
}

func (r *blockingRelay) Receive(ctx context.Context) ([]byte, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (r *blockingRelay) Close() error {
	r.once.Do(func() { close(r.done) })
	return nil
}

// TestRelayQueueOverflowDropsWithoutBlocking pins §15.8.6: the per-flow queue
// is bounded, the newest datagram is dropped on overflow, and the QUIC reader
// and the association never block on a slow peer.
//
// The flow deliberately runs over the capsule fallback. HTTP Datagrams are
// unreliable (RFC 9221) and quic-go silently discards them when its bounded
// receive queues overflow — maxDatagramRcvQueueLen (128) on the connection and
// streamDatagramQueueLen (32) on the HTTP/3 stream — so a client-side burst
// cannot reliably raise the flow queue to its ceiling. The mechanism is the
// invariant and it is machine-independent: the queue absorbs 256 datagrams and
// the blocked association one more, so the 258th read is the first one that can
// be rejected, while a burst at one P delivers far fewer reads. Every rate
// below is one machine's measurement and varies by host and scheduler; none is
// a property of the queue. On one machine, 1024 tight 100-byte SendDatagram
// calls delivered 32, 32, 32, 32, 64 and 128 datagrams for bursts of 32..1024
// at GOMAXPROCS=1, and 433 of 1024 at GOMAXPROCS=2. On the base commit, one
// -race -cpu=1 sweep on the author's machine failed 100/100, while reviews on
// their own machines measured 10/10 and 19/20 (95%) at -cpu=1, 1/20 at -cpu=2
// and 0/20 at GOMAXPROCS=12. Those passes are luck, not correctness: the higher-P run
// delivered 433 of 1024, above the 258-read threshold, so whether the queue
// fills inside the 5 s window is decided by scheduler interleaving between the
// send pump and the reader, not by the queue contract under test.
// A DATAGRAM capsule (RFC 9297) travels on a reliable request stream, so every
// capsule reaches readClient and queueMaxDatagrams+2 writes overflow the queue
// deterministically on any GOMAXPROCS. Both media feed the same readClient,
// datagramQueue and drop accounting; the count-driven overflow is also pinned
// transport-free by TestReadClientQueueOverflowDropsNewest, and native
// datagrams keep their integrity coverage in
// TestDatagramIntegrityUnderScratchReuse.
func TestRelayQueueOverflowDropsWithoutBlocking(t *testing.T) {
	relay := newBlockingRelay()
	server, flows := startDatagramServer(t, &fakeDialer{relay: relay}, 1200, nil)
	client, response := dialTestStreamWith(t, listenAddr(server), http.MethodConnect, "connect-udp",
		"/udp/echo.test/7000/", nil, false)
	require.Equal(t, http.StatusOK, response.StatusCode)
	assert.Equal(t, "?1", response.Header.Get(http3.CapsuleProtocolHeader),
		"the fallback negotiates the Capsule Protocol")
	require.Eventually(t, func() bool { return flows.count() == 1 }, time.Second, 10*time.Millisecond)
	flow := flows.last()
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(relay.release) }) }
	defer release()

	// One datagram sits in the blocked association, the queue absorbs exactly
	// queueMaxDatagrams, and the extra capsules are rejected as the newest
	// datagram while the reader keeps consuming the stream.
	wire := datagramWire(strings.Repeat("q", 100))
	for range queueMaxDatagrams + 2 {
		require.NoError(t, http3.WriteCapsule(capsuleWriter{w: client.stream}, datagramCapsuleType, wire),
			"the client reader never blocks on a full queue")
	}
	require.Eventually(t, func() bool { return server.Stats().DroppedQueue > 0 },
		5*time.Second, 10*time.Millisecond, "overflow must be counted")
	assert.Zero(t, relay.sent.Load(), "the blocked association never sent")
	assert.Zero(t, server.Stats().DatagramsIn, "a dropped datagram is never counted as relayed")
	select {
	case <-flow.Done():
		t.Fatal("a full queue must not close the flow")
	default:
	}

	// Once the peer drains, the flow must make progress again.
	release()
	require.Eventually(t, func() bool { return relay.sent.Load() > 0 }, 3*time.Second, 10*time.Millisecond)
	require.NoError(t, client.stream.Close())
}

// fakeDatagramIO is a socket-free client media for the synctest runner case.
type fakeDatagramIO struct {
	received  chan []byte
	mu        sync.Mutex
	sent      [][]byte
	closeOnce sync.Once
	closed    chan struct{}
}

func newFakeDatagramIO() *fakeDatagramIO {
	return &fakeDatagramIO{received: make(chan []byte, 8), closed: make(chan struct{})}
}

func (f *fakeDatagramIO) SendDatagram(payload []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, append([]byte(nil), payload...))
	return nil
}

func (f *fakeDatagramIO) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	select {
	case payload := <-f.received:
		return payload, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-f.closed:
		return nil, io.EOF
	}
}

func (f *fakeDatagramIO) Close() error {
	f.closeOnce.Do(func() { close(f.closed) })
	return nil
}

func (f *fakeDatagramIO) isClosed() bool {
	select {
	case <-f.closed:
		return true
	default:
		return false
	}
}

// TestRelayIdleExpiryReleasesSlot pins §15.8.4/§15.8.6 with the fake clock:
// idle is measured on datagrams, and expiry closes the flow so the slot is
// released.
func TestRelayIdleExpiryReleasesSlot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		flow := newFakeFlow(0)
		client := newFakeDatagramIO()
		relay := newFakeRelay()
		runner := newFlowRunner(flowRunnerConfig{
			Flow:        flow,
			Client:      client,
			Relay:       relay,
			MaxPayload:  1200,
			IdleTimeout: 30 * time.Second,
			Stats:       &serverCounters{},
		})
		result := make(chan string, 1)
		go func() { result <- runner.run(context.Background()) }()

		time.Sleep(31 * time.Second)
		synctest.Wait()

		var reason string
		select {
		case reason = <-result:
		default:
			t.Fatal("the runner did not return after the idle timeout")
		}
		assert.Equal(t, "idle", reason)
		flow.Close(reason)
		assert.Equal(t, "idle", flow.CloseReason())
		assert.Equal(t, int32(1), flow.closes.Load(), "the slot release is signalled exactly once")
		assert.True(t, client.isClosed())
		assert.True(t, relay.isClosed())
	})
}

// TestRelayNATRebindingKeepsFlow pins §15.8.4: the relay keys the association
// on the control connection, not on the UDP source address, so a relay-side
// NAT rebinding keeps the flow alive.
func TestRelayNATRebindingKeepsFlow(t *testing.T) {
	exit := newSOCKSExit(t, socksExitOptions{requireAuth: true, echo: true})
	flows := &fakeFlows{}
	server := startTestServer(t, Options{
		Flows:           flows,
		RelayDialer:     NewSOCKS5Dialer(),
		InternalUDPPort: exit.tcpPort(),
		MaxUDPPayload:   1200,
		IdleTimeout:     time.Minute,
	})

	client, response := dialTestStream(t, listenAddr(server), http.MethodConnect, "connect-udp",
		"/udp/127.0.0.1/7000/", nil)
	require.Equal(t, http.StatusOK, response.StatusCode)
	require.Eventually(t, func() bool { return flows.count() == 1 }, 2*time.Second, 10*time.Millisecond)

	require.NoError(t, client.stream.SendDatagram(datagramWire("first")))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	wire, err := client.stream.ReceiveDatagram(ctx)
	require.NoError(t, err)
	_, n, err := parseContextID(wire)
	require.NoError(t, err)
	assert.Equal(t, "ECHO:first", string(wire[n:]))

	require.NoError(t, exit.rebindAndSend([]byte("second")))
	wire, err = client.stream.ReceiveDatagram(ctx)
	require.NoError(t, err, "a datagram from the rebound relay address must still reach the client")
	_, n, err = parseContextID(wire)
	require.NoError(t, err)
	assert.Equal(t, "second", string(wire[n:]))
	select {
	case <-flows.last().Done():
		t.Fatal("NAT rebinding must not close the flow")
	default:
	}
	require.NoError(t, client.stream.Close())
}
