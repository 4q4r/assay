//go:build e2e

package rotate

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"assay/internal/hotapply"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"assay/internal/model"
	"assay/internal/pool"
)

// The pinned core and the reserved port band (design Appendix B). The band belongs
// to live waves; a fixture must never bind it.
const (
	e2eXrayBin          = "/usr/bin/xray"
	e2ePinnedVersion    = "26.11.9"
	e2eReservedPortLow  = 18500
	e2eReservedPortHigh = 18999
)

// e2eExit is one fake HTTP exit: a minimal loopback HTTP proxy in front of a
// distinct httptest upstream. The Xray `http` outbound speaks proxy protocol,
// so the exit must accept absolute-form requests and answer from its own
// upstream identity. requests counts the payloads the upstream served: it is
// the end-of-chain evidence the proxy-authentication E2E uses to prove that
// nothing reached the exit.
type e2eExit struct {
	id       string
	tag      string
	port     int
	upstream *httptest.Server
	proxy    *httptest.Server
	requests atomic.Int64
}

func (e *e2eExit) close() {
	if e.proxy != nil {
		e.proxy.Close()
	}
	if e.upstream != nil {
		e.upstream.Close()
	}
}

// e2eFixture owns the temp dir, the real core process, the fake exits and the
// hotapply client. Every resource is released by t.Cleanup; the process is
// killed by exact PID. The slot count, the HTTP exit count and the UDP exit
// count are one parameter (e2eNewFixtureN): the rendered configuration lists
// rot-0..rot-(n-1) and one exit pair per slot.
type e2eFixture struct {
	dir        string
	cfgPath    string
	secret     []byte
	secretPath string
	rotPort    int
	udpPort    int
	apiPort    int
	exits      []*e2eExit
	udpExits   []*e2eUDPExit
	echoAddr   *net.UDPAddr
	echo       *net.UDPConn
	client     *hotapply.Client
	core       *exec.Cmd
	coreDone   chan error
	stderr     *e2eTailBuffer
	stopOnce   sync.Once
}

// e2eTailBuffer keeps the last 64 KiB of the core's log for failure output.
type e2eTailBuffer struct {
	mu   sync.Mutex
	data []byte
}

const e2eTailLimit = 64 << 10

func (b *e2eTailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.data = append(b.data, p...)
	if len(b.data) > e2eTailLimit {
		b.data = b.data[len(b.data)-e2eTailLimit:]
	}
	return len(p), nil
}

func (b *e2eTailBuffer) tail() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.data)
}

// e2eReservePort binds an ephemeral loopback port and keeps the listener open
// until the caller releases it, shrinking the bind race to the startup
// instant. The reserved wave band is never allocated.
func e2eReservePort(t *testing.T) (int, net.Listener) {
	t.Helper()
	var lc net.ListenConfig
	for range 100 {
		listener, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			continue
		}
		port := listener.Addr().(*net.TCPAddr).Port
		if port >= e2eReservedPortLow && port <= e2eReservedPortHigh {
			_ = listener.Close()
			continue
		}
		return port, listener
	}
	t.Fatalf("no free loopback port outside %d-%d", e2eReservedPortLow, e2eReservedPortHigh)
	return 0, nil
}

// e2eNewExit builds the fake exit pair. The proxy's own httptest listener is
// the Xray http outbound's upstream proxy.
func e2eNewExit(t *testing.T, id, tag string) *e2eExit {
	t.Helper()
	exit := &e2eExit{id: id, tag: tag}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		exit.requests.Add(1)
		w.Header().Set("X-Exit", id)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, id)
	}))
	exit.upstream = upstream
	t.Cleanup(upstream.Close)

	target, err := url.Parse(upstream.URL)
	require.NoError(t, err)
	reverseProxy := httputil.NewSingleHostReverseProxy(target)
	proxyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			e2eTunnelConnect(w, r, target.Host)
			return
		}
		reverseProxy.ServeHTTP(w, r)
	}))
	exit.proxy = proxyServer
	t.Cleanup(proxyServer.Close)

	proxyURL, err := url.Parse(proxyServer.URL)
	require.NoError(t, err)
	port, err := strconv.Atoi(proxyURL.Port())
	require.NoError(t, err)
	require.False(t, port >= e2eReservedPortLow && port <= e2eReservedPortHigh,
		"fake exit port %d is inside the reserved wave band", port)

	exit.port = port
	return exit
}

// e2eTunnelConnect is the exit's CONNECT surface. The Xray http outbound may
// tunnel a destination either as a plain absolute-form request or as a CONNECT
// tunnel; the fixture's own destination tunnels to its httptest upstream,
// while observatory probes to real hosts fail closed instead of leaving the
// machine.
func e2eTunnelConnect(w http.ResponseWriter, r *http.Request, upstreamHost string) {
	if !strings.HasPrefix(strings.ToLower(r.Host), "example.test") {
		http.Error(w, "e2e exit: unknown CONNECT target", http.StatusBadGateway)
		return
	}
	var d net.Dialer
	upstreamConn, err := d.DialContext(r.Context(), "tcp", upstreamHost)
	if err != nil {
		http.Error(w, "e2e exit: upstream dial failed", http.StatusBadGateway)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		_ = upstreamConn.Close()
		http.Error(w, "e2e exit: hijacking unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hijacker.Hijack()
	if err != nil {
		_ = upstreamConn.Close()
		return
	}
	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = clientConn.Close()
		_ = upstreamConn.Close()
		return
	}
	go func() {
		_, _ = io.Copy(upstreamConn, clientConn)
		_ = upstreamConn.Close()
	}()
	_, _ = io.Copy(clientConn, upstreamConn)
	_ = clientConn.Close()
}

// e2eNewFixture checks the pinned core, creates an isolated temp tree, writes
// the config, starts `xray run` and waits for the API to answer. The default
// shape is the historical two-slot fixture.
func e2eNewFixture(t *testing.T) *e2eFixture {
	t.Helper()
	return e2eNewFixtureN(t, 2)
}

// e2eNewFixtureN boots the fixture with n slots: n HTTP exits and n UDP exits
// (exit i and UDP exit i serve slot i), so the rendered configuration lists
// rot-0..rot-(n-1) with one exit pair per slot. Every resource is released by
// t.Cleanup.
func e2eNewFixtureN(t *testing.T, slots int) *e2eFixture {
	t.Helper()
	require.Truef(t, slots >= 1 && slots <= 64, "fixture slots %d outside 1..64", slots)
	e2eRequirePinnedCore(t)

	// The test-owned temp dir lands wherever TMPDIR points; the machine test
	// rules pin TMPDIR away from the /tmp tmpfs.
	dir := t.TempDir()

	fixture := &e2eFixture{
		dir:      dir,
		stderr:   &e2eTailBuffer{},
		coreDone: make(chan error, 1),
	}
	t.Cleanup(func() { fixture.stop() })

	fixture.secretPath = filepath.Join(dir, "rotate", "slot.secret")
	var err error
	fixture.secret, err = loadOrCreateSlotSecret(fixture.secretPath)
	require.NoError(t, err)
	require.Len(t, fixture.secret, slotSecretBytes)

	fixture.exits = make([]*e2eExit, slots)
	fixture.udpExits = make([]*e2eUDPExit, slots)
	for index := range slots {
		fixture.exits[index] = e2eNewExit(t, fmt.Sprintf("exit-%02d", index+1), fmt.Sprintf("pool-test-%02d", index+1))
	}
	fixture.echo, fixture.echoAddr = e2eNewEcho(t)
	// The UDP exits bind distinct loopback source addresses, so the echo
	// observes which exit carried the flow (design §6).
	for index := range slots {
		fixture.udpExits[index] = e2eNewUDPExit(t, fmt.Sprintf("udp-exit-%02d", index+1), fmt.Sprintf("pool-udp-%02d", index+1), net.IPv4(127, 0, 0, byte(index+2)), fixture.echoAddr)
	}

	rotPort, rotListener := e2eReservePort(t)
	udpPort, udpListener := e2eReservePort(t)
	apiPort, apiListener := e2eReservePort(t)
	fixture.rotPort = rotPort
	fixture.udpPort = udpPort
	fixture.apiPort = apiPort

	config := e2eConfig(fixture, rotPort, apiPort)
	raw, err := json.MarshalIndent(config, "", "  ")
	require.NoError(t, err)
	fixture.cfgPath = filepath.Join(dir, "config.json")
	require.NoError(t, os.WriteFile(fixture.cfgPath, raw, 0o600))

	// Release the reservations immediately before the core binds them.
	require.NoError(t, rotListener.Close())
	require.NoError(t, udpListener.Close())
	require.NoError(t, apiListener.Close())

	for _, sub := range []string{"home", "xdg-config", "xdg-cache", "tmp"} {
		require.NoError(t, os.MkdirAll(filepath.Join(dir, sub), 0o700))
	}

	// exec.CommandContext with a never-canceled context: the fixture owns the
	// core's lifecycle itself (stop/restart by exact PID), and a canceling
	// context would change who kills the process.
	fixture.core = exec.CommandContext(context.Background(), e2eXrayBin, "run", "-c", fixture.cfgPath)
	fixture.core.Env = append(os.Environ(),
		"HOME="+filepath.Join(dir, "home"),
		"XDG_CONFIG_HOME="+filepath.Join(dir, "xdg-config"),
		"XDG_CACHE_HOME="+filepath.Join(dir, "xdg-cache"),
		"TMPDIR="+filepath.Join(dir, "tmp"),
		"GOENV=off",
	)
	fixture.core.Stdout = fixture.stderr
	fixture.core.Stderr = fixture.stderr
	require.NoError(t, fixture.core.Start())
	go func() { fixture.coreDone <- fixture.core.Wait() }()

	fixture.client = hotapply.NewClient(e2eXrayBin, fixture.apiPort)
	deadline := time.Now().Add(20 * time.Second)
	for {
		select {
		case err := <-fixture.coreDone:
			t.Fatalf("core exited before the API answered: %v\n%s", err, fixture.stderr.tail())
		default:
		}
		probeCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		err := fixture.client.Reachable(probeCtx)
		cancel()
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("core API did not answer within 20s: %v\n%s", err, fixture.stderr.tail())
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fixture
}

// e2eConfig renders the e2e fixture tree (design §6): the slot HTTP inbound with array
// accounts, two http outbounds over the fake TCP exits, the internal SOCKS UDP
// relay inbound (in-rot-udp) with the same accounts, two SOCKS outbounds over
// the fake UDP exits, two no-match slot balancers with a block fallback, two
// user-scoped slot rules covering both inbounds, the pool observatory (required
// by leastLoad with fallbackTag) and the API inbound.
func e2eConfig(fixture *e2eFixture, rotPort, apiPort int) map[string]any {
	slots := len(fixture.exits)
	accounts := make([]any, 0, slots)
	for index := range slots {
		accounts = append(accounts, map[string]any{
			"user": slotUser(index),
			"pass": deriveSlotPassword(fixture.secret, index),
		})
	}

	outbounds := make([]any, 0, 1+len(fixture.exits)+len(fixture.udpExits))
	outbounds = append(outbounds, map[string]any{"tag": "block", "protocol": "blackhole"})
	for _, exit := range fixture.exits {
		outbounds = append(outbounds, map[string]any{
			"tag":      exit.tag,
			"protocol": "http",
			"settings": map[string]any{
				"servers": []any{map[string]any{"address": "127.0.0.1", "port": exit.port}},
			},
		})
	}
	for _, exit := range fixture.udpExits {
		outbounds = append(outbounds, map[string]any{
			"tag":      exit.tag,
			"protocol": "socks",
			"settings": map[string]any{
				"servers": []any{map[string]any{"address": "127.0.0.1", "port": exit.port()}},
			},
		})
	}

	balancers := make([]any, 0, slots)
	rules := make([]any, 0, slots+1)
	rules = append(rules, map[string]any{
		"type":        "field",
		"inboundTag":  []any{"api-in"},
		"outboundTag": "api",
	})
	for index := range slots {
		balancers = append(balancers, map[string]any{
			"tag":         slotBalancer("rot_", index),
			"selector":    []any{"rot-no-live-tag"},
			"fallbackTag": "block",
			"strategy": map[string]any{
				"type": "leastLoad",
				"settings": map[string]any{
					"expected":  1,
					"tolerance": 0.2,
				},
			},
		})
		rules = append(rules, map[string]any{
			"type":        "field",
			"inboundTag":  []any{"in-rot", "in-rot-udp"},
			"user":        []any{slotUser(index)},
			"balancerTag": slotBalancer("rot_", index),
			"ruleTag":     "rot-slot-" + strconv.Itoa(index),
		})
	}

	return map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"api": map[string]any{
			"tag":      "api",
			"services": []any{"HandlerService", "RoutingService"},
		},
		"inbounds": []any{
			map[string]any{
				"tag":      "in-rot",
				"listen":   "127.0.0.1",
				"port":     rotPort,
				"protocol": "http",
				"settings": map[string]any{"accounts": accounts},
			},
			map[string]any{
				"tag":      "in-rot-udp",
				"listen":   "127.0.0.1",
				"port":     fixture.udpPort,
				"protocol": "socks",
				"settings": map[string]any{
					"auth":     "password",
					"udp":      true,
					"accounts": accounts,
				},
			},
			map[string]any{
				"tag":      "api-in",
				"listen":   "127.0.0.1",
				"port":     apiPort,
				"protocol": "dokodemo-door",
				"settings": map[string]any{"address": "127.0.0.1"},
			},
		},
		"outbounds": outbounds,
		"routing": map[string]any{
			"balancers": balancers,
			"rules":     rules,
		},
		"observatory": map[string]any{
			"subjectSelector":   []any{"pool-"},
			"probeInterval":     "1m0s",
			"enableConcurrency": true,
		},
	}
}

func (f *e2eFixture) stop() {
	f.stopOnce.Do(func() {
		if f.core != nil && f.core.Process != nil {
			_ = f.core.Process.Kill()
		}
		select {
		case coreErr := <-f.coreDone:
			_ = coreErr // the core's exit status during teardown is not actionable
		case <-time.After(5 * time.Second):
		}
		for _, exit := range f.exits {
			if exit != nil {
				exit.close()
			}
		}
		for _, exit := range f.udpExits {
			if exit != nil {
				exit.close()
			}
		}
		if f.echo != nil {
			_ = f.echo.Close()
		}
	})
}

// restart stops the fixture's own core by its exact PID and respawns it with
// the same config, waiting for the API to answer again. The respawn re-reads
// the on-disk config, so every in-core balancer override dies with the old
// process — the precondition the generation re-apply exists for.
func (f *e2eFixture) restart(t *testing.T) {
	t.Helper()
	if f.core == nil || f.core.Process == nil {
		t.Fatal("restart before the first start")
	}
	oldPID := f.core.Process.Pid
	_ = f.core.Process.Kill()
	select {
	case coreErr := <-f.coreDone:
		_ = coreErr // the kill result is checked by the API probe below
	case <-time.After(5 * time.Second):
		t.Fatalf("old core pid %d did not exit within 5s\n%s", oldPID, f.stderr.tail())
	}

	// exec.CommandContext with a never-canceled context: the fixture owns the
	// core's lifecycle itself (stop/restart by exact PID), and a canceling
	// context would change who kills the process.
	cmd := exec.CommandContext(context.Background(), e2eXrayBin, "run", "-c", f.cfgPath)
	cmd.Env = append(os.Environ(),
		"HOME="+filepath.Join(f.dir, "home"),
		"XDG_CONFIG_HOME="+filepath.Join(f.dir, "xdg-config"),
		"XDG_CACHE_HOME="+filepath.Join(f.dir, "xdg-cache"),
		"TMPDIR="+filepath.Join(f.dir, "tmp"),
		"GOENV=off",
	)
	cmd.Stdout = f.stderr
	cmd.Stderr = f.stderr
	require.NoError(t, cmd.Start())
	f.core = cmd
	f.coreDone = make(chan error, 1)
	go func() { f.coreDone <- cmd.Wait() }()

	deadline := time.Now().Add(20 * time.Second)
	for {
		select {
		case err := <-f.coreDone:
			t.Fatalf("core exited before the API answered after the restart: %v\n%s", err, f.stderr.tail())
		default:
		}
		probeCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		err := f.client.Reachable(probeCtx)
		cancel()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("core API did not answer within 20s after the restart: %v\n%s", err, f.stderr.tail())
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// e2eRequirePinnedCore makes the fixture honest: absent binary and a
// different pinned version skip (the E2E is tag-gated and local-only), never
// silently run against an unverified core.
func e2eRequirePinnedCore(t *testing.T) {
	t.Helper()
	info, err := os.Stat(e2eXrayBin)
	if err != nil || info.Mode()&0o111 == 0 {
		t.Skipf("pinned core %s is not executable: %v", e2eXrayBin, err)
	}
	versionCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	output, err := exec.CommandContext(versionCtx, e2eXrayBin, "version").CombinedOutput()
	require.NoError(t, err, "xray version failed: %s", output)
	if !strings.Contains(string(output), e2ePinnedVersion) {
		t.Skipf("E2E pins Xray %s, found: %s", e2ePinnedVersion, e2eFirstLine(string(output)))
	}
}

func e2eFirstLine(value string) string {
	line, _, _ := strings.Cut(value, "\n")
	return line
}

// e2eRequest drives one proxied GET through the slot's inbound identity. The
// destination host never resolves: the exit answers locally, so the only
// network legs are the loopback hops the fixture owns.
// e2eUDPExit is one fake SOCKS5 UDP exit: a TCP control listener that answers
// UDP ASSOCIATE and a UDP relay socket bound to a distinct loopback address.
// Every payload is forwarded to the shared UDP echo, which reports the source
// address it observed, so the test can prove which exit carried the flow.
type e2eUDPExit struct {
	id       string
	tag      string
	bindIP   net.IP
	listener net.Listener
	echo     *net.UDPAddr
	closed   chan struct{}
	once     sync.Once
}

// e2eNewUDPExit binds the control listener and starts the accept loop.
func e2eNewUDPExit(t *testing.T, id, tag string, bindIP net.IP, echo *net.UDPAddr) *e2eUDPExit {
	t.Helper()
	var lc net.ListenConfig
	listener, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	exit := &e2eUDPExit{id: id, tag: tag, bindIP: bindIP, listener: listener, echo: echo, closed: make(chan struct{})}
	t.Cleanup(exit.close)
	go exit.serve()
	return exit
}

// port is the control listener's TCP port, the address Xray's SOCKS outbound
// connects to.
func (e *e2eUDPExit) port() int { return e.listener.Addr().(*net.TCPAddr).Port }

func (e *e2eUDPExit) close() {
	e.once.Do(func() {
		close(e.closed)
		_ = e.listener.Close()
	})
}

func (e *e2eUDPExit) serve() {
	for {
		conn, err := e.listener.Accept()
		if err != nil {
			return
		}
		go e.associate(conn)
	}
}

// associate performs the SOCKS5 method negotiation and the UDP ASSOCIATE
// exchange, then relays datagrams until the control connection closes.
func (e *e2eUDPExit) associate(control net.Conn) {
	defer func() { _ = control.Close() }()
	if err := e2eSocksGreeting(control); err != nil {
		return
	}
	command, _, err := e2eSocksRequest(control)
	if err != nil || command != 0x03 {
		return
	}
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: e.bindIP, Port: 0})
	if err != nil {
		return
	}
	defer func() { _ = relay.Close() }()
	local := relay.LocalAddr().(*net.UDPAddr)
	reply := []byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	copy(reply[4:8], e.bindIP.To4())
	binary.BigEndian.PutUint16(reply[8:], uint16(local.Port))
	if _, err := control.Write(reply); err != nil {
		return
	}
	controlClosed := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, control)
		close(controlClosed)
	}()
	go func() {
		select {
		case <-controlClosed:
			_ = relay.Close()
		case <-e.closed:
			_ = relay.Close()
		}
	}()
	e.relay(relay)
}

// relay moves payloads between the SOCKS5 UDP encapsulation and the echo. The
// echo address identifies replies; every other datagram is a client request
// whose source becomes the reply destination.
func (e *e2eUDPExit) relay(relay *net.UDPConn) {
	buffer := make([]byte, 65535)
	var client *net.UDPAddr
	for {
		n, source, err := relay.ReadFromUDP(buffer)
		if err != nil {
			return
		}
		if source.Port == e.echo.Port && source.IP.Equal(e.echo.IP) {
			if client == nil {
				continue
			}
			if err := writeUDP(relay, e2eEncapsulate(source, buffer[:n]), client); err != nil {
				return
			}
			continue
		}
		payload, target, ok := e2eDecapsulate(buffer[:n])
		if !ok {
			continue
		}
		client = source
		if err := writeUDP(relay, payload, target); err != nil {
			return
		}
	}
}

func writeUDP(conn *net.UDPConn, payload []byte, dst *net.UDPAddr) error {
	_, err := conn.WriteToUDP(payload, dst)
	return err
}

// e2eSocksGreeting accepts the no-auth method (the fixture exits are local and
// unauthenticated; the outer in-rot-udp inbound carries the slot identity).
func e2eSocksGreeting(control net.Conn) error {
	header := make([]byte, 2)
	if _, err := io.ReadFull(control, header); err != nil {
		return err
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(control, methods); err != nil {
		return err
	}
	_, err := control.Write([]byte{0x05, 0x00})
	return err
}

// e2eSocksRequest decodes one SOCKS5 request and returns its command and
// destination.
func e2eSocksRequest(control net.Conn) (byte, *net.UDPAddr, error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(control, header); err != nil {
		return 0, nil, err
	}
	host, err := e2eReadSocksHost(control, header[3])
	if err != nil {
		return 0, nil, err
	}
	port := make([]byte, 2)
	if _, err := io.ReadFull(control, port); err != nil {
		return 0, nil, err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return 0, nil, fmt.Errorf("e2e socks request: unresolved host %q", host)
	}
	return header[1], &net.UDPAddr{IP: ip, Port: int(binary.BigEndian.Uint16(port))}, nil
}

func e2eReadSocksHost(control net.Conn, atyp byte) (string, error) {
	switch atyp {
	case 0x01:
		raw := make([]byte, net.IPv4len)
		if _, err := io.ReadFull(control, raw); err != nil {
			return "", err
		}
		return net.IP(raw).String(), nil
	case 0x04:
		raw := make([]byte, net.IPv6len)
		if _, err := io.ReadFull(control, raw); err != nil {
			return "", err
		}
		return net.IP(raw).String(), nil
	case 0x03:
		length := make([]byte, 1)
		if _, err := io.ReadFull(control, length); err != nil {
			return "", err
		}
		raw := make([]byte, int(length[0]))
		if _, err := io.ReadFull(control, raw); err != nil {
			return "", err
		}
		return string(raw), nil
	default:
		return "", fmt.Errorf("e2e socks request: unsupported address type %#x", atyp)
	}
}

// e2eEncapsulate prefixes a payload with the SOCKS5 UDP request header for dst.
func e2eEncapsulate(dst *net.UDPAddr, payload []byte) []byte {
	frame := make([]byte, 0, 4+len(dst.IP)+2+len(payload))
	frame = append(frame, 0, 0, 0)
	if ip4 := dst.IP.To4(); ip4 != nil {
		frame = append(frame, 0x01)
		frame = append(frame, ip4...)
	} else {
		frame = append(frame, 0x04)
		frame = append(frame, dst.IP.To16()...)
	}
	frame = binary.BigEndian.AppendUint16(frame, uint16(dst.Port))
	return append(frame, payload...)
}

// e2eDecapsulate strips the SOCKS5 UDP request header. Fragmented datagrams
// are dropped, mirroring the real proxy.
func e2eDecapsulate(frame []byte) ([]byte, *net.UDPAddr, bool) {
	if len(frame) < 4 || frame[0] != 0 || frame[1] != 0 || frame[2] != 0 {
		return nil, nil, false
	}
	offset := 4
	var ip net.IP
	switch frame[3] {
	case 0x01:
		if len(frame) < offset+net.IPv4len+2 {
			return nil, nil, false
		}
		ip = net.IP(frame[offset : offset+net.IPv4len])
		offset += net.IPv4len
	case 0x04:
		if len(frame) < offset+net.IPv6len+2 {
			return nil, nil, false
		}
		ip = net.IP(frame[offset : offset+net.IPv6len])
		offset += net.IPv6len
	case 0x03:
		if len(frame) < offset+1 {
			return nil, nil, false
		}
		hostLength := int(frame[offset])
		offset++
		if len(frame) < offset+hostLength+2 {
			return nil, nil, false
		}
		host := string(frame[offset : offset+hostLength])
		offset += hostLength
		parsed := net.ParseIP(host)
		if parsed == nil {
			return nil, nil, false
		}
		ip = parsed
	default:
		return nil, nil, false
	}
	port := int(binary.BigEndian.Uint16(frame[offset : offset+2]))
	return frame[offset+2:], &net.UDPAddr{IP: ip, Port: port}, true
}

// e2eNewEcho starts the shared UDP echo. Its reply names the source address it
// observed and repeats the request payload.
func e2eNewEcho(t *testing.T) (*net.UDPConn, *net.UDPAddr) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, source, readErr := conn.ReadFromUDP(buffer)
			if readErr != nil {
				return
			}
			reply := fmt.Sprintf("exit=%s;echo=%s", source.IP.String(), buffer[:n])
			_, _ = conn.WriteToUDP([]byte(reply), source)
		}
	}()
	return conn, conn.LocalAddr().(*net.UDPAddr)
}

// e2eNewClosedPortExit reserves a loopback port and closes it so the xray
// outbound sees a local connect failure. The assay proxy's tunnel to xray still
// handshakes (HTTP 200 Connection Established from in-rot); the upstream exit
// then produces no first response byte and xray closes the tunnel.
func e2eNewClosedPortExit(t *testing.T, tag string) (string, int) {
	t.Helper()
	var lc net.ListenConfig
	for range 100 {
		listener, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			continue
		}
		port := listener.Addr().(*net.TCPAddr).Port
		if port >= e2eReservedPortLow && port <= e2eReservedPortHigh {
			_ = listener.Close()
			continue
		}
		_ = listener.Close()
		return tag, port
	}
	t.Fatalf("no free loopback port outside %d-%d", e2eReservedPortLow, e2eReservedPortHigh)
	return "", 0
}

func TestClosedPortExitFailsAfterHandshakeE2E(t *testing.T) {
	e2eRequirePinnedCore(t)

	// The test-owned temp dir lands wherever TMPDIR points; the machine test
	// rules pin TMPDIR away from the /tmp tmpfs.
	dir := t.TempDir()

	fixture := &e2eFixture{
		dir:      dir,
		stderr:   &e2eTailBuffer{},
		coreDone: make(chan error, 1),
	}
	t.Cleanup(func() { fixture.stop() })

	fixture.secretPath = filepath.Join(dir, "rotate", "slot.secret")
	var err error
	fixture.secret, err = loadOrCreateSlotSecret(fixture.secretPath)
	require.NoError(t, err)

	// Slot 0 points at a closed local port. Whether xray surfaces this as a
	// connect-stage/local failure or as a no-first-byte close depends on the
	// pinned core's transport details; either way the proxy must not strand the
	// hit when a healthy slot exists. Slot 1 is a healthy exit.
	fixture.exits = make([]*e2eExit, 2)
	fixture.udpExits = make([]*e2eUDPExit, 2)
	closedTag, closedPort := e2eNewClosedPortExit(t, "pool-dead-01")
	fixture.exits[0] = &e2eExit{id: "dead-01", tag: closedTag, port: closedPort}
	fixture.exits[1] = e2eNewExit(t, "exit-02", "pool-test-02")
	fixture.echo, fixture.echoAddr = e2eNewEcho(t)
	fixture.udpExits[0] = e2eNewUDPExit(t, "udp-exit-01", "pool-udp-01", net.IPv4(127, 0, 0, 2), fixture.echoAddr)
	fixture.udpExits[1] = e2eNewUDPExit(t, "udp-exit-02", "pool-udp-02", net.IPv4(127, 0, 0, 3), fixture.echoAddr)

	rotPort, rotListener := e2eReservePort(t)
	udpPort, udpListener := e2eReservePort(t)
	apiPort, apiListener := e2eReservePort(t)
	fixture.rotPort = rotPort
	fixture.udpPort = udpPort
	fixture.apiPort = apiPort

	// Build config with the dead exit as first outbound target.
	config := e2eConfig(fixture, rotPort, apiPort)
	// Replace first healthy exit outbound with dead closed-port outbound.
	outbounds := config["outbounds"].([]any)
	for i, out := range outbounds {
		m, ok := out.(map[string]any)
		if !ok || m["tag"] != closedTag {
			continue
		}
		m["settings"] = map[string]any{"servers": []any{map[string]any{"address": "127.0.0.1", "port": closedPort}}}
		outbounds[i] = m
	}
	config["outbounds"] = outbounds

	raw, err := json.MarshalIndent(config, "", "  ")
	require.NoError(t, err)
	fixture.cfgPath = filepath.Join(dir, "config.json")
	require.NoError(t, os.WriteFile(fixture.cfgPath, raw, 0o600))

	require.NoError(t, rotListener.Close())
	require.NoError(t, udpListener.Close())
	require.NoError(t, apiListener.Close())

	for _, sub := range []string{"home", "xdg-config", "xdg-cache", "tmp"} {
		require.NoError(t, os.MkdirAll(filepath.Join(dir, sub), 0o700))
	}

	// exec.CommandContext with a never-canceled context: the fixture owns the
	// core's lifecycle itself (stop/restart by exact PID), and a canceling
	// context would change who kills the process.
	fixture.core = exec.CommandContext(context.Background(), e2eXrayBin, "run", "-c", fixture.cfgPath)
	fixture.core.Env = append(os.Environ(),
		"HOME="+filepath.Join(dir, "home"),
		"XDG_CONFIG_HOME="+filepath.Join(dir, "xdg-config"),
		"XDG_CACHE_HOME="+filepath.Join(dir, "xdg-cache"),
		"TMPDIR="+filepath.Join(dir, "tmp"),
		"GOENV=off",
	)
	fixture.core.Stdout = fixture.stderr
	fixture.core.Stderr = fixture.stderr
	require.NoError(t, fixture.core.Start())
	go func() { fixture.coreDone <- fixture.core.Wait() }()

	fixture.client = hotapply.NewClient(e2eXrayBin, fixture.apiPort)
	deadline := time.Now().Add(20 * time.Second)
	for {
		select {
		case err := <-fixture.coreDone:
			t.Fatalf("core exited before the API answered: %v\n%s", err, fixture.stderr.tail())
		default:
		}
		probeCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		err := fixture.client.Reachable(probeCtx)
		cancel()
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("core API did not answer within 20s: %v\n%s", err, fixture.stderr.tail())
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Configure both slots to pin to dead and healthy exits respectively.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	require.NoError(t, fixture.client.OverrideBalancerTarget(ctx, "rot_0", "pool-dead-01"))
	require.NoError(t, fixture.client.OverrideBalancerTarget(ctx, "rot_1", "pool-test-02"))

	var logs safeLog
	engine, err := New(EngineConfig{Slots: 2, Mode: ModePerHit, BalancerPrefix: "rot_", Selector: pool.Selector{Service: pool.ServiceAll}, SecretFile: fixture.secretPath, FirstByteTimeout: 2 * time.Second, RepinInterval: 10 * time.Second}, EngineDeps{Core: HotapplyCore{Client: fixture.client}, Clock: realClock{}, LogOut: &logs})
	require.NoError(t, err)
	engine.Update(&model.Selection{Nodes: []model.SelectedNode{{Tag: "pool-dead-01", Key: "dead", RTTMs: 1}, {Tag: "pool-test-02", Key: "ok", RTTMs: 2}}}, nil, []string{"pool-dead-01", "pool-test-02"})
	require.NoError(t, engine.ReapplyPins(ctx))

	srv := NewServer(engine, ServerOptions{LogOut: &logs, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", strconv.Itoa(fixture.rotPort)))
	}})
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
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

	proxyURL := &url.URL{Scheme: "http", Host: ln.Addr().String(), User: url.UserPassword(slotUser(0), deriveSlotPassword(fixture.secret, 0))}
	transport := &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 20 * time.Second}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://example.test/exit", nil)
	require.NoError(t, err)
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)

	t.Logf("status=%d exit=%q body=%q log=%q slots=%+v", resp.StatusCode, resp.Header.Get("X-Exit"), string(body), logs.String(), engine.LiveSlots())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unexpected status; log=%s", logs.String())
	}
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "exit-02", resp.Header.Get("X-Exit"))
	assert.Equal(t, "exit-02", string(body))
}

// TestPinsReappliedAfterCoreRestartE2E pins the §4.4 re-apply contract end to
// end: a core restart drops the in-core balancer overrides (the respawn reads
// the on-disk config), hits fail closed on the block fallback, and the
// engine's explicit re-apply — the call the supervisor drives from the core
// manager's generation signal — restores the pinned exits.
func TestPinsReappliedAfterCoreRestartE2E(t *testing.T) {
	fixture := e2eNewFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var logs safeLog
	engine, err := New(EngineConfig{
		Slots:            2,
		Mode:             ModePerHit,
		BalancerPrefix:   "rot_",
		Selector:         pool.Selector{Service: pool.ServiceAll},
		SecretFile:       fixture.secretPath,
		FirstByteTimeout: 2 * time.Second,
		RepinInterval:    10 * time.Second,
	}, EngineDeps{Core: HotapplyCore{Client: fixture.client}, Clock: realClock{}, LogOut: &logs})
	require.NoError(t, err)
	engine.Update(&model.Selection{Nodes: []model.SelectedNode{
		{Tag: "pool-test-01", Key: "a", RTTMs: 1},
		{Tag: "pool-test-02", Key: "b", RTTMs: 2},
	}}, nil, []string{"pool-test-01", "pool-test-02"})
	require.NoError(t, engine.ReapplyPins(ctx))

	// The proxy in front of the engine, wired exactly like the production
	// supervisor: the server dials the fixture core's slot inbound.
	srv := NewServer(engine, ServerOptions{LogOut: &logs, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", strconv.Itoa(fixture.rotPort)))
	}})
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

	// hit drives one plain-HTTP GET through the engine-backed server. Per-hit
	// rotation means consecutive hits alternate slots, so the assertion is on
	// the pinned exit set, never on one slot.
	hit := func() (int, string, error) {
		proxyURL := &url.URL{Scheme: "http", Host: ln.Addr().String()}
		transport := &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, Timeout: 20 * time.Second}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://example.test/exit", nil)
		if err != nil {
			return 0, "", err
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, "", err
		}
		defer func() { _ = resp.Body.Close() }()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode, resp.Header.Get("X-Exit"), nil
	}

	// Pins live: the hit leaves through one of the pinned exits.
	status, exitHeader, err := hit()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, status)
	assert.Contains(t, []string{"exit-01", "exit-02"}, exitHeader)

	// The restart kills the in-core overrides with the old process.
	fixture.restart(t)

	// Without the re-apply the balancer has no override and falls back to
	// block: the hit fails closed instead of leaving through any exit.
	status, _, err = hit()
	require.NoError(t, err)
	require.Equal(t, http.StatusServiceUnavailable, status,
		"the hit must fail closed while the pins are gone; engine log=%s", logs.String())

	// The explicit re-apply restores the pinned exits.
	require.NoError(t, engine.ReapplyPins(ctx))
	status, exitHeader, err = hit()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, status)
	assert.Contains(t, []string{"exit-01", "exit-02"}, exitHeader)
}
