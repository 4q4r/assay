//go:build e2e

package rotate

import (
	"context"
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
	"testing"
	"time"

	"assay/internal/hotapply"

	"github.com/stretchr/testify/require"
)

// The pinned core and the reserved port band (design §19.4). The band belongs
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
// upstream identity.
type e2eExit struct {
	id       string
	tag      string
	port     int
	upstream *httptest.Server
	proxy    *httptest.Server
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
// killed by exact PID.
type e2eFixture struct {
	dir        string
	cfgPath    string
	secret     []byte
	secretPath string
	rotPort    int
	udpPort    int
	apiPort    int
	exits      [2]*e2eExit
	udpExits   [2]*e2eUDPExit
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
	for range 100 {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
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
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Exit", id)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, id)
	}))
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
	t.Cleanup(proxyServer.Close)

	proxyURL, err := url.Parse(proxyServer.URL)
	require.NoError(t, err)
	port, err := strconv.Atoi(proxyURL.Port())
	require.NoError(t, err)
	require.False(t, port >= e2eReservedPortLow && port <= e2eReservedPortHigh,
		"fake exit port %d is inside the reserved wave band", port)

	return &e2eExit{id: id, tag: tag, port: port, upstream: upstream, proxy: proxyServer}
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
	upstreamConn, err := net.Dial("tcp", upstreamHost)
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
// the config, starts `xray run` and waits for the API to answer.
func e2eNewFixture(t *testing.T) *e2eFixture {
	t.Helper()
	e2eRequirePinnedCore(t)

	base := e2eCacheDir(t)
	dir, err := os.MkdirTemp(base, "run-*")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	fixture := &e2eFixture{
		dir:      dir,
		stderr:   &e2eTailBuffer{},
		coreDone: make(chan error, 1),
	}
	t.Cleanup(func() { fixture.stop() })

	fixture.secretPath = filepath.Join(dir, "rotate", "slot.secret")
	fixture.secret, err = loadOrCreateSlotSecret(fixture.secretPath)
	require.NoError(t, err)
	require.Len(t, fixture.secret, slotSecretBytes)

	fixture.exits[0] = e2eNewExit(t, "exit-01", "pool-test-01")
	fixture.exits[1] = e2eNewExit(t, "exit-02", "pool-test-02")
	fixture.echo, fixture.echoAddr = e2eNewEcho(t)
	// The two UDP exits bind distinct loopback source addresses, so the echo
	// observes which exit carried the flow (design §19.4).
	fixture.udpExits[0] = e2eNewUDPExit(t, "udp-exit-01", "pool-udp-01", net.IPv4(127, 0, 0, 2), fixture.echoAddr)
	fixture.udpExits[1] = e2eNewUDPExit(t, "udp-exit-02", "pool-udp-02", net.IPv4(127, 0, 0, 3), fixture.echoAddr)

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

	fixture.core = exec.Command(e2eXrayBin, "run", "-c", fixture.cfgPath)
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

// e2eConfig renders the §19.4 fixture tree: the slot HTTP inbound with array
// accounts, two http outbounds over the fake TCP exits, the internal SOCKS UDP
// relay inbound (in-rot-udp) with the same accounts, two SOCKS outbounds over
// the fake UDP exits, two no-match slot balancers with a block fallback, two
// user-scoped slot rules covering both inbounds, the pool observatory (required
// by leastLoad with fallbackTag) and the API inbound.
func e2eConfig(fixture *e2eFixture, rotPort, apiPort int) map[string]any {
	accounts := make([]any, 0, 2)
	for index := range 2 {
		accounts = append(accounts, map[string]any{
			"user": slotUser(index),
			"pass": deriveSlotPassword(fixture.secret, index),
		})
	}

	outbounds := []any{
		map[string]any{"tag": "block", "protocol": "blackhole"},
	}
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

	balancers := make([]any, 0, 2)
	rules := []any{
		map[string]any{
			"type":        "field",
			"inboundTag":  []any{"api-in"},
			"outboundTag": "api",
		},
	}
	for index := range 2 {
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
		case <-f.coreDone:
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
	if index := strings.IndexByte(value, '\n'); index >= 0 {
		return value[:index]
	}
	return value
}

// e2eCacheDir is the isolated fixture root under the user cache directory
// (never /tmp tmpfs, never the project tree).
func e2eCacheDir(t *testing.T) string {
	t.Helper()
	base := os.Getenv("XDG_CACHE_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		require.NoError(t, err)
		base = filepath.Join(home, ".cache")
	}
	dir := filepath.Join(base, "assay-rotate-e2e")
	require.NoError(t, os.MkdirAll(dir, 0o700))
	return dir
}

// e2eRequest drives one proxied GET through the slot's inbound identity. The
// destination host never resolves: the exit answers locally, so the only
// network legs are the loopback hops the fixture owns.
func (f *e2eFixture) e2eRequest(slot *Slot) (status int, exitHeader, body string, err error) {
	proxyURL := &url.URL{
		Scheme: "http",
		Host:   fmt.Sprintf("127.0.0.1:%d", f.rotPort),
		User:   url.UserPassword(slot.User, slot.Pass),
	}
	transport := &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}

	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://example.test/exit", nil)
	if err != nil {
		return 0, "", "", err
	}
	response, err := client.Do(request)
	if err != nil {
		return 0, "", "", err
	}
	defer response.Body.Close()
	raw, readErr := io.ReadAll(response.Body)
	return response.StatusCode, response.Header.Get("X-Exit"), string(raw), readErr
}
