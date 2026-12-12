package rotate

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"assay/internal/config"
	"assay/internal/mimicry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mimicryConfig returns the proxy config with capture replay enabled.
func mimicryConfig(t *testing.T, h2 bool, policy string) config.RotateConfig {
	t.Helper()
	cfg := testProxyConfig()
	cfg.Mimicry = config.RotateMimicryConfig{
		Enabled:         true,
		H2:              h2,
		OnReplayFailure: policy,
	}
	return cfg
}

// familyShim overrides the captured family, letting an integration test drive
// the browser-family h2 shaper with a Go crypto/tls client. The capture bytes
// stay the real client hello; only the unit-tested classification is pinned.
type familyShim struct {
	mimicry.Shim

	family string
}

func (s *familyShim) Capture(conn net.Conn) (*mimicry.Capture, error) {
	capture, err := s.Shim.Capture(conn)
	if err != nil {
		return nil, err
	}
	capture.Family = s.family
	return capture, nil
}

// verdictShim overrides the capture verdict so a policy seam can be exercised
// with a real, replayable hello: the bytes fed back to tls.Server are the
// client's own, only the classification the policy reads is pinned.
type verdictShim struct {
	mimicry.Shim

	verdict string
}

func (s *verdictShim) Capture(conn net.Conn) (*mimicry.Capture, error) {
	capture, err := s.Shim.Capture(conn)
	if err != nil {
		return nil, err
	}
	capture.Verdict = s.verdict
	return capture, nil
}

// h2Spy counts shaped h2 attempts without changing behaviour.
type h2Spy struct {
	mimicry.Shim

	calls atomic.Int64
}

//nolint:ireturn // the spy forwards the H2Client contract unchanged.
func (s *h2Spy) H2Client(capture *mimicry.Capture) (mimicry.H2Client, error) {
	s.calls.Add(1)
	return s.Shim.H2Client(capture)
}

// replayRecorder records every capture and every replay request.
type replayRecorder struct {
	mimicry.Shim

	mu       sync.Mutex
	captures int
	replays  []*mimicry.Capture
}

func (r *replayRecorder) Capture(conn net.Conn) (*mimicry.Capture, error) {
	capture, err := r.Shim.Capture(conn)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	r.captures++
	r.mu.Unlock()
	return capture, nil
}

func (r *replayRecorder) ReplayDial(
	ctx context.Context,
	capture *mimicry.Capture,
	target string,
	tunnel net.Conn,
) (net.Conn, error) {
	r.mu.Lock()
	r.replays = append(r.replays, capture)
	r.mu.Unlock()
	return r.Shim.ReplayDial(ctx, capture, target, tunnel)
}

// pipelinedTLSConn writes the CONNECT head and the first client flight in one
// write and strips the CONNECT response before TLS reads. It reproduces a
// client that pipelines CONNECT and ClientHello (R70).
type pipelinedTLSConn struct {
	net.Conn

	preface   []byte
	writeOnce sync.Once
	writeErr  error
	readOnce  sync.Once
	status    int
	readErr   error
	br        *bufio.Reader
}

func (c *pipelinedTLSConn) Write(p []byte) (int, error) {
	first := false
	c.writeOnce.Do(func() {
		first = true
		combined := append(append([]byte(nil), c.preface...), p...)
		_, c.writeErr = c.Conn.Write(combined)
	})
	if !first {
		// Later flights (the client Finished, application data) are ordinary
		// writes: only the CONNECT preface was prepended to the first one.
		return c.Conn.Write(p)
	}
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	return len(p), nil
}

func (c *pipelinedTLSConn) Read(p []byte) (int, error) {
	c.readOnce.Do(func() {
		c.br = bufio.NewReader(c.Conn)
		var head *Head
		_, head, c.readErr = readRawHead(c.br)
		if c.readErr == nil {
			c.status, c.readErr = headStatus(head.Line)
		}
	})
	if c.readErr != nil {
		return 0, c.readErr
	}
	if c.status != http.StatusOK {
		return 0, fmt.Errorf("pipelined CONNECT answered %d", c.status)
	}
	return c.br.Read(p)
}

// TestCaptureConsumesBufferedPreface pins R70: bytes the CONNECT reader
// buffered past the request head are the ClientHello. They are captured and
// fed back to tls.Server, never dropped.
func TestCaptureConsumesBufferedPreface(t *testing.T) {
	originConfig, roots, _ := newOriginTLS(t, []string{"mitm.test"}, []string{"http/1.1"})
	up := &fakeUpstream{tunnel: h1Tunnel(originConfig, nil,
		func(int, *Head, []byte) (fakeReply, bool) {
			return fakeReply{status: http.StatusOK, body: "pipelined-ok"}, true
		})}
	harness := newMITMHarness(t, mimicryConfig(t, false, ""), nil, up, roots)

	raw, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(context.Background(), "tcp", harness.addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = raw.Close() })
	require.NoError(t, raw.SetDeadline(time.Now().Add(10*time.Second)))

	conn := &pipelinedTLSConn{
		Conn:    raw,
		preface: []byte("CONNECT mitm.test:443 HTTP/1.1\r\nHost: mitm.test:443\r\n\r\n"),
	}
	tlsConn := tls.Client(conn, &tls.Config{
		RootCAs:    harness.proxyRoots,
		ServerName: "mitm.test",
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
	})
	t.Cleanup(func() { _ = tlsConn.Close() })
	require.NoError(t, tlsConn.HandshakeContext(context.Background()),
		"the buffered ClientHello must be consumed, not dropped")

	_, err = io.WriteString(tlsConn, "GET /pipelined HTTP/1.1\r\nHost: mitm.test\r\nConnection: close\r\n\r\n")
	require.NoError(t, err)
	_, status, body := readResponse(t, bufio.NewReader(tlsConn))
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, "pipelined-ok", string(body))

	logs := harness.logs.String()
	assert.NotContains(t, logs, "event=mimicry_capture_failed")
	assert.Contains(t, logs, "event=intercept_enabled path=mimicry")
}

// TestCaptureReusedAcrossRotations pins §15.5: one capture is taken per client
// TCP session and the same immutable capture drives the first origin leg and
// every rotation retry.
func TestCaptureReusedAcrossRotations(t *testing.T) {
	originConfig, roots, _ := newOriginTLS(t, []string{"mitm.test"}, []string{"h2"})
	var attempts atomic.Int64
	originHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if attempts.Add(1) == 1 {
			w.Header().Set("Content-Length", "131072")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write(make([]byte, 128<<10))
			return
		}
		_, _ = io.WriteString(w, "a-ok")
	})
	up := &fakeUpstream{tunnel: h2Tunnel(originConfig, originHandler)}
	harness := newMITMHarness(t, mimicryConfig(t, false, ""),
		[]Trigger{statusTrigger(t, http.StatusServiceUnavailable)}, up, roots)
	recorder := &replayRecorder{Shim: harness.server.mimicry}
	harness.server.mimicry = recorder

	tlsConn := harness.dialMITM(t, []string{"h2"})
	clientConn := newH2ClientConn(t, tlsConn)
	status, body := h2Request(t, clientConn, "/a")
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, "a-ok", body)

	recorder.mu.Lock()
	captures := recorder.captures
	replays := append([]*mimicry.Capture(nil), recorder.replays...)
	recorder.mu.Unlock()

	assert.Equal(t, 1, captures, "the hello is captured once per client session")
	require.GreaterOrEqual(t, len(replays), 2, "the first leg and the rotation retry replays")
	for index, capture := range replays {
		require.NotNil(t, capture)
		assert.Same(t, replays[0], capture, "replay %d reuses the session capture", index)
	}
	assert.Equal(t, mimicry.VerdictReplayable, replays[0].Verdict)
}

// TestSessionCapCancelsOriginStall pins R71: an origin that accepts the tunnel
// and then stalls the TLS handshake is cut by max_session_age even when
// handshake_timeout is far longer, and the slot is released near the cap.
func TestSessionCapCancelsOriginStall(t *testing.T) {
	up := &fakeUpstream{tunnel: func(_ int, conn net.Conn, _ *bufio.Reader, _ string) {
		// Drain the client hello, answer nothing: only the session deadline can
		// end this handshake.
		_, _ = io.Copy(io.Discard, conn)
	}}
	cfg := mimicryConfig(t, false, "")
	cfg.HandshakeTimeout = config.Duration{Duration: 30 * time.Second}
	cfg.MaxSessionAge = config.Duration{Duration: 400 * time.Millisecond}
	harness := newMITMHarness(t, cfg, nil, up, nil)

	tlsConn := harness.dialMITM(t, []string{"http/1.1"})
	start := time.Now()
	_, err := io.WriteString(tlsConn, "GET /stalled HTTP/1.1\r\nHost: mitm.test\r\nConnection: close\r\n\r\n")
	require.NoError(t, err)
	// The absolute session cap can expire while the origin handshake is being
	// verified, before the request is read: either a classified 502 or a cut
	// connection is correct. The stall itself must end at the cap, not at the
	// 30 s handshake_timeout.
	if _, _, readErr := readRawHead(bufio.NewReader(tlsConn)); readErr != nil {
		t.Logf("raw head read ended: %v", readErr)
	}
	elapsed := time.Since(start)

	assert.GreaterOrEqual(t, elapsed, 200*time.Millisecond, "the stall lasted until the session cap")
	assert.Less(t, elapsed, 5*time.Second,
		"handshake_timeout is 30s; only max_session_age can cut the stall")
	logs := harness.logs.String()
	assert.Contains(t, logs, "event=intercept_origin_failed")
	if !strings.Contains(logs, "i/o timeout") && !strings.Contains(logs, "context deadline exceeded") {
		assert.Failf(t, "cut classification", "expected a deadline classification, logs:\n%s", logs)
	}

	require.Eventually(t, func() bool {
		return harness.engine.counters.Releases.Load() == 1
	}, 5*time.Second, 10*time.Millisecond, "the capped session released its slot")
	assert.Less(t, time.Since(start), 5*time.Second, "the slot came back near the cap")
}

// TestNonH2CapturedALPNFailsLoud pins R68: an origin that selects a non-h2
// protocol other than the one the client offered alone is a classified
// failure, never a silent HTTP/1.1 downgrade.
func TestNonH2CapturedALPNFailsLoud(t *testing.T) {
	originConfig, roots, recorder := newOriginTLS(t, []string{"mitm.test"}, []string{"http/1.1"})
	up := &fakeUpstream{tunnel: h1Tunnel(originConfig,
		func(conn *tls.Conn) { recorder.recordNegotiated(conn.ConnectionState().NegotiatedProtocol) },
		func(int, *Head, []byte) (fakeReply, bool) {
			return fakeReply{status: http.StatusOK, body: "must-not-run"}, true
		})}
	harness := newMITMHarness(t, mimicryConfig(t, false, ""), nil, up, roots)

	tlsConn := harness.dialMITM(t, []string{"h2", "http/1.1"})
	clientConn := newH2ClientConn(t, tlsConn)
	status, body := h2Request(t, clientConn, "/alpn")
	assert.Equal(t, http.StatusBadGateway, status)
	assert.Empty(t, body)

	assert.Equal(t, []string{"h2", "http/1.1"}, recorder.lastOffered(),
		"the captured ALPN list is offered verbatim")
	assert.Equal(t, "http/1.1", recorder.lastNegotiated())
	_, _, heads := up.counters()
	assert.Zero(t, heads, "no request reaches the origin behind a rejected ALPN")
	logs := harness.logs.String()
	assert.Contains(t, logs, "event=intercept_origin_failed")
	assert.Contains(t, logs, "alpn", "the failure is classified as ALPN")
	assert.Contains(t, logs, "captured=[h2 http/1.1] negotiated=\"http/1.1\"")
}

// TestReplayFailPolicy502 pins §15.5 step 6: on_replay_failure = "fail" answers
// a non-replayable capture with a classified 502 and never dials the origin
// TLS handshake.
func TestReplayFailPolicy502(t *testing.T) {
	originConfig, roots, recorder := newOriginTLS(t, []string{"mitm.test"}, []string{"h2"})
	up := &fakeUpstream{tunnel: h2Tunnel(originConfig, http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "must-not-run")
		}))}
	harness := newMITMHarness(t, mimicryConfig(t, false, mimicry.PolicyFail), nil, up, roots)
	harness.server.mimicry = &verdictShim{Shim: harness.server.mimicry, verdict: mimicry.VerdictPSK}

	tlsConn := harness.dialMITM(t, []string{"h2"})
	clientConn := newH2ClientConn(t, tlsConn)
	status, body := h2Request(t, clientConn, "/fail")
	assert.Equal(t, http.StatusBadGateway, status)
	assert.Empty(t, body)
	assert.Nil(t, recorder.lastOffered(), "a policy failure never starts an origin handshake")
	logs := harness.logs.String()
	assert.Contains(t, logs, "event=intercept_origin_failed")
	assert.Contains(t, logs, "verdict=psk policy=fail")
}

// TestH2DisabledUsesBaseline pins D21: the client h2 leg is negotiated inside
// MITM either way, but h2 = false keeps the Task 8 http2.Transport path. The
// shaped client is only built when h2 = true.
func TestH2DisabledUsesBaseline(t *testing.T) {
	originConfig, roots, _ := newOriginTLS(t, []string{"mitm.test"}, []string{"h2"})
	originHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "origin-ok")
	})
	up := &fakeUpstream{tunnel: h2Tunnel(originConfig, originHandler)}

	t.Run("baseline", func(t *testing.T) {
		harness := newMITMHarness(t, mimicryConfig(t, false, ""), nil, up, roots)
		spy := &h2Spy{Shim: harness.server.mimicry}
		harness.server.mimicry = spy

		tlsConn := harness.dialMITM(t, []string{"h2"})
		clientConn := newH2ClientConn(t, tlsConn)
		status, body := h2Request(t, clientConn, "/baseline")
		require.Equal(t, http.StatusOK, status)
		require.Equal(t, "origin-ok", body)
		assert.Zero(t, spy.calls.Load(), "h2 = false never builds the shaped client")
	})

	t.Run("shaped", func(t *testing.T) {
		harness := newMITMHarness(t, mimicryConfig(t, true, ""), nil, up, roots)
		spy := &h2Spy{Shim: harness.server.mimicry}
		harness.server.mimicry = &familyShim{Shim: spy, family: mimicry.FamilyChromium}

		tlsConn := harness.dialMITM(t, []string{"h2"})
		clientConn := newH2ClientConn(t, tlsConn)
		status, body := h2Request(t, clientConn, "/shaped")
		require.Equal(t, http.StatusOK, status)
		require.Equal(t, "origin-ok", body)
		assert.Equal(t, int64(1), spy.calls.Load(), "h2 = true builds the shaped client")
	})
}

// TestH2ReplayStreamIDLogged pins R72: the h2 replay log carries stream=<id>
// when observable. Go's http2.Server.ServeConn never exposes the client stream
// id to the handler, so the documented marker is "unavailable" rather than an
// invented value (see h2StreamID).
func TestH2ReplayStreamIDLogged(t *testing.T) {
	originConfig, roots, _ := newOriginTLS(t, []string{"mitm.test"}, []string{"h2"})
	var attempts atomic.Int64
	originHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if attempts.Add(1) == 1 {
			w.Header().Set("Content-Length", "131072")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write(make([]byte, 128<<10))
			return
		}
		_, _ = io.WriteString(w, "a-ok")
	})
	up := &fakeUpstream{tunnel: h2Tunnel(originConfig, originHandler)}
	harness := newMITMHarness(t, mimicryConfig(t, false, ""),
		[]Trigger{statusTrigger(t, http.StatusServiceUnavailable)}, up, roots)

	tlsConn := harness.dialMITM(t, []string{"h2"})
	clientConn := newH2ClientConn(t, tlsConn)
	status, body := h2Request(t, clientConn, "/a")
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, "a-ok", body)

	logs := harness.logs.String()
	assert.Contains(t, logs, "event=rotation_replay transport=h2")
	assert.Contains(t, logs, "stream=unavailable")
	assert.Contains(t, logs, "method=GET")
	assert.Equal(t, "unavailable", harness.server.h2StreamID(nil),
		"the documented impossibility is the contract, not a guess")
}
