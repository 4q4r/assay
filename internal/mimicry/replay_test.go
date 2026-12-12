//go:build !nomimicry

package mimicry

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testSink collects shim events.
type testSink struct {
	mu    sync.Mutex
	lines []string
}

func (s *testSink) logf(format string, args ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lines = append(s.lines, fmt.Sprintf(format, args...))
}

func (s *testSink) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.lines, "")
}

// testCounters records the mimicry counters.
type testCounters struct {
	mu          sync.Mutex
	passthrough map[string]int
	unknown     int
}

func (c *testCounters) MimicryPassthrough(reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.passthrough == nil {
		c.passthrough = make(map[string]int)
	}
	c.passthrough[reason]++
}

func (c *testCounters) MimicryUnknownExtensionDropped() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.unknown++
}

func (c *testCounters) unknownDrops() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.unknown
}

// loadFixture reads one recorded ClientHello.
func loadFixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	require.NoError(t, err)
	require.Greater(t, len(raw), 5, "fixture must carry a TLS record header")
	return raw
}

// captureFromBytes feeds raw bytes through a pipe into Shim.Capture.
func captureFromBytes(t *testing.T, shim Shim, raw []byte) (*Capture, error) {
	t.Helper()
	server, client := net.Pipe()
	done := make(chan struct{})
	go func() {
		_, _ = client.Write(raw)
		close(done)
	}()
	capture, err := shim.Capture(server)
	_ = client.Close()
	_ = server.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("capture writer did not return")
	}
	return capture, err
}

// replayTo opens a tunnel to the recording origin and replays the capture.
func replayTo(t *testing.T, shim Shim, capture *Capture, addr string) error {
	t.Helper()
	_, port, err := net.SplitHostPort(addr)
	require.NoError(t, err)
	tunnel, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(
		context.Background(), "tcp", addr)
	require.NoError(t, err)
	conn, replayErr := shim.ReplayDial(context.Background(), capture, net.JoinHostPort("localhost", port), tunnel)
	if replayErr != nil {
		return replayErr
	}
	t.Cleanup(func() { _ = conn.Close() })
	return nil
}

// teeConn records every byte the TLS server reads.
type teeConn struct {
	net.Conn

	mu  sync.Mutex
	buf []byte
}

func (c *teeConn) Read(p []byte) (int, error) {
	read, err := c.Conn.Read(p)
	c.mu.Lock()
	c.buf = append(c.buf, p[:read]...)
	c.mu.Unlock()
	return read, err
}

func (c *teeConn) bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.buf...)
}

// recordingOrigin is a local TLS server that records the upstream ClientHello
// of every handshake.
type recordingOrigin struct {
	addr  string
	roots *x509.CertPool

	mu         sync.Mutex
	hellos     [][]byte
	negotiated []string
}

func newRecordingOrigin(t *testing.T, hosts []string, alpn []string) *recordingOrigin {
	t.Helper()
	cert, roots := testOriginCert(t, hosts...)
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	origin := &recordingOrigin{addr: listener.Addr().String(), roots: roots}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go origin.serve(conn, cert, alpn)
		}
	}()
	return origin
}

func (o *recordingOrigin) serve(conn net.Conn, cert tls.Certificate, alpn []string) {
	defer func() { _ = conn.Close() }()
	tee := &teeConn{Conn: conn}
	server := tls.Server(tee, &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   alpn,
		MinVersion:   tls.VersionTLS12,
	})
	if err := server.HandshakeContext(context.Background()); err != nil {
		return
	}
	state := server.ConnectionState()
	o.mu.Lock()
	o.hellos = append(o.hellos, firstRecord(tee.bytes()))
	o.negotiated = append(o.negotiated, state.NegotiatedProtocol)
	o.mu.Unlock()
}

// firstRecord truncates a byte stream at the end of its first TLS record.
func firstRecord(raw []byte) []byte {
	if len(raw) < 5 {
		return append([]byte(nil), raw...)
	}
	length := int(binary.BigEndian.Uint16(raw[3:5]))
	if 5+length > len(raw) {
		return append([]byte(nil), raw...)
	}
	return append([]byte(nil), raw[:5+length]...)
}

// awaitHellos waits for the origin to finish recording: the client handshake
// returns on the server's Finished, a moment before the server goroutine
// appends its own record.
func (o *recordingOrigin) awaitHellos(t *testing.T, count int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		o.mu.Lock()
		recorded := len(o.hellos)
		o.mu.Unlock()
		if recorded >= count {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("origin recorded %d handshakes, want %d", recorded, count)
		}
		time.Sleep(time.Millisecond)
	}
}

func (o *recordingOrigin) hello(t *testing.T, index int) []byte {
	t.Helper()
	o.awaitHellos(t, index+1)
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]byte(nil), o.hellos[index]...)
}

func (o *recordingOrigin) negotiatedAt(t *testing.T, index int) string {
	t.Helper()
	o.awaitHellos(t, index+1)
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.negotiated[index]
}

// testOriginCert issues a self-signed leaf for the given hosts and the pool
// that trusts it.
func testOriginCert(t *testing.T, hosts ...string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: hosts[0]},
		DNSNames:              hosts,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, roots
}

// newReplayShim builds the uTLS shim with a recording sink.
func newReplayShim(opts Options) *captureFeedingShim {
	sink := &testSink{}
	opts.Enabled = true
	opts.Logf = sink.logf
	return NewWithOptions(opts).(*captureFeedingShim)
}

// greasePlaceholder stands in for every GREASE code point so two hellos can
// be compared on JA3/JA4-relevant structure instead of on one random draw.
const greasePlaceholder = 0x0a0a

func normalizeGREASE(values []uint16) []uint16 {
	out := make([]uint16, len(values))
	for index, value := range values {
		if isGREASEID(value) {
			out[index] = greasePlaceholder
			continue
		}
		out[index] = value
	}
	return out
}

func publishedHello(t *testing.T, record []byte) *utls.PubClientHelloMsg {
	t.Helper()
	hello := utls.UnmarshalClientHello(record[5:])
	require.NotNil(t, hello)
	return hello
}

// TestGenerateFixtures is the committed generator for testdata: fixtures are
// synthetic hellos produced locally by uTLS v1.8.2 presets (see
// testdata/README.md). It only writes when MIMICRY_WRITE_FIXTURES=1.
func TestGenerateFixtures(t *testing.T) {
	if os.Getenv("MIMICRY_WRITE_FIXTURES") != "1" {
		t.Skip("set MIMICRY_WRITE_FIXTURES=1 to regenerate testdata")
	}
	writeFixture(t, "chrome-ech.bin", presetRecord(t, utls.HelloChrome_Auto))
	writeFixture(t, "firefox-ech.bin", presetRecord(t, utls.HelloFirefox_Auto))
	writeFixture(t, "edge.bin", presetRecord(t, utls.HelloEdge_Auto))
	writeFixture(t, "safari.bin", presetRecord(t, utls.HelloSafari_Auto))
	writeFixture(t, "chrome-replay.bin",
		dropExtension(t, presetRecord(t, utls.HelloChrome_Auto), extensionECH))
	writeFixture(t, "firefox-replay.bin",
		dropExtension(t, presetRecord(t, utls.HelloFirefox_Auto), extensionECH))
}

func presetRecord(t *testing.T, id utls.ClientHelloID) []byte {
	t.Helper()
	uconn := utls.UClient(&net.TCPConn{}, &utls.Config{ServerName: "localhost"}, id)
	require.NoError(t, uconn.BuildHandshakeState())
	raw := uconn.HandshakeState.Hello.Raw
	record := make([]byte, 5+len(raw))
	record[0] = recordTypeHandshake
	binary.BigEndian.PutUint16(record[1:3], 0x0301)
	binary.BigEndian.PutUint16(record[3:5], uint16(len(raw)))
	copy(record[5:], raw)
	return record
}

// dropExtension removes one extension from a ClientHello record and rebuilds
// every enclosing length field.
func dropExtension(t *testing.T, record []byte, drop uint16) []byte {
	t.Helper()
	body := record[5+4:]
	pos := 2 + 32
	pos += 1 + int(body[pos])
	cipherLen := int(binary.BigEndian.Uint16(body[pos:]))
	pos += 2 + cipherLen
	pos += 1 + int(body[pos])
	head := pos
	extLen := int(binary.BigEndian.Uint16(body[pos:]))
	pos += 2
	end := pos + extLen
	kept := make([]byte, 0, extLen)
	for pos < end {
		id := binary.BigEndian.Uint16(body[pos:])
		length := int(binary.BigEndian.Uint16(body[pos+2:]))
		if id != drop {
			kept = append(kept, body[pos:pos+4+length]...)
		}
		pos += 4 + length
	}
	newBody := append([]byte(nil), body[:head]...)
	newBody = append(newBody, byte(len(kept)>>8), byte(len(kept)))
	newBody = append(newBody, kept...)
	newHello := make([]byte, 4+len(newBody))
	newHello[0] = handshakeTypeHello
	newHello[1] = byte(len(newBody) >> 16)
	newHello[2] = byte(len(newBody) >> 8)
	newHello[3] = byte(len(newBody))
	copy(newHello[4:], newBody)
	out := make([]byte, 5+len(newHello))
	out[0] = recordTypeHandshake
	copy(out[1:3], record[1:3])
	binary.BigEndian.PutUint16(out[3:5], uint16(len(newHello)))
	copy(out[5:], newHello)
	return out
}

func writeFixture(t *testing.T, name string, record []byte) {
	t.Helper()
	require.NoError(t, os.MkdirAll("testdata", 0o755))
	require.NoError(t, os.WriteFile(filepath.Join("testdata", name), record, 0o644))
}

// TestReplayJA3JA4Fields replays a recorded browser hello to a local TLS
// recording origin and compares every JA3/JA4-relevant field.
func TestReplayJA3JA4Fields(t *testing.T) {
	origin := newRecordingOrigin(t, []string{"localhost"}, []string{"h2", "http/1.1"})
	shim := newReplayShim(Options{SystemRoots: origin.roots})
	raw := loadFixture(t, "safari.bin")
	capture, err := captureFromBytes(t, shim, raw)
	require.NoError(t, err)
	require.Equal(t, VerdictReplayable, capture.Verdict)

	err = replayTo(t, shim, capture, origin.addr)
	require.NoError(t, err)

	recorded := origin.hello(t, 0)
	assert.Equal(t, "h2", origin.negotiatedAt(t, 0), "ALPN is replayed exactly as captured")

	want := publishedHello(t, raw)
	got := publishedHello(t, recorded)
	assert.Equal(t, normalizeGREASE(want.CipherSuites), normalizeGREASE(got.CipherSuites), "cipher suites")
	assert.Equal(t, normalizeGREASE(curveIDs(want.SupportedCurves)), normalizeGREASE(curveIDs(got.SupportedCurves)), "groups")
	assert.Equal(t, want.SupportedSignatureAlgorithms, got.SupportedSignatureAlgorithms, "signature algorithms")
	assert.Equal(t, normalizeGREASE(want.SupportedVersions), normalizeGREASE(got.SupportedVersions),
		"supported versions")
	assert.Equal(t, want.AlpnProtocols, got.AlpnProtocols, "ALPN list and order")
	assert.Equal(t, want.ServerName, got.ServerName)
	assert.Equal(t, want.PskModes, got.PskModes)
	assert.Equal(t, hasGREASE(want.CipherSuites), hasGREASE(got.CipherSuites),
		"GREASE presence is preserved")

	wantIDs := normalizeGREASE(rawExtensionIDs(t, raw[5:]))
	gotIDs := normalizeGREASE(rawExtensionIDs(t, recorded[5:]))
	assert.Equal(t, wantIDs, gotIDs, "extension set and order")

	wantShares := keyShareGroups(t, want)
	gotShares := keyShareGroups(t, got)
	assert.Equal(t, normalizeGREASE(wantShares), normalizeGREASE(gotShares), "key share groups")
}

func curveIDs(curves []utls.CurveID) []uint16 {
	out := make([]uint16, len(curves))
	for index, curve := range curves {
		out[index] = uint16(curve)
	}
	return out
}

func rawExtensionIDs(t *testing.T, hello []byte) []uint16 {
	t.Helper()
	ids, err := extensionIDs(hello)
	require.NoError(t, err)
	return ids
}

func keyShareGroups(t *testing.T, hello *utls.PubClientHelloMsg) []uint16 {
	t.Helper()
	out := make([]uint16, len(hello.KeyShares))
	for index, share := range hello.KeyShares {
		out[index] = uint16(share.Group)
	}
	return out
}

func hasGREASE(values []uint16) bool {
	return slices.ContainsFunc(values, isGREASEID)
}

// greaseTuple collects the GREASE code points of one hello so two connections
// can be compared without relying on any single random draw.
func greaseTuple(t *testing.T, record []byte) []uint16 {
	t.Helper()
	hello := publishedHello(t, record)
	tuple := make([]uint16, 0, 4)
	if hasGREASE(hello.CipherSuites) {
		for _, value := range hello.CipherSuites {
			if isGREASEID(value) {
				tuple = append(tuple, value)
			}
		}
	}
	for _, id := range rawExtensionIDs(t, record[5:]) {
		if isGREASEID(id) {
			tuple = append(tuple, id)
		}
	}
	for _, curve := range hello.SupportedCurves {
		if isGREASEID(uint16(curve)) {
			tuple = append(tuple, uint16(curve))
		}
	}
	return tuple
}

// TestGreaseRerandomized pins that two replays never share their GREASE
// values: the spec is cached, the draw is per connection. It also pins the
// template-level representation: every captured GREASE extension must stay a
// UtlsGREASEExtension placeholder, because any other representation (a static
// value or a GenericExtension carrying a GREASE id) would replay that slot
// unchanged on every connection.
func TestGreaseRerandomized(t *testing.T) {
	origin := newRecordingOrigin(t, []string{"localhost"}, []string{"h2", "http/1.1"})
	shim := newReplayShim(Options{SystemRoots: origin.roots})
	capture, err := captureFromBytes(t, shim, loadFixture(t, "chrome-replay.bin"))
	require.NoError(t, err)
	require.Equal(t, VerdictReplayable, capture.Verdict)

	spec, err := shim.capturedSpec(capture, "localhost")
	require.NoError(t, err)
	capturedGrease := 0
	ids, err := extensionIDs(capture.Hello)
	require.NoError(t, err)
	for _, id := range ids {
		if isGREASEID(id) {
			capturedGrease++
		}
	}
	require.Positive(t, capturedGrease, "the captured fixture must carry GREASE extensions")
	placeholders := 0
	for _, extension := range spec.Extensions {
		switch ext := extension.(type) {
		case *utls.UtlsGREASEExtension:
			assert.Equal(t, uint16(utls.GREASE_PLACEHOLDER), ext.Value,
				"a captured GREASE extension must be a per-connection placeholder")
			placeholders++
		case *utls.GenericExtension:
			assert.False(t, isGREASEID(ext.Id),
				"GREASE id %#x must be a UtlsGREASEExtension, not a GenericExtension", ext.Id)
		}
	}
	assert.Equal(t, capturedGrease, placeholders,
		"every captured GREASE extension is replayed as a per-connection placeholder")

	seen := make(map[string]bool)
	for index := range 4 {
		replayErr := replayTo(t, shim, capture, origin.addr)
		require.NoError(t, replayErr)
		tuple := greaseTuple(t, origin.hello(t, index))
		require.NotEmpty(t, tuple, "the captured hello must carry GREASE")
		seen[fmt.Sprint(tuple)] = true
	}
	assert.GreaterOrEqual(t, len(seen), 2, "GREASE is re-randomized per connection")
}

// TestKeySharesDiffer pins fresh key shares per replay.
func TestKeySharesDiffer(t *testing.T) {
	origin := newRecordingOrigin(t, []string{"localhost"}, []string{"h2", "http/1.1"})
	shim := newReplayShim(Options{SystemRoots: origin.roots})
	capture, err := captureFromBytes(t, shim, loadFixture(t, "chrome-replay.bin"))
	require.NoError(t, err)

	err = replayTo(t, shim, capture, origin.addr)
	require.NoError(t, err)
	first := keyShareData(t, origin.hello(t, 0))
	err = replayTo(t, shim, capture, origin.addr)
	require.NoError(t, err)
	second := keyShareData(t, origin.hello(t, 1))

	require.NotEmpty(t, first)
	require.NotEmpty(t, second)
	assert.NotEqual(t, first, second, "key shares are generated per connection")
}

func keyShareData(t *testing.T, record []byte) []byte {
	t.Helper()
	hello := publishedHello(t, record)
	for _, share := range hello.KeyShares {
		if share.Group == utls.X25519 {
			return share.Data
		}
	}
	t.Fatal("no X25519 key share in the recorded hello")
	return nil
}

// TestUpstreamVerificationAlwaysOn pins that a certificate the system roots do
// not vouch for is fatal and classified as a transport TLS error.
func TestUpstreamVerificationAlwaysOn(t *testing.T) {
	origin := newRecordingOrigin(t, []string{"other.invalid"}, []string{"h2", "http/1.1"})
	shim := newReplayShim(Options{SystemRoots: origin.roots})
	capture, err := captureFromBytes(t, shim, loadFixture(t, "safari.bin"))
	require.NoError(t, err)

	err = replayTo(t, shim, capture, origin.addr)
	require.Error(t, err)
	assert.Equal(t, ClassTLS, ClassOf(err))
	assert.NotErrorIs(t, err, ErrNotReplayable)
}

// TestReplayPassthroughPolicy pins the default policy decision and that a
// non-replayable capture is refused by ReplayDial instead of falling back to
// Go's TLS.
func TestReplayPassthroughPolicy(t *testing.T) {
	capture := &Capture{Verdict: VerdictECH, SNI: "localhost"}
	action, err := Decide(capture, "", false)
	require.NoError(t, err)
	assert.Equal(t, ActionPassthrough, action)

	action, err = Decide(capture, PolicyPassthrough, false)
	require.NoError(t, err)
	assert.Equal(t, ActionPassthrough, action)

	shim := newReplayShim(Options{})
	tunnel, peer := net.Pipe()
	defer func() { _ = peer.Close() }()
	_, err = shim.ReplayDial(context.Background(), capture, "localhost:443", tunnel)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrNotReplayable)
	assert.Equal(t, ClassPolicy, ClassOf(err))
}

// TestReplayProfilePolicyRequiresProfile pins that the profile policy is
// re-validated by the shim and names the key it needs.
func TestReplayProfilePolicyRequiresProfile(t *testing.T) {
	capture := &Capture{Verdict: VerdictECH, SNI: "localhost"}
	action, err := Decide(capture, PolicyProfile, false)
	require.Error(t, err)
	assert.Equal(t, ActionFail, action)
	assert.Contains(t, err.Error(), KeyProfile)

	shim := newReplayShim(Options{OnReplayFailure: PolicyProfile})
	tunnel, peer := net.Pipe()
	defer func() { _ = peer.Close() }()
	_, err = shim.ReplayDial(context.Background(), capture, "localhost:443", tunnel)
	require.Error(t, err)
	assert.Contains(t, err.Error(), KeyProfile)
}

// internalReplayTo opens a tunnel to the recording origin and performs one
// internal-request handshake for the localhost SNI.
func internalReplayTo(t *testing.T, shim Shim, addr string) (*Capture, error) {
	t.Helper()
	_, port, err := net.SplitHostPort(addr)
	require.NoError(t, err)
	tunnel, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(
		context.Background(), "tcp", addr)
	require.NoError(t, err)
	conn, capture, replayErr := shim.InternalReplayDial(
		context.Background(), net.JoinHostPort("localhost", port), tunnel)
	if replayErr != nil {
		return capture, replayErr
	}
	t.Cleanup(func() { _ = conn.Close() })
	return capture, nil
}

// TestInternalReplayProfileFallbackLogs pins §15.7: with no recent capture the
// internal request uses the configured profile, logs the source once per host,
// and completes a verified handshake.
func TestInternalReplayProfileFallbackLogs(t *testing.T) {
	origin := newRecordingOrigin(t, []string{"localhost"}, []string{"http/1.1"})
	sink := &testSink{}
	shim := NewWithOptions(Options{
		Enabled: true, Profile: "chrome", SystemRoots: origin.roots, Logf: sink.logf,
	})
	for range 2 {
		capture, err := internalReplayTo(t, shim, origin.addr)
		require.NoError(t, err)
		assert.Nil(t, capture, "the profile fallback returns no capture")
	}
	origin.hello(t, 1)
	assert.Equal(t, 1, strings.Count(sink.String(),
		"event=mimicry_internal source=profile host=localhost"),
		"the fallback is logged once per host")
}

// TestInternalReplayReusesRecentCapture pins that a fresh replayable capture
// for the same host is replayed and handed back to the caller, and that the
// wire hello is the capture's, not the configured profile's.
func TestInternalReplayReusesRecentCapture(t *testing.T) {
	origin := newRecordingOrigin(t, []string{"localhost"}, []string{"http/1.1"})
	sink := &testSink{}
	shim := NewWithOptions(Options{
		Enabled: true, Profile: "chrome", SystemRoots: origin.roots, Logf: sink.logf,
	})
	raw := loadFixture(t, "safari.bin")
	captured, err := captureFromBytes(t, shim, raw)
	require.NoError(t, err)
	require.Equal(t, VerdictReplayable, captured.Verdict)

	replayed, err := internalReplayTo(t, shim, origin.addr)
	require.NoError(t, err)
	require.NotNil(t, replayed, "the recent capture is returned to the caller")
	assert.Equal(t, FamilySafari, replayed.FamilyName())
	assert.Contains(t, sink.String(), "event=mimicry_internal source=capture host=localhost")

	recorded := origin.hello(t, 0)
	assert.Equal(t, normalizeGREASE(rawExtensionIDs(t, raw[5:])),
		normalizeGREASE(rawExtensionIDs(t, recorded[5:])),
		"the internal request replays the captured hello, not the profile")
}

// TestInternalReplayCaptureExpires pins the TTL: a capture that is not younger
// than InternalCaptureTTL falls back to the configured profile.
func TestInternalReplayCaptureExpires(t *testing.T) {
	origin := newRecordingOrigin(t, []string{"localhost"}, []string{"http/1.1"})
	sink := &testSink{}
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	shim := NewWithOptions(Options{
		Enabled: true, Profile: "chrome", SystemRoots: origin.roots, Logf: sink.logf,
		now: func() time.Time { return now },
	})
	captured, err := captureFromBytes(t, shim, loadFixture(t, "safari.bin"))
	require.NoError(t, err)
	require.Equal(t, VerdictReplayable, captured.Verdict)

	now = now.Add(InternalCaptureTTL)
	replayed, err := internalReplayTo(t, shim, origin.addr)
	require.NoError(t, err)
	assert.Nil(t, replayed, "a capture at the TTL boundary is no longer reused")
	assert.Contains(t, sink.String(), "event=mimicry_internal source=profile host=localhost")
}

// TestCaptureRegistryEvictsOldestAtCapacity pins the bounded registry: with
// more than CacheSize distinct hosts, insertion evicts the oldest entries while
// the newest survive, without relying on the clock.
func TestCaptureRegistryEvictsOldestAtCapacity(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	registry := newCaptureRegistry(CacheSize)
	const hosts = CacheSize + 3
	names := make([]string, hosts)
	for index := range hosts {
		names[index] = fmt.Sprintf("host-%04d.test", index)
		registry.put(names[index], &Capture{
			SNI:     names[index],
			Verdict: VerdictReplayable,
			Created: now,
		})
	}
	lookup := func(index int) *Capture {
		return registry.fresh(names[index], now.Add(time.Second), InternalCaptureTTL)
	}
	for index := range 3 {
		assert.Nil(t, lookup(index), "the oldest entry must be evicted: %s", names[index])
	}
	assert.NotNil(t, lookup(3), "the oldest survivor must still be present")
	assert.NotNil(t, lookup(hosts-1), "the newest entry must survive")
	registry.mu.Lock()
	size := len(registry.items)
	registry.mu.Unlock()
	assert.Equal(t, CacheSize, size, "the registry never exceeds its cap")
}

// TestPlainPathDoesNotImportUTLS proves the nomimicry graph of the rotate
// package has no uTLS: the opaque and plain-HTTP paths carry no fingerprint
// dependency, and the stub build compiles without it.
func TestPlainPathDoesNotImportUTLS(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	require.NoError(t, err)
	command := exec.CommandContext(context.Background(), "go", "list", "-deps", "-tags", "nomimicry", "./internal/rotate")
	command.Dir = root
	command.Env = append(os.Environ(), "GOFLAGS=-mod=mod")
	output, err := command.CombinedOutput()
	require.NoError(t, err, string(output))
	for line := range strings.SplitSeq(string(output), "\n") {
		assert.NotContains(t, line, "refraction-networking/utls",
			"the plain rotate path must not depend on uTLS")
	}
	assert.True(t, slices.Contains(strings.Split(string(output), "\n"), "assay/internal/mimicry"),
		"the rotate package still reaches the stub, not the uTLS implementation")
}

// TestInternalReplayCountsCaptureAndProfile pins the status --live mimicry
// counters (§12.2): a seeded capture reuse increments captures, a fresh
// profile fallback increments profiles, and neither counts anything else.
func TestInternalReplayCountsCaptureAndProfile(t *testing.T) {
	t.Run("seeded capture reuse", func(t *testing.T) {
		origin := newRecordingOrigin(t, []string{"localhost"}, []string{"http/1.1"})
		shim := NewWithOptions(Options{
			Enabled: true, Profile: "chrome", SystemRoots: origin.roots,
		})
		raw := loadFixture(t, "safari.bin")
		_, err := captureFromBytes(t, shim, raw)
		require.NoError(t, err)

		replayed, err := internalReplayTo(t, shim, origin.addr)
		require.NoError(t, err)
		require.NotNil(t, replayed)

		captures, profiles := shim.InternalReplayCounts()
		assert.Equal(t, uint64(1), captures, "the capture-sourced internal request is counted")
		assert.Zero(t, profiles)
	})

	t.Run("profile fallback", func(t *testing.T) {
		origin := newRecordingOrigin(t, []string{"localhost"}, []string{"http/1.1"})
		shim := NewWithOptions(Options{
			Enabled: true, Profile: "chrome", SystemRoots: origin.roots,
		})

		capture, err := internalReplayTo(t, shim, origin.addr)
		require.NoError(t, err)
		assert.Nil(t, capture, "no capture means the profile fallback ran")

		captures, profiles := shim.InternalReplayCounts()
		assert.Zero(t, captures)
		assert.Equal(t, uint64(1), profiles, "the profile-sourced internal request is counted")
	})
}
