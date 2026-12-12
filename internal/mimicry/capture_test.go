//go:build !nomimicry

package mimicry

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCaptureBindsSession pins §15.5 step 0: one capture is bound to the
// session bytes, carries only the handshake, and resolves to a stable cache
// key across independent reads of the same hello.
func TestCaptureBindsSession(t *testing.T) {
	shim, _ := newReplayShim(Options{})
	raw := loadFixture(t, "safari.bin")

	first, err := captureFromBytes(t, shim, raw)
	require.NoError(t, err)
	second, err := captureFromBytes(t, shim, raw)
	require.NoError(t, err)

	for name, capture := range map[string]*Capture{"first": first, "second": second} {
		assert.Equal(t, raw, capture.Raw, "%s: Raw is the exact wire prefix", name)
		assert.Equal(t, raw[5:], capture.Hello, "%s: Hello is the handshake message", name)
		assert.Equal(t, "localhost", capture.SNI, "%s", name)
		assert.Equal(t, []string{"h2", "http/1.1"}, capture.ALPN, "%s: ALPN order preserved", name)
		assert.Equal(t, FamilySafari, capture.Family, "%s", name)
		assert.Equal(t, VerdictReplayable, capture.Verdict, "%s", name)
		assert.False(t, capture.Created.IsZero(), "%s: capture is timestamped", name)
		assert.NotNil(t, capture.spec, "%s: replayable capture carries its spec", name)
		assert.True(t, capture.replayable())

		// Nothing past the handshake is retained.
		assert.LessOrEqual(t, len(capture.Raw), CaptureCap)
		assert.NotContains(t, string(capture.Raw), "HTTP/")
	}

	assert.Equal(t, first.CaptureKey(), second.CaptureKey(), "the cache key is (SNI, SHA-256(raw))")
	other, err := captureFromBytes(t, shim, loadFixture(t, "firefox-replay.bin"))
	require.NoError(t, err)
	assert.NotEqual(t, first.CaptureKey(), other.CaptureKey(), "a different hello is a different key")
}

// TestCaptureStopsAtHelloEnd pins the bounded reader: it consumes exactly the
// ClientHello and leaves every following byte untouched.
func TestCaptureStopsAtHelloEnd(t *testing.T) {
	shim, _ := newReplayShim(Options{})
	hello := loadFixture(t, "safari.bin")
	tail := []byte("GET /after-hello HTTP/1.1\r\nHost: leftover\r\n\r\n")

	server, client := net.Pipe()
	writeDone := make(chan struct{})
	go func() {
		_, _ = client.Write(append(append([]byte(nil), hello...), tail...))
		close(writeDone)
	}()

	capture, err := shim.Capture(server)
	require.NoError(t, err)
	assert.Equal(t, hello, capture.Raw, "capture stops at the handshake message end")

	rest := make([]byte, len(tail))
	_, err = io.ReadFull(server, rest)
	require.NoError(t, err)
	assert.Equal(t, tail, rest, "bytes after the ClientHello are untouched")

	_ = client.Close()
	_ = server.Close()
	select {
	case <-writeDone:
	case <-time.After(5 * time.Second):
		t.Fatal("pipelined writer did not return")
	}
}

// TestCaptureNoApplicationDataRetained pins that the capture never retains
// application bytes, even when they arrive in the same read as the hello.
func TestCaptureNoApplicationDataRetained(t *testing.T) {
	shim, _ := newReplayShim(Options{})
	hello := loadFixture(t, "chrome-replay.bin")
	secret := []byte("Authorization: Bearer super-secret-token\r\n\r\n")

	server, client := net.Pipe()
	go func() {
		_, _ = client.Write(append(append([]byte(nil), hello...), secret...))
	}()
	capture, err := shim.Capture(server)
	require.NoError(t, err)
	assert.NotContains(t, capture.Raw, secret)
	assert.NotContains(t, capture.Hello, secret)
	assert.Equal(t, hello, capture.Raw)

	_ = client.Close()
	_ = server.Close()
}

// TestCaptureCap64KiB pins the 64 KiB bound: a preface that never completes a
// ClientHello is rejected instead of buffered without limit.
func TestCaptureCap64KiB(t *testing.T) {
	shim, _ := newReplayShim(Options{})
	// One handshake message claiming 65532 bytes; each record carries 16384
	// bytes, so four records leave the message incomplete and the next record
	// header would cross the cap.
	payload := make([]byte, 16384)
	payload[0] = handshakeTypeHello
	payload[1] = 0x00
	payload[2] = 0xff
	payload[3] = 0xfc
	record := make([]byte, 5+len(payload))
	record[0] = recordTypeHandshake
	binary.BigEndian.PutUint16(record[1:3], 0x0301)
	binary.BigEndian.PutUint16(record[3:5], uint16(len(payload)))
	copy(record[5:], payload)

	var stream []byte
	for range 6 {
		stream = append(stream, record...)
	}

	server, client := net.Pipe()
	go func() {
		_, _ = client.Write(stream)
	}()
	capture, err := shim.Capture(server)
	_ = client.Close()
	_ = server.Close()
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrCaptureTooLarge), "got %v", err)
	assert.Equal(t, ClassCapture, ClassOf(err))
	assert.Nil(t, capture)
}

// TestECHPSKNonParseableStaysOpaque pins the classification order and the
// opaque passthrough: every non-replayable verdict keeps the original bytes
// and is refused by the replay layer.
func TestECHPSKNonParseableStaysOpaque(t *testing.T) {
	pskExtension := []byte{
		0x00, 0x07, // identities length
		0x00, 0x01, 0x00, // identity length + one-byte identity
		0x00, 0x00, 0x00, 0x00, // obfuscated ticket age
		0x00, 0x21, // binders length (33)
		0x20, // binder length (32)
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
		0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
		0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
	}
	malformed := make([]byte, 5+4+20)
	malformed[0] = recordTypeHandshake
	binary.BigEndian.PutUint16(malformed[1:3], 0x0301)
	binary.BigEndian.PutUint16(malformed[3:5], 24)
	malformed[5] = handshakeTypeHello
	malformed[8] = 20
	for index := 9; index < len(malformed); index++ {
		malformed[index] = 0xff
	}

	cases := []struct {
		name    string
		raw     []byte
		verdict string
	}{
		{name: "ech-chromium", raw: loadFixture(t, "chrome-ech.bin"), verdict: VerdictECH},
		{name: "ech-firefox", raw: loadFixture(t, "firefox-ech.bin"), verdict: VerdictECH},
		{
			name:    "psk",
			raw:     insertExtension(t, loadFixture(t, "safari.bin"), extensionPreSharedKey, pskExtension),
			verdict: VerdictPSK,
		},
		{name: "skipped", raw: splitHelloAcrossRecords(t, loadFixture(t, "safari.bin")), verdict: VerdictSplit},
		{name: "malformed", raw: malformed, verdict: VerdictUnparseable},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			shim, _ := newReplayShim(Options{})
			capture, err := captureFromBytes(t, shim, tc.raw)
			require.NoError(t, err)
			assert.Equal(t, tc.verdict, capture.Verdict)
			assert.Equal(t, tc.raw, capture.Raw, "opaque passthrough keeps the bytes byte-identical")

			action, err := Decide(capture, "", false)
			require.NoError(t, err)
			assert.Equal(t, ActionPassthrough, action, "the default stays opaque")

			tunnel, peer := net.Pipe()
			defer func() { _ = peer.Close() }()
			_, replayErr := shim.ReplayDial(context.Background(), capture, "localhost:443", tunnel)
			require.Error(t, replayErr, "the replay layer refuses the hello")
			assert.True(t, errors.Is(replayErr, ErrNotReplayable))
			assert.Equal(t, ClassPolicy, ClassOf(replayErr))
		})
	}
}

// TestCaptureUnknownExtensionDropped pins the blunt-off residual: an extension
// uTLS cannot re-emit is dropped from the replay spec and counted, while the
// opaque capture bytes stay original. Blunt mimicry keeps it and logs.
func TestCaptureUnknownExtensionDropped(t *testing.T) {
	raw := insertExtension(t, loadFixture(t, "safari.bin"), 0x1234, []byte{0xde, 0xad, 0xbe, 0xef})

	shim, _ := newReplayShim(Options{Enabled: true})
	counters := &testCounters{}
	shim.opts.Counters = counters
	capture, err := captureFromBytes(t, shim, raw)
	require.NoError(t, err)
	assert.Equal(t, VerdictReplayable, capture.Verdict)
	assert.Equal(t, raw, capture.Raw, "the recorded bytes are never rewritten")
	assert.Equal(t, 1, counters.unknownDrops(), "the dropped extension is counted")

	sink := &testSink{}
	blunt, _ := newReplayShim(Options{Enabled: true, BluntMimicry: true})
	blunt.opts.Logf = sink.logf
	bluntCounters := &testCounters{}
	blunt.opts.Counters = bluntCounters
	bluntCapture, err := captureFromBytes(t, blunt, raw)
	require.NoError(t, err)
	assert.Equal(t, VerdictReplayable, bluntCapture.Verdict)
	assert.Equal(t, 0, bluntCounters.unknownDrops(), "blunt mimicry keeps unknown extensions")
	assert.Contains(t, sink.String(), "event=mimicry_blunt")
}

// insertExtension adds one extension to a ClientHello record and rebuilds
// every enclosing length field.
func insertExtension(t *testing.T, record []byte, id uint16, body []byte) []byte {
	t.Helper()
	bodyOffsets := helloBodyOffsets(t, record[5:])
	extensions := record[9+bodyOffsets.extensionsStart : 9+bodyOffsets.extensionsEnd]

	added := make([]byte, 4+len(body))
	binary.BigEndian.PutUint16(added[0:2], id)
	binary.BigEndian.PutUint16(added[2:4], uint16(len(body)))
	copy(added[4:], body)

	rebuilt := append(append([]byte(nil), extensions...), added...)
	return rebuildHello(t, record, bodyOffsets, rebuilt)
}

// splitHelloAcrossRecords rewrites one ClientHello record as two handshake
// records carrying the same handshake message in order.
func splitHelloAcrossRecords(t *testing.T, record []byte) []byte {
	t.Helper()
	payload := record[5:]
	half := len(payload) / 2
	if half < 4 {
		t.Fatal("hello too short to split")
	}
	chunks := [][]byte{payload[:half], payload[half:]}
	var out []byte
	for _, chunk := range chunks {
		header := make([]byte, 5)
		header[0] = recordTypeHandshake
		copy(header[1:3], record[1:3])
		binary.BigEndian.PutUint16(header[3:5], uint16(len(chunk)))
		out = append(out, header...)
		out = append(out, chunk...)
	}
	return out
}

type helloOffsets struct {
	prefixEnd, extensionsStart, extensionsEnd int
}

// helloBodyOffsets walks the fixed ClientHello body up to the extension block.
func helloBodyOffsets(t *testing.T, hello []byte) helloOffsets {
	t.Helper()
	body := hello[4:]
	pos := 2 + 32
	sessionLen := int(body[pos])
	pos += 1 + sessionLen
	cipherLen := int(binary.BigEndian.Uint16(body[pos:]))
	pos += 2 + cipherLen
	compressionLen := int(body[pos])
	pos += 1 + compressionLen
	prefixEnd := pos
	extensionsLen := int(binary.BigEndian.Uint16(body[pos:]))
	pos += 2
	return helloOffsets{
		prefixEnd:       prefixEnd,
		extensionsStart: pos,
		extensionsEnd:   pos + extensionsLen,
	}
}

// rebuildHello replaces the extension block of a ClientHello record and
// repairs the handshake and record lengths.
func rebuildHello(t *testing.T, record []byte, offsets helloOffsets, extensions []byte) []byte {
	t.Helper()
	body := record[5+4:]
	newBody := append([]byte(nil), body[:offsets.prefixEnd]...)
	newBody = append(newBody, byte(len(extensions)>>8), byte(len(extensions)))
	newBody = append(newBody, extensions...)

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

// ensure the fixture record parses as expected before mutation helpers run.
func TestFixtureShape(t *testing.T) {
	for _, name := range []string{
		"chrome-ech.bin", "firefox-ech.bin", "chrome-replay.bin",
		"firefox-replay.bin", "safari.bin", "edge.bin",
	} {
		raw := loadFixture(t, name)
		require.Equal(t, byte(recordTypeHandshake), raw[0], name)
		assert.Equal(t, int(binary.BigEndian.Uint16(raw[3:5]))+5, len(raw), name)
		require.Greater(t, len(raw), 4, name)
		assert.Equal(t, byte(handshakeTypeHello), raw[5], name)
	}
	assert.False(t, bytes.Equal(loadFixture(t, "chrome-ech.bin"), loadFixture(t, "chrome-replay.bin")),
		"the ECH fixture and its replay variant differ")
}

// TestNoDefaultProfile pins D23: capture binds the session, and there is no
// default browser, no UA-driven selection and no implicit profile anywhere.
func TestNoDefaultProfile(t *testing.T) {
	shim := New(true)

	_, err := shim.ResolveProfile("")
	require.Error(t, err, "an empty profile must never resolve")
	assert.Contains(t, err.Error(), KeyProfile)
	assert.Contains(t, err.Error(), "empty")

	_, err = shim.ResolveProfile("opera")
	require.Error(t, err)
	assert.Contains(t, err.Error(), KeyProfile)
	assert.Contains(t, err.Error(), "chrome", "the error lists the accepted set")

	assert.Equal(t, []string{"chrome", "firefox", "safari", "edge"}, profileNamesSupported())

	// A replayable capture replays without any configured profile.
	action, err := Decide(&Capture{Verdict: VerdictReplayable, Family: FamilySafari}, "", false)
	require.NoError(t, err)
	assert.Equal(t, ActionReplay, action)

	// A non-replayable capture under the passthrough default stays opaque;
	// it is never silently assigned a profile.
	action, err = Decide(&Capture{Verdict: VerdictECH}, "", false)
	require.NoError(t, err)
	assert.Equal(t, ActionPassthrough, action)

	// The internal-request fallback is the only profile consumer, and it
	// requires the key to be set.
	tunnel, peer := net.Pipe()
	defer func() { _ = peer.Close() }()
	_, err = NewWithOptions(Options{Enabled: true}).ReplayDial(
		context.Background(), nil, "localhost:443", tunnel)
	require.Error(t, err)
	assert.Contains(t, err.Error(), KeyProfile)
}
