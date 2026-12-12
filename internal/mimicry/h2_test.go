//go:build !nomimicry

package mimicry

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// shapedOrigin is the scripted origin end of one shaped h2 connection. It
// records the client's control frames so the golden tests can assert exactly
// what went on the wire.
type shapedOrigin struct {
	conn         net.Conn
	framer       *http2.Framer
	decoder      *hpack.Decoder
	settings     []http2.Setting
	windowUpdate *http2.WindowUpdateFrame
}

// connectShaped starts the shaped client over a loopback pair. The origin half
// consumes the preface and the shaped control frames, answers with its own
// SETTINGS and returns once the client handshake completes.
//
//nolint:ireturn // the test drives the H2Conn contract, not the private shaper.
func connectShaped(t *testing.T, shape h2Shape) (H2Conn, *shapedOrigin) {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	accepted := make(chan net.Conn, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr == nil {
			accepted <- conn
		}
	}()

	clientRaw, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(context.Background(), "tcp", listener.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = clientRaw.Close() })

	var serverRaw net.Conn
	select {
	case serverRaw = <-accepted:
	case <-time.After(5 * time.Second):
		t.Fatal("origin accept timed out")
	}
	t.Cleanup(func() { _ = serverRaw.Close() })

	type connectResult struct {
		conn H2Conn
		err  error
	}
	done := make(chan connectResult, 1)
	go func() {
		conn, connectErr := (&h2ShapedClient{shape: shape}).Connect(clientRaw)
		done <- connectResult{conn: conn, err: connectErr}
	}()

	br := bufio.NewReader(serverRaw)
	preface := make([]byte, len(http2.ClientPreface))
	_, err = io.ReadFull(br, preface)
	require.NoError(t, err)
	require.Equal(t, http2.ClientPreface, string(preface))

	origin := &shapedOrigin{
		conn:    serverRaw,
		framer:  http2.NewFramer(serverRaw, br),
		decoder: hpack.NewDecoder(4096, nil),
	}

	frame, err := origin.framer.ReadFrame()
	require.NoError(t, err)
	settings, ok := frame.(*http2.SettingsFrame)
	require.Truef(t, ok, "first client frame is SETTINGS, got %T", frame)
	require.False(t, settings.IsAck())
	// Copy before the framer's read buffer is reused by the next frame.
	origin.settings = settingsList(settings)

	if shape.initialWindowUpdate > 0 {
		frame, err = origin.framer.ReadFrame()
		require.NoError(t, err)
		windowUpdate, ok := frame.(*http2.WindowUpdateFrame)
		require.Truef(t, ok, "second client frame is WINDOW_UPDATE, got %T", frame)
		origin.windowUpdate = &http2.WindowUpdateFrame{
			StreamID:  windowUpdate.StreamID,
			Increment: windowUpdate.Increment,
		}
	}

	require.NoError(t, origin.framer.WriteSettings(
		http2.Setting{ID: http2.SettingInitialWindowSize, Val: 65535}))

	var result connectResult
	select {
	case result = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("shaped client handshake timed out")
	}
	require.NoError(t, result.err)
	t.Cleanup(func() { _ = result.conn.Close() })
	return result.conn, origin
}

// shapedHead is one decoded request head read from the origin side.
type shapedHead struct {
	streamID uint32
	fields   []hpack.HeaderField
}

// readHead decodes the next request HEADERS block, skipping connection control
// frames the client sends after the handshake.
func (o *shapedOrigin) readHead(t *testing.T) shapedHead {
	t.Helper()
	var (
		streamID uint32
		block    []byte
	)
	for {
		frame, err := o.framer.ReadFrame()
		require.NoError(t, err)
		switch frame := frame.(type) {
		case *http2.SettingsFrame, *http2.WindowUpdateFrame, *http2.PingFrame:
			continue
		case *http2.HeadersFrame:
			streamID = frame.StreamID
			block = append(block, frame.HeaderBlockFragment()...)
			if !frame.HeadersEnded() {
				continue
			}
		case *http2.ContinuationFrame:
			block = append(block, frame.HeaderBlockFragment()...)
			if !frame.HeadersEnded() {
				continue
			}
		case *http2.DataFrame:
			continue
		default:
			t.Fatalf("unexpected client frame %T", frame)
		}
		fields, err := o.decoder.DecodeFull(block)
		require.NoError(t, err)
		return shapedHead{streamID: streamID, fields: fields}
	}
}

// writeReply writes a response head plus an optional body.
func (o *shapedOrigin) writeReply(t *testing.T, streamID uint32, status int, body []byte) {
	t.Helper()
	var buf bytes.Buffer
	encoder := hpack.NewEncoder(&buf)
	require.NoError(t, encoder.WriteField(hpack.HeaderField{
		Name: ":status", Value: strconv.Itoa(status),
	}))
	require.NoError(t, o.framer.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      streamID,
		BlockFragment: buf.Bytes(),
		EndHeaders:    true,
		EndStream:     body == nil,
	}))
	if body != nil {
		require.NoError(t, o.framer.WriteData(streamID, true, body))
	}
}

// settingsList flattens a SETTINGS frame preserving wire order.
func settingsList(frame *http2.SettingsFrame) []http2.Setting {
	settings := make([]http2.Setting, 0, frame.NumSettings())
	for index := range frame.NumSettings() {
		settings = append(settings, frame.Setting(index))
	}
	return settings
}

// requestResult carries one RoundTrip outcome from its goroutine.
type requestResult struct {
	response *H2Response
	err      error
}

// roundTripAsync starts a RoundTrip and returns its result channel.
func roundTripAsync(conn H2Conn, request *H2Request) <-chan requestResult {
	done := make(chan requestResult, 1)
	go func() {
		response, err := conn.RoundTrip(context.Background(), request)
		done <- requestResult{response: response, err: err}
	}()
	return done
}

func awaitTrip(t *testing.T, done <-chan requestResult) requestResult {
	t.Helper()
	select {
	case result := <-done:
		return result
	case <-time.After(5 * time.Second):
		t.Fatal("shaped RoundTrip timed out")
		return requestResult{}
	}
}

// TestH2SettingsGolden pins §15.4.1 on the wire: each family emits exactly its
// published SETTINGS parameter ids, in order, with the published values.
func TestH2SettingsGolden(t *testing.T) {
	cases := []struct {
		name   string
		shape  h2Shape
		golden []http2.Setting
	}{
		{
			name:  "chromium",
			shape: h2ChromiumShape,
			golden: []http2.Setting{
				{ID: http2.SettingHeaderTableSize, Val: 65536},
				{ID: http2.SettingEnablePush, Val: 0},
				{ID: http2.SettingInitialWindowSize, Val: 6291456},
				{ID: http2.SettingMaxHeaderListSize, Val: 262144},
			},
		},
		{
			name:  "firefox",
			shape: h2FirefoxShape,
			golden: []http2.Setting{
				{ID: http2.SettingHeaderTableSize, Val: 65536},
				{ID: http2.SettingInitialWindowSize, Val: 131072},
				{ID: http2.SettingMaxFrameSize, Val: 16384},
			},
		},
		{
			name:  "safari",
			shape: h2SafariShape,
			golden: []http2.Setting{
				{ID: http2.SettingInitialWindowSize, Val: 4194304},
				{ID: http2.SettingMaxConcurrentStreams, Val: 100},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, origin := connectShaped(t, tc.shape)
			require.NotNil(t, origin.settings)
			assert.Equal(t, tc.golden, origin.settings)
			assert.Equal(t, tc.shape.settings, origin.settings)
		})
	}

	// A family outside the subset is refused, never guessed.
	_, err := h2ShapeFor("opera")
	require.Error(t, err)
	require.ErrorIs(t, err, ErrH2OutOfSubset)
	assert.Equal(t, ClassH2, ClassOf(err))
}

// TestH2InitialWindowUpdate pins the connection-level receive window each
// family opens immediately after SETTINGS.
func TestH2InitialWindowUpdate(t *testing.T) {
	cases := []struct {
		name   string
		shape  h2Shape
		window uint32
	}{
		{name: "chromium", shape: h2ChromiumShape, window: 15663105},
		{name: "firefox", shape: h2FirefoxShape, window: 12517377},
		{name: "safari", shape: h2SafariShape, window: 10485760},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, origin := connectShaped(t, tc.shape)
			require.NotNil(t, origin.windowUpdate, "the family opens a connection window")
			assert.Zero(t, origin.windowUpdate.StreamID, "the update is connection-level")
			assert.Equal(t, tc.window, origin.windowUpdate.Increment)
			assert.Equal(t, tc.shape.initialWindowUpdate, origin.windowUpdate.Increment)
		})
	}
}

// TestH2HeaderOrder pins the pseudo-header order per family and the request
// values derived from the four structured fields.
func TestH2HeaderOrder(t *testing.T) {
	cases := []struct {
		name  string
		shape h2Shape
	}{
		{name: "chromium", shape: h2ChromiumShape},
		{name: "firefox", shape: h2FirefoxShape},
		{name: "safari", shape: h2SafariShape},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn, origin := connectShaped(t, tc.shape)
			done := roundTripAsync(conn, &H2Request{
				Method:    "GET",
				Scheme:    "https",
				Authority: "example.test",
				Path:      "/shaped",
			})
			head := origin.readHead(t)
			require.GreaterOrEqual(t, len(head.fields), len(tc.shape.pseudoOrder))
			names := make([]string, 0, len(tc.shape.pseudoOrder))
			values := make(map[string]string, len(tc.shape.pseudoOrder))
			for _, field := range head.fields[:len(tc.shape.pseudoOrder)] {
				names = append(names, field.Name)
				values[field.Name] = field.Value
			}
			assert.Equal(t, tc.shape.pseudoOrder, names)
			assert.Equal(t, "GET", values[":method"])
			assert.Equal(t, "https", values[":scheme"])
			assert.Equal(t, "example.test", values[":authority"])
			assert.Equal(t, "/shaped", values[":path"])

			origin.writeReply(t, head.streamID, 200, []byte("ok"))
			result := awaitTrip(t, done)
			require.NoError(t, result.err)
			require.NotNil(t, result.response)
			assert.Equal(t, 200, result.response.Status)
			require.NoError(t, result.response.Body.Close())
		})
	}
}

// TestH2NoInjectedFields pins §15.4.1: only the request's own ordinary fields
// are emitted, lowercased in arrival order, with pseudo duplicates, Host and
// hop-by-hop fields removed. Nothing is added, ever.
func TestH2NoInjectedFields(t *testing.T) {
	conn, origin := connectShaped(t, h2ChromiumShape)
	done := roundTripAsync(conn, &H2Request{
		Method:    "POST",
		Scheme:    "https",
		Authority: "example.test",
		Path:      "/upload",
		Headers: []H2Header{
			{Name: "Accept", Value: "*/*"},
			{Name: "User-Agent", Value: "scripted/1.0"},
			{Name: "X-Dup", Value: "first"},
			{Name: "x-dup", Value: "second"},
			{Name: "Host", Value: "example.test"},
			{Name: "Connection", Value: "keep-alive"},
			{Name: "TE", Value: "trailers"},
			{Name: ":path", Value: "/smuggled"},
			{Name: "", Value: "ignored"},
		},
	})
	head := origin.readHead(t)
	require.GreaterOrEqual(t, len(head.fields), 4)
	ordinar := head.fields[4:]
	got := make([]string, 0, len(ordinar))
	for _, field := range ordinar {
		got = append(got, field.Name+"="+field.Value)
	}
	assert.Equal(t, []string{
		"accept=*/*",
		"user-agent=scripted/1.0",
		"x-dup=first",
		"x-dup=second",
	}, got)
	for _, forbidden := range []string{
		"host", "connection", "te", "accept-encoding",
		"cookie", "authorization", "content-length",
	} {
		for _, field := range head.fields {
			assert.NotEqual(t, forbidden, field.Name, "no %q may be injected", forbidden)
		}
	}

	origin.writeReply(t, head.streamID, 204, nil)
	result := awaitTrip(t, done)
	require.NoError(t, result.err)
	require.NotNil(t, result.response)
	assert.Equal(t, 204, result.response.Status)
	require.NoError(t, result.response.Body.Close())

	// The same connection reused with no ordinary fields emits only pseudos.
	done = roundTripAsync(conn, &H2Request{
		Method:    "GET",
		Scheme:    "https",
		Authority: "example.test",
		Path:      "/empty",
	})
	head = origin.readHead(t)
	assert.Len(t, head.fields, 4, "an empty request carries exactly the four pseudo headers")
	origin.writeReply(t, head.streamID, 200, []byte("ok"))
	result = awaitTrip(t, done)
	require.NoError(t, result.err)
	require.NoError(t, result.response.Body.Close())
}

// TestH2OutOfSubsetFailsLoud pins the strict subset: server push, frames for
// unknown streams and unknown families are classified failures. There is no
// downgrade path.
func TestH2OutOfSubsetFailsLoud(t *testing.T) {
	t.Run("server push", func(t *testing.T) {
		conn, origin := connectShaped(t, h2ChromiumShape)
		done := roundTripAsync(conn, &H2Request{
			Method: "GET", Scheme: "https", Authority: "example.test", Path: "/",
		})
		head := origin.readHead(t)
		require.NoError(t, origin.framer.WritePushPromise(http2.PushPromiseParam{
			StreamID:      head.streamID,
			PromiseID:     2,
			BlockFragment: nil,
			EndHeaders:    true,
		}))
		result := awaitTrip(t, done)
		require.Error(t, result.err)
		require.ErrorIs(t, result.err, ErrH2OutOfSubset)
		assert.Equal(t, ClassH2, ClassOf(result.err))
	})

	t.Run("unknown stream", func(t *testing.T) {
		conn, origin := connectShaped(t, h2ChromiumShape)
		done := roundTripAsync(conn, &H2Request{
			Method: "GET", Scheme: "https", Authority: "example.test", Path: "/",
		})
		head := origin.readHead(t)
		require.NoError(t, origin.framer.WriteRSTStream(head.streamID+2, http2.ErrCodeCancel))
		result := awaitTrip(t, done)
		require.Error(t, result.err)
		require.ErrorIs(t, result.err, ErrH2OutOfSubset)
		assert.Equal(t, ClassH2, ClassOf(result.err))
	})

	t.Run("unknown family", func(t *testing.T) {
		shim := New(true)
		_, err := shim.H2Client(&Capture{Verdict: VerdictReplayable, Family: "opera"})
		require.Error(t, err)
		require.ErrorIs(t, err, ErrH2OutOfSubset)
		assert.Equal(t, ClassH2, ClassOf(err))
	})

	t.Run("no family and no profile", func(t *testing.T) {
		_, err := New(true).H2Client(&Capture{Verdict: VerdictECH})
		require.Error(t, err)
		assert.Equal(t, ClassPolicy, ClassOf(err))
		assert.Contains(t, err.Error(), KeyProfile)
	})
}
