//go:build !nomimicry

package mimicry

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// h2FramePayload is the client frame payload ceiling the RFC fixes for an
// unnegotiated MAX_FRAME_SIZE. The origin may announce larger; writes stay at
// this size, which is always legal.
const h2FramePayload = 1 << 14

// h2Shape is one browser family's origin-leg HTTP/2 shape (§15.4.1). The
// SETTINGS parameter ids, order and values come from the family's published
// profile; the pseudo-header order follows the design contract (Chromium/Edge
// `:method :authority :scheme :path`, Firefox `:method :scheme :authority
// :path`; Safari is not named by the design and uses the default order).
type h2Shape struct {
	family              string
	settings            []http2.Setting
	initialWindowUpdate uint32
	pseudoOrder         []string
	headerTableSize     uint32
}

// The three family tables. Settings values and the connection flow are the
// factual profile values of Chrome 133, Firefox 120 and Safari 16.0
// (cross-checked against bogdanfinn/tls-client's BSD-licensed profile data,
// which mirrors the browsers' wire behaviour); the design fixes the orders.
var (
	h2ChromiumShape = h2Shape{
		family: FamilyChromium,
		settings: []http2.Setting{
			{ID: http2.SettingHeaderTableSize, Val: 65536},
			{ID: http2.SettingEnablePush, Val: 0},
			{ID: http2.SettingInitialWindowSize, Val: 6291456},
			{ID: http2.SettingMaxHeaderListSize, Val: 262144},
		},
		initialWindowUpdate: 15663105,
		pseudoOrder:         []string{":method", ":authority", ":scheme", ":path"},
		headerTableSize:     65536,
	}
	h2FirefoxShape = h2Shape{
		family: FamilyFirefox,
		settings: []http2.Setting{
			{ID: http2.SettingHeaderTableSize, Val: 65536},
			{ID: http2.SettingInitialWindowSize, Val: 131072},
			{ID: http2.SettingMaxFrameSize, Val: 16384},
		},
		initialWindowUpdate: 12517377,
		pseudoOrder:         []string{":method", ":scheme", ":authority", ":path"},
		headerTableSize:     65536,
	}
	h2SafariShape = h2Shape{
		family: FamilySafari,
		settings: []http2.Setting{
			{ID: http2.SettingInitialWindowSize, Val: 4194304},
			{ID: http2.SettingMaxConcurrentStreams, Val: 100},
		},
		initialWindowUpdate: 10485760,
		// The design pins the Chromium/Edge and Firefox orders only; Safari
		// follows its published profile order (method, scheme, path, authority).
		pseudoOrder:     []string{":method", ":scheme", ":path", ":authority"},
		headerTableSize: 4096,
	}
)

// h2ShapeFor resolves the family table; an unknown family is out of subset.
func h2ShapeFor(family string) (h2Shape, error) {
	switch family {
	case FamilyChromium:
		return h2ChromiumShape, nil
	case FamilyFirefox:
		return h2FirefoxShape, nil
	case FamilySafari:
		return h2SafariShape, nil
	default:
		return h2Shape{}, classified("h2", ClassH2,
			fmt.Errorf("%w: unknown browser family %q", ErrH2OutOfSubset, family))
	}
}

// H2Client implements Shim.H2Client: it returns the origin-leg shaper for the
// capture's family. A non-replayable capture has no family, so the configured
// profile supplies it (the only case where a profile shapes h2 traffic).
//
//nolint:ireturn // Shim.H2Client is the package contract; the concrete shaper stays private.
func (s *replayShim) H2Client(capture *Capture) (H2Client, error) {
	if !s.opts.Enabled {
		return nil, ErrUnsupported
	}
	var family string
	switch {
	case capture != nil && capture.replayable():
		family = capture.FamilyName()
	case s.opts.Profile != "":
		profile, err := resolveProfile(s.opts.Profile)
		if err != nil {
			return nil, err
		}
		family = profile.Family
	default:
		return nil, classified("h2", ClassPolicy,
			fmt.Errorf("mimicry: %s must be set to shape HTTP/2 without a replayable capture", KeyProfile))
	}
	shape, err := h2ShapeFor(family)
	if err != nil {
		return nil, err
	}
	return &h2ShapedClient{shape: shape}, nil
}

// h2ShapedClient is the family shape; Connect binds it to one verified origin
// TLS leg.
type h2ShapedClient struct {
	shape h2Shape
}

// Connect performs the HTTP/2 client preface, emits the shaped SETTINGS and
// initial WINDOW_UPDATE, and waits for the origin's SETTINGS.
//
//nolint:ireturn // H2Client.Connect returns the H2Conn contract; the concrete conn stays private.
func (c *h2ShapedClient) Connect(conn net.Conn) (H2Conn, error) {
	if conn == nil {
		return nil, classified("h2", ClassH2, errors.New("nil origin connection"))
	}
	shaped := &h2Conn{
		conn:           conn,
		framer:         http2.NewFramer(conn, conn),
		shape:          c.shape,
		connSendWindow: h2DefaultWindow,
		peerInitialWin: h2DefaultWindow,
		nextStreamID:   1,
	}
	shaped.encBuf = new(bytes.Buffer)
	shaped.encoder = hpack.NewEncoder(shaped.encBuf)
	// The decoder table mirrors the size we announce, so the origin's encoder
	// is allowed to use the whole table.
	shaped.framer.ReadMetaHeaders = hpack.NewDecoder(c.shape.headerTableSize, nil)
	if err := shaped.handshake(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return shaped, nil
}

const (
	h2DefaultWindow = 65535
	h2MaxWindow     = 1<<31 - 1
)

// h2Conn is one shaped HTTP/2 client connection. It multiplexes nothing: the
// rotation origin leg carries one request at a time, which keeps frame and
// flow-control state small and auditable.
type h2Conn struct {
	conn    net.Conn
	framer  *http2.Framer
	shape   h2Shape
	encoder *hpack.Encoder
	encBuf  *bytes.Buffer
	ctxStop func() bool

	mu     sync.Mutex
	closed bool
	err    error

	settingsSeen     bool
	peerInitialWin   int64
	connSendWindow   int64
	nextStreamID     uint32
	recvStreamBudget int64

	stream *h2Stream
}

// h2Stream is the single active request stream.
type h2Stream struct {
	id         uint32
	sendWindow int64
	response   *H2Response
	body       *h2Body
	done       bool
	stopBody   bool
}

// h2Body streams decoded DATA payloads to the caller and returns flow-control
// credit for consumed bytes.
type h2Body struct {
	conn   *h2Conn
	stream *h2Stream
	queue  [][]byte
	err    error
	closed bool
}

// handshake writes the preface/shape and consumes the origin SETTINGS.
func (c *h2Conn) handshake() error {
	if _, err := io.WriteString(c.conn, http2.ClientPreface); err != nil {
		return classified("h2", ClassH2, err)
	}
	if err := c.framer.WriteSettings(c.shape.settings...); err != nil {
		return classified("h2", ClassH2, err)
	}
	if c.shape.initialWindowUpdate > 0 {
		if err := c.framer.WriteWindowUpdate(0, c.shape.initialWindowUpdate); err != nil {
			return classified("h2", ClassH2, err)
		}
	}
	c.connSendWindow = h2DefaultWindow
	for !c.settingsSeen {
		if err := c.nextFrame(); err != nil {
			return err
		}
	}
	return nil
}

// RoundTrip performs one shaped request and returns the response head with a
// streaming body.
func (c *h2Conn) RoundTrip(ctx context.Context, request *H2Request) (*H2Response, error) {
	if request == nil {
		return nil, classified("h2", ClassH2, errors.New("nil request"))
	}
	if err := c.currentErr(); err != nil {
		return nil, err
	}
	// The context covers the whole exchange including body streaming, so it is
	// stopped on Close rather than when RoundTrip returns.
	c.mu.Lock()
	if c.ctxStop == nil {
		c.ctxStop = context.AfterFunc(ctx, func() { c.abort(ctx.Err()) })
	}
	c.mu.Unlock()

	stream := &h2Stream{
		id:         c.nextStreamID,
		sendWindow: c.peerInitialWin,
	}
	c.nextStreamID += 2
	if c.nextStreamID == 0 {
		return nil, classified("h2", ClassH2, errors.New("stream id exhausted"))
	}
	c.stream = stream

	noBody := request.Body == nil
	if err := c.writeHead(stream.id, request, noBody); err != nil {
		return nil, err
	}
	if !noBody {
		if err := c.writeBody(stream, request.Body); err != nil {
			return nil, err
		}
	}
	for stream.response == nil {
		if err := c.nextFrame(); err != nil {
			return nil, err
		}
	}
	return stream.response, nil
}

// Close releases the shaped connection.
func (c *h2Conn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	stop := c.ctxStop
	c.mu.Unlock()
	if stop != nil {
		stop()
	}
	return c.conn.Close()
}

// abort records the first error and tears the connection down so a blocked
// frame read returns instead of waiting for the origin.
func (c *h2Conn) abort(err error) {
	if err == nil {
		err = context.Canceled
	}
	c.mu.Lock()
	if c.err == nil {
		c.err = classified("h2", ClassH2, err)
	}
	alreadyClosed := c.closed
	c.closed = true
	c.mu.Unlock()
	if !alreadyClosed {
		_ = c.conn.Close()
	}
}

func (c *h2Conn) currentErr() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// fail records a terminal protocol error.
func (c *h2Conn) fail(err error) error {
	c.mu.Lock()
	if c.err == nil {
		c.err = err
	}
	stored := c.err
	c.mu.Unlock()
	return stored
}

// writeHead encodes one request head: pseudo headers in the family order, then
// the ordinary fields in arrival order, lowercased, with hop-by-hop and host
// fields removed. Nothing is added.
func (c *h2Conn) writeHead(streamID uint32, request *H2Request, endStream bool) error {
	c.encBuf.Reset()
	for _, name := range c.shape.pseudoOrder {
		if err := c.encoder.WriteField(hpack.HeaderField{Name: name, Value: pseudoValue(name, request)}); err != nil {
			return classified("h2", ClassH2, err)
		}
	}
	if err := c.writeRegular(request.Headers); err != nil {
		return err
	}
	return c.writeHeaderBlock(streamID, c.encBuf.String(), endStream)
}

// pseudoValue derives one pseudo header from the request fields; scheme and
// path carry their RFC 9113 defaults when the caller left them empty.
func pseudoValue(name string, request *H2Request) string {
	switch name {
	case ":method":
		return request.Method
	case ":authority":
		return request.Authority
	case ":scheme":
		if request.Scheme != "" {
			return request.Scheme
		}
		return "https"
	case ":path":
		if request.Path != "" {
			return request.Path
		}
		return "/"
	}
	return ""
}

// writeRegular emits the ordinary fields as captured: arrival order, lowercase,
// hop-by-hop and host fields removed, nothing injected.
func (c *h2Conn) writeRegular(headers []H2Header) error {
	for _, field := range headers {
		name := strings.ToLower(strings.TrimSpace(field.Name))
		if name == "" || strings.HasPrefix(name, ":") || name == "host" || h2HopByHop(name) {
			continue
		}
		if err := c.encoder.WriteField(hpack.HeaderField{Name: name, Value: field.Value}); err != nil {
			return classified("h2", ClassH2, err)
		}
	}
	return nil
}

// writeHeaderBlock writes HEADERS plus CONTINUATION frames.
func (c *h2Conn) writeHeaderBlock(streamID uint32, block string, endStream bool) error {
	first := block
	if len(first) > h2FramePayload {
		first = first[:h2FramePayload]
	}
	rest := block[len(first):]
	if err := c.framer.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      streamID,
		BlockFragment: []byte(first),
		EndStream:     endStream,
		EndHeaders:    len(rest) == 0,
	}); err != nil {
		return classified("h2", ClassH2, err)
	}
	for len(rest) > 0 {
		chunk := rest
		if len(chunk) > h2FramePayload {
			chunk = chunk[:h2FramePayload]
		}
		rest = rest[len(chunk):]
		if err := c.framer.WriteContinuation(streamID, len(rest) == 0, []byte(chunk)); err != nil {
			return classified("h2", ClassH2, err)
		}
	}
	return nil
}

// writeBody streams the request body as DATA frames inside both flow-control
// windows. A response head arriving early stops the upload without an error.
func (c *h2Conn) writeBody(stream *h2Stream, body io.Reader) error {
	buf := make([]byte, h2FramePayload)
	for {
		if stream.stopBody {
			return nil
		}
		limit := min(int64(len(buf)), c.connSendWindow, stream.sendWindow)
		if limit <= 0 {
			if err := c.nextFrame(); err != nil {
				return err
			}
			continue
		}
		read, readErr := body.Read(buf[:limit])
		if read > 0 {
			if err := c.framer.WriteData(stream.id, readErr == io.EOF, buf[:read]); err != nil {
				return classified("h2", ClassH2, err)
			}
			c.connSendWindow -= int64(read)
			stream.sendWindow -= int64(read)
		}
		switch {
		case readErr == io.EOF:
			if read == 0 {
				if err := c.framer.WriteData(stream.id, true, nil); err != nil {
					return classified("h2", ClassH2, err)
				}
			}
			return nil
		case readErr != nil:
			return classified("h2", ClassH2, readErr)
		case read == 0:
			return classified("h2", ClassH2, io.ErrNoProgress)
		}
		if stream.stopBody {
			return nil
		}
	}
}

// nextFrame reads and dispatches one frame, handling control frames inline.
func (c *h2Conn) nextFrame() error {
	if err := c.currentErr(); err != nil {
		return err
	}
	frame, err := c.framer.ReadFrame()
	if err != nil {
		if stored := c.currentErr(); stored != nil {
			return stored
		}
		return classified("h2", ClassH2, err)
	}
	switch frame := frame.(type) {
	case *http2.SettingsFrame:
		return c.handleSettings(frame)
	case *http2.PingFrame:
		return c.handlePing(frame)
	case *http2.WindowUpdateFrame:
		if err := c.applyWindowUpdate(frame); err != nil {
			return c.fail(err)
		}
		return nil
	case *http2.MetaHeadersFrame:
		if err := c.applyResponse(frame); err != nil {
			return c.fail(err)
		}
		return nil
	case *http2.DataFrame:
		if err := c.applyData(frame); err != nil {
			return c.fail(err)
		}
		return nil
	default:
		return c.failOddFrame(frame)
	}
}

// handleSettings acknowledges the origin's SETTINGS after applying them.
func (c *h2Conn) handleSettings(frame *http2.SettingsFrame) error {
	if frame.IsAck() {
		return nil
	}
	if err := c.applySettings(frame); err != nil {
		return c.fail(err)
	}
	if err := c.framer.WriteSettingsAck(); err != nil {
		return c.fail(classified("h2", ClassH2, err))
	}
	return nil
}

// handlePing echoes a PING that is not an acknowledgement.
func (c *h2Conn) handlePing(frame *http2.PingFrame) error {
	if !frame.IsAck() {
		if err := c.framer.WritePing(true, frame.Data); err != nil {
			return c.fail(classified("h2", ClassH2, err))
		}
	}
	return nil
}

// failOddFrame classifies every frame outside the supported subset.
func (c *h2Conn) failOddFrame(frame http2.Frame) error {
	switch frame := frame.(type) {
	case *http2.GoAwayFrame:
		return c.fail(classified("h2", ClassH2,
			fmt.Errorf("origin GOAWAY code=%v debug=%q", frame.ErrCode, frame.DebugData())))
	case *http2.RSTStreamFrame:
		if c.stream == nil || frame.StreamID != c.stream.id {
			return c.fail(classified("h2", ClassH2,
				fmt.Errorf("%w: RST_STREAM for unknown stream %d", ErrH2OutOfSubset, frame.StreamID)))
		}
		return c.fail(classified("h2", ClassH2,
			fmt.Errorf("origin aborted the stream: RST_STREAM code=%v", frame.ErrCode)))
	case *http2.PushPromiseFrame:
		return c.fail(classified("h2", ClassH2,
			fmt.Errorf("%w: server push", ErrH2OutOfSubset)))
	case *http2.PriorityFrame, *http2.PriorityUpdateFrame:
		return c.fail(classified("h2", ClassH2,
			fmt.Errorf("%w: priority signal", ErrH2OutOfSubset)))
	case *http2.HeadersFrame:
		// ReadMetaHeaders is configured, so a bare HEADERS frame means the
		// decoder rejected the block or the frame is a malformed continuation.
		return c.fail(classified("h2", ClassH2,
			fmt.Errorf("%w: undecoded HEADERS frame", ErrH2OutOfSubset)))
	default:
		return c.fail(classified("h2", ClassH2,
			fmt.Errorf("%w: frame %T", ErrH2OutOfSubset, frame)))
	}
}

func (c *h2Conn) applySettings(frame *http2.SettingsFrame) error {
	c.settingsSeen = true
	for index := range frame.NumSettings() {
		setting := frame.Setting(index)
		switch setting.ID {
		case http2.SettingInitialWindowSize:
			delta := int64(setting.Val) - c.peerInitialWin
			c.peerInitialWin = int64(setting.Val)
			if c.stream != nil {
				c.stream.sendWindow += delta
				if c.stream.sendWindow > h2MaxWindow {
					return classified("h2", ClassH2, errors.New("stream flow window overflow"))
				}
			}
		case http2.SettingMaxFrameSize:
			if setting.Val < h2FramePayload {
				return classified("h2", ClassH2, errors.New("origin announced an illegal MAX_FRAME_SIZE"))
			}
		case http2.SettingHeaderTableSize, http2.SettingEnablePush,
			http2.SettingMaxConcurrentStreams, http2.SettingMaxHeaderListSize,
			http2.SettingEnableConnectProtocol, http2.SettingNoRFC7540Priorities:
			// Informational for this client: the encoder keeps the default
			// table, the subset never pushes and never sends priority signals.
		default:
			// RFC 9113 §6.5.2: unknown SETTINGS identifiers are ignored.
		}
	}
	return nil
}

func (c *h2Conn) applyWindowUpdate(frame *http2.WindowUpdateFrame) error {
	if frame.Increment == 0 {
		return classified("h2", ClassH2, errors.New("zero WINDOW_UPDATE increment"))
	}
	if frame.StreamID == 0 {
		c.connSendWindow += int64(frame.Increment)
		if c.connSendWindow > h2MaxWindow {
			return classified("h2", ClassH2, errors.New("connection flow window overflow"))
		}
		return nil
	}
	if c.stream == nil || frame.StreamID != c.stream.id {
		return classified("h2", ClassH2,
			fmt.Errorf("%w: WINDOW_UPDATE for unknown stream %d", ErrH2OutOfSubset, frame.StreamID))
	}
	c.stream.sendWindow += int64(frame.Increment)
	if c.stream.sendWindow > h2MaxWindow {
		return classified("h2", ClassH2, errors.New("stream flow window overflow"))
	}
	return nil
}

// applyResponse decodes an initial response head or a trailer section.
func (c *h2Conn) applyResponse(frame *http2.MetaHeadersFrame) error {
	if c.stream == nil || frame.StreamID != c.stream.id {
		return classified("h2", ClassH2,
			fmt.Errorf("%w: HEADERS for unknown stream %d", ErrH2OutOfSubset, frame.StreamID))
	}
	if c.stream.response != nil {
		// Trailers: merge into the response header view.
		for _, field := range frame.Fields {
			if strings.HasPrefix(field.Name, ":") {
				return classified("h2", ClassH2,
					fmt.Errorf("%w: pseudo-header %q in trailers", ErrH2OutOfSubset, field.Name))
			}
			c.stream.response.Headers.Add(field.Name, field.Value)
			c.stream.response.HeaderOrder = append(c.stream.response.HeaderOrder,
				H2Header{Name: field.Name, Value: field.Value})
		}
		if frame.StreamEnded() {
			c.stream.done = true
		}
		return nil
	}
	statusText := frame.PseudoValue("status")
	status, err := strconv.Atoi(statusText)
	if err != nil || status < 100 || status > 999 {
		return classified("h2", ClassH2, fmt.Errorf("invalid response status %q", statusText))
	}
	response := &H2Response{
		Status:  status,
		Headers: make(http.Header, len(frame.Fields)),
	}
	for _, field := range frame.Fields {
		if strings.HasPrefix(field.Name, ":") {
			if field.Name != ":status" {
				return classified("h2", ClassH2,
					fmt.Errorf("%w: unexpected response pseudo-header %q", ErrH2OutOfSubset, field.Name))
			}
			continue
		}
		response.Headers.Add(field.Name, field.Value)
		response.HeaderOrder = append(response.HeaderOrder, H2Header{Name: field.Name, Value: field.Value})
	}
	body := &h2Body{conn: c, stream: c.stream}
	c.stream.body = body
	c.stream.response = response
	c.stream.stopBody = true
	response.Body = body
	if frame.StreamEnded() {
		c.stream.done = true
	}
	return nil
}

// applyData queues DATA payload for the body reader.
func (c *h2Conn) applyData(frame *http2.DataFrame) error {
	if c.stream == nil || frame.StreamID != c.stream.id {
		return classified("h2", ClassH2,
			fmt.Errorf("%w: DATA for unknown stream %d", ErrH2OutOfSubset, frame.StreamID))
	}
	if c.stream.body == nil {
		return classified("h2", ClassH2,
			fmt.Errorf("%w: DATA before response HEADERS", ErrH2OutOfSubset))
	}
	if payload := frame.Data(); len(payload) > 0 {
		c.stream.body.queue = append(c.stream.body.queue, append([]byte(nil), payload...))
	}
	if frame.StreamEnded() {
		c.stream.done = true
	}
	return nil
}

// Read implements io.Reader over the decoded DATA stream.
func (b *h2Body) Read(dst []byte) (int, error) {
	for {
		if len(b.queue) > 0 {
			chunk := b.queue[0]
			read := copy(dst, chunk)
			if read == len(chunk) {
				b.queue = b.queue[1:]
			} else {
				b.queue[0] = chunk[read:]
			}
			if read > 0 && b.conn != nil {
				b.conn.replenish(b.stream.id, int64(read))
			}
			return read, nil
		}
		if b.err != nil {
			return 0, b.err
		}
		if b.stream.done {
			return 0, io.EOF
		}
		if err := b.conn.nextFrame(); err != nil {
			b.err = err
			return 0, err
		}
	}
}

// Close aborts an unfinished stream so the origin stops sending.
func (b *h2Body) Close() error {
	if b.closed {
		return nil
	}
	b.closed = true
	if b.stream.done || b.err != nil || b.conn.currentErr() != nil {
		//nolint:nilerr // the stored stream error is the reason to stop, not a failure to report here.
		return nil
	}
	_ = b.conn.framer.WriteRSTStream(b.stream.id, http2.ErrCodeCancel)
	return nil
}

// replenish returns consumed receive-window credit on both levels.
func (c *h2Conn) replenish(streamID uint32, consumed int64) {
	if consumed <= 0 {
		return
	}
	c.recvStreamBudget += consumed
	if c.recvStreamBudget < h2FramePayload {
		return
	}
	increment := uint32(c.recvStreamBudget) //nolint:gosec // G115: the budget is credited below h2MaxWindow (2^31).
	c.recvStreamBudget = 0
	_ = c.framer.WriteWindowUpdate(0, increment)
	if c.stream != nil && !c.stream.done {
		_ = c.framer.WriteWindowUpdate(streamID, increment)
	}
}

// h2HopByHop reports whether a field is connection-specific and therefore not
// legal on an h2 stream.
func h2HopByHop(name string) bool {
	switch name {
	case "connection", "keep-alive", "proxy-connection", "proxy-authenticate",
		"proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade":
		return true
	}
	return false
}
