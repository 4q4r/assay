package quic

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	quicgo "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
)

// datagramCapsuleType is the Capsule Protocol DATAGRAM capsule (RFC 9297,
// section 3): the capsule fallback carries the same Context-ID-prefixed UDP
// payload as an HTTP Datagram.
const datagramCapsuleType http3.CapsuleType = 0x00

// capsuleHeaderSlack is the largest Context ID varint a valid DATAGRAM
// capsule can carry before its UDP payload. The capsule parser exposes the
// peer-declared body length, so reads are bounded by payload + this slack + a
// one-byte overflow sentinel (§15.8.6): a larger capsule is drained, dropped,
// and counted instead of buffered.
const capsuleHeaderSlack = 8

// Datagram codec verdicts. Every malformed or oversized client datagram is
// dropped and counted; it never closes the flow.
var (
	errDatagramFrame    = errors.New("quic: malformed datagram frame")
	errDatagramContext  = errors.New("quic: unsupported datagram context id")
	errDatagramOversize = errors.New("quic: datagram exceeds the max UDP payload")
	// errCapsuleMalformed is fatal: a truncated capsule is a protocol error
	// and closes the flow (§15.8.6).
	errCapsuleMalformed = errors.New("quic: malformed capsule")
)

// parseContextID splits the HTTP Datagram Context ID varint off the wire
// payload. Only Context ID 0 (the UDP payload context) is defined here.
func parseContextID(data []byte) (uint64, int, error) {
	contextID, n, err := quicvarint.Parse(data)
	if err != nil {
		return 0, 0, fmt.Errorf("%w: %w", errDatagramFrame, err)
	}
	return contextID, n, nil
}

// decodeDatagramPayload validates one Context-ID-prefixed datagram and
// returns exactly the UDP payload. An oversize payload is an error, never a
// truncation.
func decodeDatagramPayload(data []byte, maxPayload int) ([]byte, error) {
	contextID, n, err := parseContextID(data)
	if err != nil {
		return nil, err
	}
	if contextID != 0 {
		return nil, fmt.Errorf("%w: %d", errDatagramContext, contextID)
	}
	payload := data[n:]
	if len(payload) > maxPayload {
		return nil, fmt.Errorf("%w: %d > %d", errDatagramOversize, len(payload), maxPayload)
	}
	return payload, nil
}

// encodeDatagramPayload appends one UDP payload behind the zero Context ID to
// dst and returns the extended slice. dst is the caller's per-flow scratch:
// its previous contents are discarded and it is reused for every datagram.
func encodeDatagramPayload(dst, payload []byte) []byte {
	dst = quicvarint.Append(dst[:0], 0)
	return append(dst, payload...)
}

// datagramIO is the flow's client media: HTTP Datagrams or the capsule
// fallback. SendDatagram copies the payload before returning, so the caller
// may reuse it immediately; ReceiveDatagram returns a fresh slice that the
// caller owns.
type datagramIO interface {
	SendDatagram(payload []byte) error
	ReceiveDatagram(ctx context.Context) ([]byte, error)
	Close() error
}

// newClientIO selects the media by the client's negotiated SETTINGS.
//
//nolint:ireturn // the media is chosen at runtime; the caller drives the seam.
func newClientIO(stream *http3.Stream, datagrams bool, maxPayload int) datagramIO {
	if datagrams {
		return &datagramStreamIO{stream: stream}
	}
	return &capsuleStreamIO{
		stream:     stream,
		parser:     http3.NewCapsuleParser(stream),
		maxPayload: maxPayload,
	}
}

// datagramStreamIO carries datagrams as HTTP Datagrams (the primary path).
// scratch is the per-flow encode buffer: SendDatagram is driven only by the
// flow's single relay reader, and http3 copies the payload before returning.
type datagramStreamIO struct {
	stream  *http3.Stream
	scratch []byte
}

func (d *datagramStreamIO) SendDatagram(payload []byte) error {
	d.scratch = encodeDatagramPayload(d.scratch, payload)
	return d.stream.SendDatagram(d.scratch)
}

func (d *datagramStreamIO) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	return d.stream.ReceiveDatagram(ctx)
}

// Close cancels the stream's read side so a blocked datagram read cannot
// outlive the flow.
func (d *datagramStreamIO) Close() error {
	d.stream.CancelRead(quicgo.StreamErrorCode(http3.ErrCodeNoError))
	return nil
}

// capsuleStream is the request-stream surface the capsule fallback needs.
// *http3.Stream implements it; the unit tests substitute an in-memory pipe.
type capsuleStream interface {
	io.Reader
	io.Writer
	SetReadDeadline(deadline time.Time) error
	CancelRead(code quicgo.StreamErrorCode)
}

// capsuleStreamIO carries datagrams as DATAGRAM capsules over the request
// stream for clients that did not negotiate HTTP Datagrams. scratch is the
// per-flow encode buffer, reused like datagramStreamIO's: WriteCapsule writes
// the body synchronously before returning.
type capsuleStreamIO struct {
	stream     capsuleStream
	parser     *http3.CapsuleParser
	maxPayload int
	scratch    []byte
}

// SendDatagram writes one DATAGRAM capsule to the request stream.
func (c *capsuleStreamIO) SendDatagram(payload []byte) error {
	c.scratch = encodeDatagramPayload(c.scratch, payload)
	return http3.WriteCapsule(capsuleWriter{w: c.stream}, datagramCapsuleType, c.scratch)
}

// capsuleWriter adapts the response stream to the quicvarint.Writer the
// capsule encoder needs (Write + WriteByte), writing through unbuffered.
type capsuleWriter struct{ w io.Writer }

func (c capsuleWriter) Write(data []byte) (int, error) { return c.w.Write(data) }

func (c capsuleWriter) WriteByte(value byte) error {
	_, err := c.w.Write([]byte{value})
	return err
}

// ReceiveDatagram reads the next DATAGRAM capsule. Non-DATAGRAM capsules are
// discarded, a clean stream end is io.EOF, and a truncated capsule is the
// fatal errCapsuleMalformed. The capsule body is peer-sized, so the buffered
// read is bounded by max_udp_payload plus the context-id slack; a larger body
// is drained, dropped as errDatagramOversize, and never buffered (§15.8.6).
func (c *capsuleStreamIO) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	if deadline, ok := ctx.Deadline(); ok {
		_ = c.stream.SetReadDeadline(deadline)
	} else {
		_ = c.stream.SetReadDeadline(time.Time{})
	}
	limit := int64(c.maxPayload+capsuleHeaderSlack) + 1
	for {
		capsuleType, reader, err := c.parser.Next()
		if err != nil {
			if errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, fmt.Errorf("%w: %w", errCapsuleMalformed, err)
			}
			return nil, err
		}
		if capsuleType != datagramCapsuleType {
			if err := reader.Discard(); err != nil {
				if errors.Is(err, io.ErrUnexpectedEOF) {
					return nil, fmt.Errorf("%w: %w", errCapsuleMalformed, err)
				}
				return nil, err
			}
			continue
		}
		return c.readCapsuleBody(reader, limit)
	}
}

// readCapsuleBody buffers one DATAGRAM capsule body up to the flow's bound. An
// over-cap body is drained so the parser can advance and reported as a
// droppable oversize unit instead of being buffered (§15.8.6).
func (c *capsuleStreamIO) readCapsuleBody(reader http3.CapsuleReader, limit int64) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(reader, limit))
	if err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, fmt.Errorf("%w: %w", errCapsuleMalformed, err)
		}
		return nil, err
	}
	if int64(len(body)) != limit {
		return body, nil
	}
	if err := reader.Discard(); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, fmt.Errorf("%w: %w", errCapsuleMalformed, err)
		}
		return nil, err
	}
	return nil, fmt.Errorf("%w: capsule body exceeds %d bytes", errDatagramOversize, limit)
}

// Close cancels the stream's read side so a blocked capsule read cannot
// outlive the flow.
func (c *capsuleStreamIO) Close() error {
	c.stream.CancelRead(quicgo.StreamErrorCode(http3.ErrCodeNoError))
	return nil
}
