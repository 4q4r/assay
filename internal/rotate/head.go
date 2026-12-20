package rotate

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// Ordered HTTP/1.1 head limits: 64 KiB total, 16 KiB per field line,
// at most 128 fields. One parser serves every path, so a peer's arrival order
// and casing survive exactly one code path.
const (
	headMaxBytes     = 64 << 10
	headMaxLineBytes = 16 << 10
	headMaxFields    = 128
)

// maxChunkSize is the largest representable chunk size that can still carry its
// own CRLF terminator: a chunk declares its data length, and the trailing CRLF
// adds two bytes, so MaxInt64 and MaxInt64-1 cannot be framed (R40). 8 EiB is
// unreachable in any legitimate stream, so the bound costs nothing.
const maxChunkSize = 1<<63 - 3

// HeaderField is one header field exactly as it arrived (name casing kept).
type HeaderField struct {
	Name  string
	Value string
}

// Head is one parsed HTTP/1.x head: the start line and the ordered fields.
type Head struct {
	Line   string
	Fields []HeaderField
}

// Strict-parser failures. They are typed so the handler can distinguish a
// client protocol error (400) from an origin failure (502).
var (
	errHeadBadLineEnding   = errors.New("rotate: head line is not CRLF-terminated")
	errHeadLineTooLong     = errors.New("rotate: head line exceeds 16 KiB")
	errHeadTooLarge        = errors.New("rotate: head exceeds 64 KiB")
	errHeadTooManyFields   = errors.New("rotate: head has more than 128 fields")
	errHeadObsFold         = errors.New("rotate: obs-fold is not allowed")
	errHeadNUL             = errors.New("rotate: NUL byte in head")
	errHeadFramingConflict = errors.New("rotate: Content-Length with Transfer-Encoding")
	errHeadMalformedField  = errors.New("rotate: malformed header field")
	errHeadEmptyLine       = errors.New("rotate: empty start line")

	// errHeadConflictingContentLength is RFC 9112 §6.3: duplicate
	// Content-Length values must be identical, otherwise the message framing
	// is ambiguous (request smuggling guard).
	errHeadConflictingContentLength = errors.New("rotate: conflicting Content-Length values")

	// Chunked framing failures. A bare LF, a non-CRLF chunk terminator or a
	// size outside unsigned hex/MaxInt64 is a protocol error, never tolerated.
	errChunkSize       = errors.New("rotate: invalid chunk size")
	errChunkTerminator = errors.New("rotate: chunk data is not CRLF-terminated")
)

// readHeadLine reads one CRLF-terminated line within the head budget. A bare
// LF, an embedded CR or an over-long line is rejected; the trailing CRLF is not
// part of the returned value.
func readHeadLine(br *bufio.Reader, budget *int) (string, error) {
	var line []byte
	for {
		b, err := br.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) && len(line) > 0 {
				return "", io.ErrUnexpectedEOF
			}
			return "", err
		}
		*budget--
		if *budget < 0 {
			return "", errHeadTooLarge
		}
		if b == 0 {
			return "", errHeadNUL
		}
		if b == '\n' {
			if len(line) == 0 || line[len(line)-1] != '\r' {
				return "", errHeadBadLineEnding
			}
			line = line[:len(line)-1]
			if bytes.ContainsRune(line, '\r') {
				return "", errHeadBadLineEnding
			}
			return string(line), nil
		}
		line = append(line, b)
		if len(line) > headMaxLineBytes {
			return "", errHeadLineTooLong
		}
	}
}

// parseHeadField parses one "name: value" line, preserving the name casing and
// trimming the optional whitespace around the value.
func parseHeadField(line string) (HeaderField, error) {
	if line[0] == ' ' || line[0] == '\t' {
		return HeaderField{}, errHeadObsFold
	}
	name, value, ok := strings.Cut(line, ":")
	if !ok || name == "" {
		return HeaderField{}, errHeadMalformedField
	}
	if strings.ContainsAny(name, " \t") || strings.ContainsFunc(name, isControlByte) {
		return HeaderField{}, errHeadMalformedField
	}
	value = strings.Trim(value, " \t")
	if strings.ContainsFunc(value, func(r rune) bool { return r == 0 }) {
		return HeaderField{}, errHeadNUL
	}
	if !validContentLengthField(name, value) {
		return HeaderField{}, fmt.Errorf("%w: Content-Length %q", errHeadMalformedField, value)
	}
	return HeaderField{Name: name, Value: value}, nil
}

func isControlByte(r rune) bool { return r < 0x20 || r == 0x7f }

// headLineSpan marks one line's content inside the head buffer: the bytes
// between the line start and its CRLF.
type headLineSpan struct{ start, end int }

// headBytesInitial is the starting capacity of the head buffer when the head is
// not already buffered: one typical HTTP/1.1 head fits without a growth copy.
const headBytesInitial = 256

// readHead parses one request/response head from br.
func readHead(br *bufio.Reader) (*Head, error) {
	_, head, err := readHeadRaw(br, false)
	return head, err
}

// readRawHead parses one head and also returns its exact bytes, so the response
// path can re-emit the origin's head unchanged.
func readRawHead(br *bufio.Reader) ([]byte, *Head, error) {
	return readHeadRaw(br, true)
}

// headScanner accumulates one head byte by byte and validates each line as it
// completes. Splitting the per-byte and per-line steps keeps every function far
// below the cognitive-complexity cap and keeps the error order explicit.
type headScanner struct {
	builder    strings.Builder
	spans      [headMaxFields + 2]headLineSpan
	budget     int
	lineStart  int
	lineLen    int
	fields     int
	firstLine  bool
	prev       byte
	embeddedCR bool
}

// readHeadRaw scans one head as a byte slice and materializes it from a single
// buffer: every byte is appended to a strings.Builder whose buffer becomes the
// head string without a copy, so every Name, Value and the start Line is a
// substring of that one buffer instead of a separate string per line. Line
// validation happens as each line completes, exactly where the line-by-line
// parser validated it, so the first malformed line still decides the error.
func readHeadRaw(br *bufio.Reader, wantRaw bool) ([]byte, *Head, error) {
	scanner := headScanner{budget: headMaxBytes, firstLine: true}
	scanner.builder.Grow(headGrowHint(br))
	for {
		b, err := br.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) && scanner.lineLen > 0 {
				return nil, nil, io.ErrUnexpectedEOF
			}
			return nil, nil, err
		}
		headDone, stepErr := scanner.step(b)
		if stepErr != nil {
			return nil, nil, stepErr
		}
		if !headDone {
			continue
		}
		text := scanner.builder.String()
		head, headErr := materializeHead(text, scanner.spans[:scanner.fields+1])
		if headErr != nil {
			return nil, nil, headErr
		}
		if wantRaw {
			return []byte(text), head, nil
		}
		return nil, head, nil
	}
}

// step consumes one byte and reports whether it completed the head.
func (s *headScanner) step(b byte) (bool, error) {
	s.budget--
	if s.budget < 0 {
		return false, errHeadTooLarge
	}
	if b == 0 {
		return false, errHeadNUL
	}
	_ = s.builder.WriteByte(b)
	if b != '\n' {
		return false, s.appendLineByte(b)
	}
	return s.finishLine()
}

// appendLineByte tracks one non-LF byte: the line length cap, the CR that must
// directly precede the LF, and any CR that ends up inside the line content.
func (s *headScanner) appendLineByte(b byte) error {
	if s.prev == '\r' {
		s.embeddedCR = true
	}
	s.prev = b
	s.lineLen++
	if s.lineLen > headMaxLineBytes {
		return errHeadLineTooLong
	}
	return nil
}

// finishLine validates the CRLF-terminated line that just completed and
// records it: the start line, one header field, or the blank line that ends the
// head.
func (s *headScanner) finishLine() (bool, error) {
	if s.lineLen == 0 || s.prev != '\r' || s.embeddedCR {
		return false, errHeadBadLineEnding
	}
	start := s.lineStart
	contentEnd := s.builder.Len() - 2
	s.lineStart, s.lineLen, s.prev, s.embeddedCR = s.builder.Len(), 0, 0, false
	if s.firstLine {
		s.firstLine = false
		if contentEnd == start {
			return false, errHeadEmptyLine
		}
		s.spans[0] = headLineSpan{start: start, end: contentEnd}
		return false, nil
	}
	if contentEnd == start {
		return true, nil
	}
	// String() aliases the builder mid-write; checkHeadField reads it synchronously and never retains it.
	if err := checkHeadField(s.builder.String()[start:contentEnd]); err != nil {
		return false, err
	}
	s.fields++
	if s.fields > headMaxFields {
		return false, errHeadTooManyFields
	}
	s.spans[s.fields] = headLineSpan{start: start, end: contentEnd}
	return false, nil
}

// headGrowHint sizes the head buffer from what the reader already holds: when
// the whole head is buffered its exact length is used, so a typical head costs
// one allocation and never grows. A partially buffered head starts small.
func headGrowHint(br *bufio.Reader) int {
	if br.Buffered() == 0 {
		if _, err := br.Peek(1); err != nil {
			return headBytesInitial
		}
	}
	buffered, err := br.Peek(br.Buffered())
	if err != nil {
		return headBytesInitial
	}
	if index := bytes.Index(buffered, []byte("\r\n\r\n")); index >= 0 {
		return index + len("\r\n\r\n")
	}
	return headBytesInitial
}

// materializeHead builds the parsed head from the recorded line spans. Every
// string it returns is a substring of text, so the whole head shares one
// allocation; the framing-conflict check runs here, after the terminator,
// exactly where it ran in the line-by-line parser.
func materializeHead(text string, spans []headLineSpan) (*Head, error) {
	head := &Head{
		Line:   text[spans[0].start:spans[0].end],
		Fields: make([]HeaderField, 0, len(spans)-1),
	}
	sawCL, sawTE := false, false
	for _, span := range spans[1:] {
		field, err := parseHeadField(text[span.start:span.end])
		if err != nil {
			// Unreachable: checkHeadField validated the same line with the same
			// helpers, but the materializer stays the single owner of field
			// values.
			return nil, err
		}
		head.Fields = append(head.Fields, field)
		switch {
		// The helper is equal to strings.EqualFold for this literal (no s/k);
		// TestContentLengthNameFoldingMatchesEqualFold pins it.
		case equalFoldASCII(field.Name, "Content-Length"):
			sawCL = true
		case strings.EqualFold(field.Name, "Transfer-Encoding"):
			sawTE = true
		}
	}
	if sawCL && sawTE {
		return nil, errHeadFramingConflict
	}
	return head, nil
}

// checkHeadField validates one header field line exactly as parseHeadField
// does, without materializing a HeaderField. The head scanner calls it the
// moment a line completes so a malformed line keeps deciding the error before a
// later byte-level failure can.
func checkHeadField(line string) error {
	if line[0] == ' ' || line[0] == '\t' {
		return errHeadObsFold
	}
	colon := strings.IndexByte(line, ':')
	if colon < 1 {
		return errHeadMalformedField
	}
	name := line[:colon]
	for index := range len(name) {
		c := name[index]
		if c == ' ' || c == '\t' || c < 0x20 || c == 0x7f {
			return errHeadMalformedField
		}
	}
	value := strings.Trim(line[colon+1:], " \t")
	if strings.IndexByte(value, 0) >= 0 {
		return errHeadNUL
	}
	if !validContentLengthField(name, value) {
		return fmt.Errorf("%w: Content-Length %q", errHeadMalformedField, value)
	}
	return nil
}

// validContentLength reports whether value is the decimal form ParseUint
// accepts for a 63-bit Content-Length: base 10 rejects signs and underscores,
// leading zeros are accepted, and the bound is 1<<63-1 (the limit below).
func validContentLength(value string) bool {
	if value == "" {
		return false
	}
	const limit = uint64(1<<63 - 1)
	parsed := uint64(0)
	for index := range len(value) {
		c := value[index]
		if c < '0' || c > '9' {
			return false
		}
		digit := uint64(c - '0')
		if parsed > (limit-digit)/10 {
			return false
		}
		parsed = parsed*10 + digit
	}
	return true
}

// equalFoldASCII compares a header name against an ASCII literal ignoring ASCII
// case. Every header name compared here is ASCII, so Unicode folding would only
// add rune decoding.
func equalFoldASCII(name, literal string) bool {
	if len(name) != len(literal) {
		return false
	}
	for index := range len(name) {
		got := name[index]
		if got >= 'A' && got <= 'Z' {
			got += 'a' - 'A'
		}
		want := literal[index]
		if want >= 'A' && want <= 'Z' {
			want += 'a' - 'A'
		}
		if got != want {
			return false
		}
	}
	return true
}

// validContentLengthField reports whether a field that may be a Content-Length
// carries an acceptable value. It is the single validator behind both the
// scanner (checkHeadField) and the materializer (parseHeadField), so the two
// validation points cannot drift.
//
// The name test is equalFoldASCII, which for this literal accepts exactly the
// names strings.EqualFold accepts: Unicode simple folding compares one rune to
// one rune, and no non-ASCII rune folds to any letter of "Content-Length"
// (TestContentLengthNameFoldingMatchesEqualFold scans the whole rune space and
// pins that). A name that merely looks like the header, such as a Roman-numeral
// lookalike, is not a Content-Length for either parser.
func validContentLengthField(name, value string) bool {
	return !equalFoldASCII(name, "Content-Length") || validContentLength(value)
}

// writeHead serializes a head in arrival order and casing. The whole head is
// assembled in one exact-size buffer and emitted in one write: concatenating
// line by line allocated a string and a byte copy per call, and a single write
// is also the natural unit for a net.Conn.
func writeHead(w io.Writer, head *Head) error {
	if head == nil {
		return nil
	}
	out := make([]byte, 0, len(head.Line)+len("\r\n")+fieldsSize(head.Fields)+len("\r\n"))
	out = append(out, head.Line...)
	out = append(out, "\r\n"...)
	out = appendHeadFields(out, head.Fields)
	out = append(out, "\r\n"...)
	_, err := w.Write(out)
	return err
}

// writeForwardedHead emits a forwarded request head whose start line is still
// three tokens. Building the bytes from parts keeps the forwarded path free of
// a per-request Head and of the concatenated start-line string, while emitting
// exactly what writeHead emits for the equivalent Head.
func writeForwardedHead(w io.Writer, method, target, version string, fields []HeaderField) error {
	lineSize := len(method) + len(target) + len(version) + len(" ") + len(" ")
	out := make([]byte, 0, lineSize+len("\r\n")+fieldsSize(fields)+len("\r\n"))
	out = append(out, method...)
	out = append(out, ' ')
	out = append(out, target...)
	out = append(out, ' ')
	out = append(out, version...)
	out = append(out, "\r\n"...)
	out = appendHeadFields(out, fields)
	out = append(out, "\r\n"...)
	_, err := w.Write(out)
	return err
}

// fieldsSize returns the serialized size of every field line.
func fieldsSize(fields []HeaderField) int {
	size := 0
	for _, field := range fields {
		size += len(field.Name) + len(": ") + len(field.Value) + len("\r\n")
	}
	return size
}

// appendHeadFields appends every field line in arrival order and casing.
func appendHeadFields(out []byte, fields []HeaderField) []byte {
	for _, field := range fields {
		out = append(out, field.Name...)
		out = append(out, ": "...)
		out = append(out, field.Value...)
		out = append(out, "\r\n"...)
	}
	return out
}

// hopByHopNames is the fixed hop-by-hop set.
var hopByHopNames = map[string]bool{
	"connection":          true,
	"proxy-connection":    true,
	"keep-alive":          true,
	"te":                  true,
	"trailer":             true,
	"transfer-encoding":   true,
	"upgrade":             true,
	"proxy-authorization": true,
}

// stripHopByHop removes the fixed hop-by-hop set plus every field named by the
// Connection header. Transfer-Encoding is the body framing for a chunked
// message: dropping it while relaying chunk framing verbatim would leave the
// origin unable to decode the body, so only a chunked framing value survives
// the contract requires both "strip" and "relay chunked framing verbatim".
func stripHopByHop(fields []HeaderField) []HeaderField {
	named := make(map[string]bool)
	for _, field := range fields {
		if !strings.EqualFold(field.Name, "Connection") {
			continue
		}
		for token := range strings.SplitSeq(field.Value, ",") {
			token = strings.ToLower(strings.TrimSpace(token))
			if token != "" {
				named[token] = true
			}
		}
	}
	stripped := make([]HeaderField, 0, len(fields))
	for _, field := range fields {
		lower := strings.ToLower(field.Name)
		if lower == "transfer-encoding" {
			if hasChunkedToken(field.Value) {
				stripped = append(stripped, field)
			}
			continue
		}
		if hopByHopNames[lower] || named[lower] {
			continue
		}
		stripped = append(stripped, field)
	}
	return stripped
}

func hasChunkedToken(value string) bool {
	for token := range strings.SplitSeq(value, ",") {
		if strings.EqualFold(strings.TrimSpace(token), "chunked") {
			return true
		}
	}
	return false
}

// appendFieldValues appends every value of the named field in arrival order to dst.
// The caller owns the destination, so a stack buffer keeps the scan free of
// per-request allocations; append grows it when a head repeats a field more
// than the caller reserved.
func appendFieldValues(dst []string, fields []HeaderField, name string) []string {
	for _, field := range fields {
		if strings.EqualFold(field.Name, name) {
			dst = append(dst, field.Value)
		}
	}
	return dst
}

// firstFieldValue returns the first value of the named field.
func firstFieldValue(fields []HeaderField, name string) (string, bool) {
	for _, field := range fields {
		if strings.EqualFold(field.Name, name) {
			return field.Value, true
		}
	}
	return "", false
}

// bodyFramingMode is one of the three body framings the proxy relays.
type bodyFramingMode uint8

const (
	framingNone bodyFramingMode = iota
	framingContentLength
	framingChunked
	framingClose
)

type bodyFraming struct {
	mode   bodyFramingMode
	length int64
}

// commonContentLength parses every Content-Length value and enforces RFC 9112
// §6.3: duplicates are allowed only when they carry the same value. A present
// zero value is returned as a zero length so callers can treat it as a bodyless
// message.
func commonContentLength(values []string) (int64, error) {
	c := int64(0)
	for index, value := range values {
		length, err := strconv.ParseInt(value, 10, 64)
		if err != nil || length < 0 {
			return 0, fmt.Errorf("rotate: invalid Content-Length %q", value)
		}
		if index == 0 {
			c = length
			continue
		}
		if length != c {
			return 0, errHeadConflictingContentLength
		}
	}
	return c, nil
}

// requestFraming derives the request body framing.
func requestFraming(head *Head) (bodyFraming, error) {
	transferEncoding, hasTE := firstFieldValue(head.Fields, "Transfer-Encoding")
	// Four duplicate Content-Length values cover every legitimate client;
	// append grows the slice on a crafted head with more.
	var contentLengthScratch [4]string
	contentLengths := appendFieldValues(contentLengthScratch[:0], head.Fields, "Content-Length")
	if hasTE && len(contentLengths) > 0 {
		return bodyFraming{}, errHeadFramingConflict
	}
	if hasTE {
		if !hasChunkedToken(transferEncoding) {
			return bodyFraming{}, fmt.Errorf("rotate: unsupported Transfer-Encoding %q", transferEncoding)
		}
		return bodyFraming{mode: framingChunked}, nil
	}
	if len(contentLengths) > 0 {
		length, err := commonContentLength(contentLengths)
		if err != nil {
			return bodyFraming{}, err
		}
		if length == 0 {
			return bodyFraming{mode: framingNone}, nil
		}
		return bodyFraming{mode: framingContentLength, length: length}, nil
	}
	return bodyFraming{mode: framingNone}, nil
}

// responseFraming derives a response body framing for the given request method.
func responseFraming(head *Head, status int, requestMethod string) (bodyFraming, error) {
	if status >= 100 && status < 200 || status == 204 || status == 304 {
		return bodyFraming{mode: framingNone}, nil
	}
	if strings.EqualFold(requestMethod, "HEAD") {
		return bodyFraming{mode: framingNone}, nil
	}
	transferEncoding, hasTE := firstFieldValue(head.Fields, "Transfer-Encoding")
	if hasTE {
		if !hasChunkedToken(transferEncoding) {
			return bodyFraming{mode: framingClose}, nil
		}
		return bodyFraming{mode: framingChunked}, nil
	}
	var contentLengthScratch [4]string
	contentLengths := appendFieldValues(contentLengthScratch[:0], head.Fields, "Content-Length")
	if len(contentLengths) > 0 {
		length, err := commonContentLength(contentLengths)
		if err != nil {
			return bodyFraming{}, err
		}
		if length == 0 {
			return bodyFraming{mode: framingNone}, nil
		}
		return bodyFraming{mode: framingContentLength, length: length}, nil
	}
	return bodyFraming{mode: framingClose}, nil
}

// readChunkLine reads one chunk-framing line (size line or trailer) within the
// 16 KiB line budget. CRLF is mandatory and the returned line excludes it.
func readChunkLine(src *bufio.Reader) (string, error) {
	budget := headMaxLineBytes
	return readHeadLine(src, &budget)
}

// requireChunkCRLF consumes the CRLF that terminates chunk data.
func requireChunkCRLF(src *bufio.Reader) error {
	return requireChunkCRLFTo(io.Discard, src)
}

// copyChunked relays chunk framing verbatim: size lines, extensions, data,
// trailers and terminators are written exactly as read. No re-chunking.
func copyChunked(dst io.Writer, src *bufio.Reader) error {
	for {
		line, err := readChunkLine(src)
		if err != nil {
			return err
		}
		if _, err = io.WriteString(dst, line+"\r\n"); err != nil {
			return err
		}
		size, err := parseChunkSize(line)
		if err != nil {
			return err
		}
		if size == 0 {
			return copyTrailers(dst, src)
		}
		if _, err = io.CopyN(dst, src, size); err != nil {
			return err
		}
		if err = requireChunkCRLFTo(dst, src); err != nil {
			return err
		}
	}
}

// copyTrailers relays the trailer section after the terminal chunk.
func copyTrailers(dst io.Writer, src *bufio.Reader) error {
	for {
		trailer, err := readChunkLine(src)
		if err != nil {
			return err
		}
		if _, err = io.WriteString(dst, trailer+"\r\n"); err != nil {
			return err
		}
		if trailer == "" {
			return nil
		}
	}
}

// parseChunkSize parses an unsigned hex chunk size, ignoring extensions. The
// charset is validated before parsing so "0x10" is rejected rather than
// silently accepted, and the value is bounded to maxChunkSize so the trailing
// CRLF always stays representable.
func parseChunkSize(line string) (int64, error) {
	sizeText, _, _ := strings.Cut(line, ";")
	if sizeText == "" {
		return 0, fmt.Errorf("%w: empty", errChunkSize)
	}
	for _, r := range sizeText {
		decimal := r >= '0' && r <= '9'
		lower := r >= 'a' && r <= 'f'
		upper := r >= 'A' && r <= 'F'
		if !decimal && !lower && !upper {
			return 0, fmt.Errorf("%w: %q", errChunkSize, sizeText)
		}
	}
	size, err := strconv.ParseUint(sizeText, 16, 63)
	if err != nil || size > maxChunkSize {
		return 0, fmt.Errorf("%w: %q", errChunkSize, sizeText)
	}
	return int64(size), nil
}

// headStatus extracts the status code from a response status line. The line is
// split in place: no part slice is materialized per response.
func headStatus(line string) (int, error) {
	version, rest, ok := strings.Cut(line, " ")
	if !ok || !strings.HasPrefix(version, "HTTP/") {
		return 0, fmt.Errorf("rotate: malformed status line %q", line)
	}
	code, _, _ := strings.Cut(rest, " ")
	status, err := strconv.Atoi(code)
	if err != nil || status < 100 || status > 599 {
		return 0, fmt.Errorf("rotate: malformed status code in %q", line)
	}
	return status, nil
}

// parseRequestLine splits a strict request line: method SP target SP version.
func parseRequestLine(line string) (string, string, string, error) {
	parts := strings.Split(line, " ")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return "", "", "", fmt.Errorf("rotate: malformed request line %q", line)
	}
	return parts[0], parts[1], parts[2], nil
}

// requestDestination resolves the upstream CONNECT target (host:port) and the
// origin-form target the upstream proxy receives. Absolute-form http:// URLs
// and origin-form requests with a Host header are the only accepted shapes;
// CONNECT requires an explicit host:port.
func requestDestination(head *Head, method, target string) (string, string, error) {
	if strings.EqualFold(method, "CONNECT") {
		if _, _, splitErr := net.SplitHostPort(target); splitErr != nil {
			return "", "", fmt.Errorf("rotate: CONNECT target %q is not host:port: %w", target, splitErr)
		}
		return target, target, nil
	}
	if strings.HasPrefix(target, "/") {
		host, ok := firstFieldValue(head.Fields, "Host")
		if !ok {
			return "", "", errors.New("rotate: origin-form request without a Host header")
		}
		if host == "" {
			return "", "", fmt.Errorf("%w: empty host", errInvalidHostAuthority)
		}
		if err := validateHostAuthority(host); err != nil {
			return "", "", err
		}
		hostport, err := hostWithDefaultPort(host, "80")
		if err != nil {
			return "", "", err
		}
		return target, hostport, nil
	}
	parsed, parseErr := url.Parse(target)
	if parseErr != nil || !parsed.IsAbs() || parsed.Host == "" {
		return "", "", fmt.Errorf("rotate: unsupported request target %q", target)
	}
	if !strings.EqualFold(parsed.Scheme, "http") {
		return "", "", fmt.Errorf("rotate: unsupported request scheme %q on the plain listener", parsed.Scheme)
	}
	path := parsed.RequestURI()
	if path == "" {
		path = "/"
	}
	hostport, err := hostWithDefaultPort(parsed.Host, "80")
	if err != nil {
		return "", "", err
	}
	return path, hostport, nil
}

// errInvalidHostAuthority marks a Host field value that is not a valid
// authority (RFC 9112 §3.2): the proxy answers such a request with 400 itself
// instead of opening an upstream tunnel to a garbage target.
var errInvalidHostAuthority = errors.New("rotate: malformed Host authority")

// validateHostAuthority enforces the origin-form Host authority rule
// (RFC 9112 §3.2 / RFC 3986): host[:port], where host is a registered name
// (unreserved characters plus percent escapes) or an IPv6 literal — in
// brackets only — and the optional port is numeric 0..65535. Anything else —
// several colons outside brackets, whitespace or control characters, a URL or
// scheme in the header, an empty host or port — is rejected so the proxy can
// answer the client with 400 instead of forwarding garbage upstream.
func validateHostAuthority(authority string) error {
	reject := func(reason string) error {
		return fmt.Errorf("%w: %s", errInvalidHostAuthority, reason)
	}
	if containsWhitespaceOrControl(authority) {
		return reject("whitespace or control character")
	}
	if literal, rest, bracketed := strings.Cut(authority, "]"); bracketed {
		// The bracketed form is the IPv6 literal: the content must parse as
		// an IPv6 address and the remainder must be empty or ":port".
		if !strings.HasPrefix(literal, "[") {
			return reject("unbalanced bracket")
		}
		literal = strings.TrimPrefix(literal, "[")
		if net.ParseIP(literal) == nil || !strings.Contains(literal, ":") {
			return reject("bracketed host is not an IPv6 literal")
		}
		return validateBracketedPort(rest)
	}
	host, port, hasPort := strings.CutLast(authority, ":")
	if err := validateRegisteredName(host); err != nil {
		return err
	}
	if hasPort && !isNumericPort(port) {
		return reject("port is not numeric 0..65535")
	}
	return nil
}

// validateBracketedPort validates the text after a bracketed IPv6 literal:
// empty (the default port applies) or a colon followed by a numeric port.
func validateBracketedPort(rest string) error {
	if rest == "" {
		return nil
	}
	if rest[0] != ':' {
		return fmt.Errorf("%w: text between the bracket and the port", errInvalidHostAuthority)
	}
	if !isNumericPort(rest[1:]) {
		return fmt.Errorf("%w: port is not numeric 0..65535", errInvalidHostAuthority)
	}
	return nil
}

// validateRegisteredName validates the unbracketed host of a Host authority:
// a non-empty registered name of unreserved characters plus percent escapes
// (RFC 3986), carrying at most the one port-delimiting colon.
func validateRegisteredName(host string) error {
	switch {
	case host == "":
		return fmt.Errorf("%w: empty host", errInvalidHostAuthority)
	case strings.Contains(host, ":"):
		return fmt.Errorf("%w: several colons without brackets", errInvalidHostAuthority)
	case strings.ContainsFunc(host, func(r rune) bool { return !isRegNameRune(r) }):
		return fmt.Errorf("%w: character not allowed in a registered name", errInvalidHostAuthority)
	case badPercentEscape(host):
		return fmt.Errorf("%w: incomplete percent escape", errInvalidHostAuthority)
	}
	return nil
}

// isRegNameRune reports whether r may appear in a registered name (RFC 3986
// unreserved characters; percent escapes are validated separately).
func isRegNameRune(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		return true
	case r == '-' || r == '.' || r == '_' || r == '~' || r == '%':
		return true
	default:
		return false
	}
}

// badPercentEscape reports whether s carries a percent sign that is not
// followed by two hex digits (%-encoded reg-name, RFC 3986).
func badPercentEscape(s string) bool {
	for i := range len(s) {
		if s[i] == '%' && (i+2 >= len(s) || !isHexDigit(s[i+1]) || !isHexDigit(s[i+2])) {
			return true
		}
	}
	return false
}

func containsWhitespaceOrControl(s string) bool {
	for i := range len(s) {
		if s[i] <= ' ' || s[i] >= 0x7f {
			return true
		}
	}
	return false
}

func isNumericPort(port string) bool {
	if len(port) == 0 || len(port) > 5 {
		return false
	}
	for i := range len(port) {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
	}
	number, err := strconv.Atoi(port)
	return err == nil && number <= 65535
}

func isHexDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func hostWithDefaultPort(host, defaultPort string) (string, error) {
	if host == "" {
		return "", errors.New("rotate: empty host")
	}
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host, nil
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		return net.JoinHostPort(strings.Trim(host, "[]"), defaultPort), nil
	}
	if strings.Contains(host, ":") {
		return net.JoinHostPort(host, defaultPort), nil
	}
	return host + ":" + defaultPort, nil
}
