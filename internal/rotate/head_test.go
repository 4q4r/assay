package rotate

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"testing"
	"unicode"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testHeadRaw is the ordered/case-preserving head every round-trip test uses.
const testHeadRaw = "GET /x?q=1 HTTP/1.1\r\n" +
	"Host: example.com\r\n" +
	"x-lower: a\r\n" +
	"X-MiXeD: b\r\n" +
	"Accept: */*\r\n\r\n"

func mustReadHead(t *testing.T, raw string) *Head {
	t.Helper()
	head, err := readHead(bufio.NewReader(strings.NewReader(raw)))
	require.NoError(t, err)
	require.NotNil(t, head)
	return head
}

func headFieldNames(fields []HeaderField) []string {
	names := make([]string, len(fields))
	for i, field := range fields {
		names[i] = field.Name
	}
	return names
}

func hasHeadField(fields []HeaderField, name string) bool {
	for _, field := range fields {
		if strings.EqualFold(field.Name, name) {
			return true
		}
	}
	return false
}

// TestHeadOrderAndCasingRoundTrip pins that the parser and serializer preserve
// arrival order and the client's own casing byte for byte (§15.4).
func TestHeadOrderAndCasingRoundTrip(t *testing.T) {
	head := mustReadHead(t, testHeadRaw)

	assert.Equal(t, "GET /x?q=1 HTTP/1.1", head.Line)
	assert.Equal(t, []string{"Host", "x-lower", "X-MiXeD", "Accept"}, headFieldNames(head.Fields))
	assert.Equal(t, "example.com", head.Fields[0].Value)
	assert.Equal(t, "b", head.Fields[2].Value)

	var out bytes.Buffer
	require.NoError(t, writeHead(&out, head))
	assert.Equal(t, testHeadRaw, out.String(), "head must round-trip byte for byte")
}

// TestHeadNoInjectedFields pins that forwarding never synthesizes Via,
// Forwarded, X-Forwarded-* or a Host the client did not send (§15.4).
func TestHeadNoInjectedFields(t *testing.T) {
	head := mustReadHead(t, testHeadRaw)
	forwarded := stripHopByHop(head.Fields)

	assert.NotContains(t, headFieldNames(forwarded), "Via")
	assert.NotContains(t, headFieldNames(forwarded), "Forwarded")
	assert.False(t, hasHeadField(forwarded, "X-Forwarded-For"))
	assert.False(t, hasHeadField(forwarded, "X-Forwarded-Proto"))
	assert.False(t, hasHeadField(forwarded, "X-Forwarded-Host"))
	assert.True(t, hasHeadField(forwarded, "Host"), "the client's own Host survives")
	assert.Len(t, forwarded, len(head.Fields), "nothing is added and nothing unrelated is dropped")

	withoutHost := mustReadHead(t, "GET / HTTP/1.1\r\nAccept: */*\r\n\r\n")
	assert.False(t, hasHeadField(stripHopByHop(withoutHost.Fields), "Host"),
		"a missing Host must never be synthesized")
}

// TestHeadFramingPreserved pins that Content-Length survives as-is and that a
// chunked request keeps its Transfer-Encoding framing header; the body bytes
// themselves are relayed verbatim (the proxy-level byte test lives in
// proxy_test.go).
func TestHeadFramingPreserved(t *testing.T) {
	clHead := mustReadHead(t, "POST /submit HTTP/1.1\r\nHost: example.com\r\n"+
		"Content-Length: 5\r\nX-Keep: 1\r\n\r\n")
	framing, err := requestFraming(clHead)
	require.NoError(t, err)
	assert.Equal(t, framingContentLength, framing.mode)
	assert.Equal(t, int64(5), framing.length)
	assert.True(t, hasHeadField(stripHopByHop(clHead.Fields), "Content-Length"))
	assert.True(t, hasHeadField(stripHopByHop(clHead.Fields), "X-Keep"))

	chunkedHead := mustReadHead(t, "POST /submit HTTP/1.1\r\nHost: example.com\r\n"+
		"Transfer-Encoding: chunked\r\nX-Keep: 1\r\n\r\n")
	framing, err = requestFraming(chunkedHead)
	require.NoError(t, err)
	assert.Equal(t, framingChunked, framing.mode)
	forwarded := stripHopByHop(chunkedHead.Fields)
	assert.True(t, hasHeadField(forwarded, "Transfer-Encoding"),
		"chunk framing needs its framing header or the origin cannot decode it")
	assert.True(t, hasHeadField(forwarded, "X-Keep"))

	bodyless := mustReadHead(t, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	framing, err = requestFraming(bodyless)
	require.NoError(t, err)
	assert.Equal(t, framingNone, framing.mode)
}

// TestReadRawHeadExactBytes pins that the response path receives the origin's
// head byte for byte, including the origin's casing, duplicate fields, empty
// values and the final CRLF (§4.2).
func TestReadRawHeadExactBytes(t *testing.T) {
	const raw = "HTTP/1.1 200 OK\r\n" +
		"x-LoWeR: v\r\n" +
		"X-Dup: one\r\n" +
		"X-Dup: two\r\n" +
		"X-Empty:\r\n" +
		"X-Blank:   \r\n\r\n"
	got, head, err := readRawHead(bufio.NewReader(strings.NewReader(raw)))
	require.NoError(t, err)
	assert.Equal(t, raw, string(got), "raw bytes are re-emitted unchanged")
	assert.Equal(t, "HTTP/1.1 200 OK", head.Line)
	assert.Equal(t, []string{"x-LoWeR", "X-Dup", "X-Dup", "X-Empty", "X-Blank"}, headFieldNames(head.Fields))
	assert.Equal(t, []string{"one", "two"}, appendFieldValues(nil, head.Fields, "X-Dup"),
		"duplicate fields stay ordered and every value is readable")
	assert.Empty(t, head.Fields[3].Value, "an empty value stays empty")
	assert.Empty(t, head.Fields[4].Value, "optional whitespace around an empty value trims to empty")
}

// TestReadHeadMatchesRawScan proves the CONNECT handshake may use readHead:
// both entry points run the same scan, consume the same bytes and return the
// same head and error; only the raw copy, which the handshake discards, is
// absent. Any divergence here invalidates that switch.
func TestReadHeadMatchesRawScan(t *testing.T) {
	inputs := []string{
		"HTTP/1.1 200 Connection established\r\n\r\n",
		"HTTP/1.1 200 OK\r\nX-Dup: one\r\nX-Dup: two\r\nX-Empty:\r\n\r\n",
		"GET /x HTTP/1.1\r\nHost: example.com\r\n\r\nleftover",
		"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n",
		"HTTP/1.1 200 OK\r\nBad Fold: x\r\n\r\n",
		"HTTP/1.1 200 OK\r\nX-NUL: \x00\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Length: nope\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
		"HTTP/1.1 200",
		"",
	}
	for _, input := range inputs {
		plain, plainErr := readHead(bufio.NewReader(strings.NewReader(input)))
		raw, rawHead, rawErr := readRawHead(bufio.NewReader(strings.NewReader(input)))
		if plainErr != nil || rawErr != nil {
			require.Error(t, plainErr, "input %q: raw scan failed but plain scan did not", input)
			require.Error(t, rawErr, "input %q: plain scan failed but raw scan did not", input)
			assert.Equal(t, rawErr.Error(), plainErr.Error(), "input %q", input)
			continue
		}
		require.NotNil(t, plain)
		assert.Equal(t, rawHead, plain, "input %q", input)
		require.LessOrEqual(t, len(raw), len(input))
		assert.Equal(t, input[:len(raw)], string(raw), "raw bytes are the consumed prefix")
	}
}

// TestWriteHeadExactBytes pins the exact bytes writeHead emits. The expected
// strings are literals (start line, CRLF, "Name: Value" in arrival order, the
// terminating CRLF), not values computed the same way as the serializer, so a
// reconstruction that drops a separator, reorders a field, trims a value or
// changes the terminator fails here byte for byte.
func TestWriteHeadExactBytes(t *testing.T) {
	cases := []struct {
		name string
		head *Head
		want string
	}{
		{
			name: "request with one field",
			head: &Head{Line: "GET /x HTTP/1.1", Fields: []HeaderField{{Name: "Host", Value: "example.com"}}},
			want: "GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n",
		},
		{
			name: "response without fields",
			head: &Head{Line: "HTTP/1.1 204 No Content"},
			want: "HTTP/1.1 204 No Content\r\n\r\n",
		},
		{
			name: "duplicates, casing, empty and spaced values",
			head: &Head{Line: "HTTP/1.1 200 OK", Fields: []HeaderField{
				{Name: "x-lower", Value: "a"},
				{Name: "X-Dup", Value: "one"},
				{Name: "X-Dup", Value: "two"},
				{Name: "X-Empty", Value: ""},
				{Name: "X-Spaces", Value: " a b "},
			}},
			want: "HTTP/1.1 200 OK\r\nx-lower: a\r\nX-Dup: one\r\nX-Dup: two\r\nX-Empty: \r\nX-Spaces:  a b \r\n\r\n",
		},
		{
			name: "non-ascii value",
			head: &Head{Line: "GET / HTTP/1.1", Fields: []HeaderField{{Name: "X-Name", Value: "значение"}}},
			want: "GET / HTTP/1.1\r\nX-Name: значение\r\n\r\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			require.NoError(t, writeHead(&out, tc.head))
			assert.Equal(t, tc.want, out.String())
		})
	}

	var out bytes.Buffer
	require.NoError(t, writeHead(&out, nil))
	assert.Zero(t, out.Len(), "a nil head emits nothing")

	failing := writerFunc(func([]byte) (int, error) { return 0, errTestWrite })
	require.ErrorIs(t, writeHead(failing, &Head{Line: "GET / HTTP/1.1"}), errTestWrite,
		"the writer's error reaches the caller unchanged")
}

// errTestWrite is the sentinel the failing writer returns.
var errTestWrite = errors.New("test: write failed")

// writerFunc adapts a function to io.Writer for the failure-path assertion.
type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// TestHeadWritersAllocateOneBuffer pins the single-buffer property of both head
// writers, which the byte goldens cannot see: a line-at-a-time writeHead
// (mutant M5) and an under-counted fieldsSize (mutant M1b) re-emit identical
// bytes while adding an allocation per line or a growth copy, and only the
// count separates them from the one-write implementation.
//
// The count is deterministic, so == 1 is the contract rather than a tolerance:
// each call allocates exactly one byte slice (the assembled head) and hands it
// to io.Discard, which never allocates; AllocsPerRun warms up once and pins
// GOMAXPROCS to 1, so no other goroutine pollutes the Mallocs delta. A second
// allocation means the head was emitted piecewise or the buffer had to grow.
// Stability is proven with -count=50.
func TestHeadWritersAllocateOneBuffer(t *testing.T) {
	oneFieldHead := &Head{
		Line:   "GET /x HTTP/1.1",
		Fields: []HeaderField{{Name: "Host", Value: "example.com"}},
	}
	fiveFieldHead := &Head{
		Line: "HTTP/1.1 200 OK",
		Fields: []HeaderField{
			{Name: "Content-Length", Value: "0"},
			{Name: "Content-Type", Value: "text/plain"},
			{Name: "X-Dup", Value: "one"},
			{Name: "X-Dup", Value: "two"},
			{Name: "X-Empty", Value: ""},
		},
	}
	oneField := []HeaderField{{Name: "Host", Value: "example.com"}}
	cases := []struct {
		name  string
		write func()
	}{
		{"writeHead/one-field", func() { _ = writeHead(io.Discard, oneFieldHead) }},
		{"writeHead/five-fields", func() { _ = writeHead(io.Discard, fiveFieldHead) }},
		{"writeForwardedHead/no-fields", func() {
			_ = writeForwardedHead(io.Discard, "GET", "/x", "HTTP/1.1", nil)
		}},
		{"writeForwardedHead/one-field", func() {
			_ = writeForwardedHead(io.Discard, "GET", "/x", "HTTP/1.1", oneField)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := testing.AllocsPerRun(100, tc.write); got != 1 {
				t.Errorf("%s: %v allocs/call, want exactly 1.00: the head must be assembled in one exact-size buffer and emitted in one write",
					tc.name, got)
			}
		})
	}
}

// TestHeadStatusVerdicts pins headStatus's exact verdict and error class for
// the shapes a status line can take: the code is the token between the first
// and second space, a trailing space yields an empty token, and only a missing
// space or a non-HTTP prefix is a malformed status line.
func TestHeadStatusVerdicts(t *testing.T) {
	cases := []struct {
		line    string
		status  int
		message string // "line", "code" or "" for success
	}{
		{line: "HTTP/1.1 200 OK", status: 200},
		{line: "HTTP/1.1 200", status: 200},
		{line: "HTTP/1.1 0200 OK", status: 200},
		{line: "HTTP/1.1 +200 OK", status: 200},
		{line: "HTTP/1.0 599 Weird", status: 599},
		{line: "HTTP/1.1 99 Too Early", message: "code"},
		{line: "HTTP/1.1 600 Nope", message: "code"},
		{line: "HTTP/1.1 abc Bad", message: "code"},
		{line: "HTTP/1.1 2x0 Bad", message: "code"},
		{line: "HTTP/1.1 ", message: "code"},
		{line: "HTTP/1.1  200 Double Space", message: "code"},
		{line: "HTTP/1.1", message: "line"},
		{line: "HTTP/", message: "line"},
		{line: " FTP/1.1 200", message: "line"},
		{line: "http/1.1 200", message: "line"},
	}
	for _, tc := range cases {
		status, err := headStatus(tc.line)
		switch tc.message {
		case "":
			require.NoError(t, err, "line %q", tc.line)
			assert.Equal(t, tc.status, status, "line %q", tc.line)
		case "line":
			require.Error(t, err, "line %q", tc.line)
			assert.Contains(t, err.Error(), "malformed status line", "line %q", tc.line)
		case "code":
			require.Error(t, err, "line %q", tc.line)
			assert.Contains(t, err.Error(), "malformed status code", "line %q", tc.line)
		}
	}
}

// TestValidContentLengthMatchesParseUint pins the equivalence that lets the
// scanner and the materializer share one value validator: for every value,
// validContentLength accepts exactly what strconv.ParseUint(value, 10, 63)
// accepts.
func TestValidContentLengthMatchesParseUint(t *testing.T) {
	values := []string{
		"",
		"0",
		"00",
		"0000000000000000000000000",
		"1",
		"007",
		"42",
		"9223372036854775806",
		"9223372036854775807",
		"9223372036854775808",
		"18446744073709551615",
		"18446744073709551616",
		strings.Repeat("9", 100),
		"0000000000000000000000009223372036854775807",
		"-1",
		"+1",
		" 1",
		"1 ",
		"1\t",
		"1_0",
		"0x10",
		"1e3",
		"5.0",
		"abc",
		"\u0661\u0662\u0663",
		string([]byte{'1', 0}),
		string([]byte{0xff, '1'}),
	}
	for _, value := range values {
		_, parseErr := strconv.ParseUint(value, 10, 63)
		assert.Equal(t, parseErr == nil, validContentLength(value), "value %q", value)
	}
}

// TestContentLengthNameFoldingMatchesEqualFold proves the shared name test is
// not weaker than strings.EqualFold for this literal. Unicode comparison folds
// one rune to one rune, so a non-ASCII name could only match a letter of
// "Content-Length" through that letter's simple-fold orbit. Every rune in every
// such orbit is checked here: each one must be an ASCII case variant that
// equalFoldASCII also accepts, and with that no non-ASCII name can be a
// Content-Length for one validation point and not the other.
func TestContentLengthNameFoldingMatchesEqualFold(t *testing.T) {
	const literal = "Content-Length"
	for _, letter := range literal {
		lower := unicode.ToLower(letter)
		for r := unicode.SimpleFold(lower); r != lower; r = unicode.SimpleFold(r) {
			name := string(r)
			if !equalFoldASCII(name, string(letter)) {
				t.Fatalf("rune U+%04X folds equal to %q under Unicode simple folding, "+
					"but equalFoldASCII rejects it", r, letter)
			}
		}
	}
	for _, name := range []string{"\xffontent-Length", "Content-Length\xff"} {
		assert.False(t, strings.EqualFold(name, literal), "invalid UTF-8 never folds to a letter")
		assert.False(t, equalFoldASCII(name, literal))
	}
}

// TestReadHeadKeepsFirstMalformedLine pins today's error precedence: a field
// line is validated the moment it completes, so an earlier obs-fold still
// decides the error before a NUL byte in a later line.
func TestReadHeadKeepsFirstMalformedLine(t *testing.T) {
	_, err := readHead(bufio.NewReader(strings.NewReader(
		"GET / HTTP/1.1\r\nHost: a\r\n\tfolded\r\nX-Nul: \x00\r\n\r\n")))
	require.ErrorIs(t, err, errHeadObsFold)
}

// TestCheckHeadFieldMatchesParser pins that the allocation-free pre-check and
// the materializer agree on every field line, so the scanner cannot drift from
// the parser it guards.
func TestCheckHeadFieldMatchesParser(t *testing.T) {
	lines := []string{
		" fold",
		"\tfold",
		"no-colon",
		":empty-name",
		"Bad Name: v",
		"Bad\tName: v",
		"Bad\x01Name: v",
		"Bad\x7fName: v",
		"X-Nul: a\x00b",
		"Content-Length:",
		"Content-Length:  ",
		"Content-Length: 1x",
		"Content-Length: -1",
		"Content-Length: +1",
		"Content-Length: 9223372036854775808",
		"Content-Length: 9223372036854775807",
		"Content-Length: 18446744073709551615",
		"Content-Length: 018",
		"Content-Length: 007",
		"Content-Length: 1_0",
		"Content-Length: 0x10",
		"Content-Length: 5.0",
		"Content-Length: \u0661",
		"Content-Length:\t1",
		"\u216Dontent-Length: nope",
		"\xffontent-Length: nope",
		"X-Ok: v",
		"X-Ok:",
		"X-Ok:   spaced   ",
	}
	sentinels := []error{errHeadObsFold, errHeadMalformedField, errHeadNUL}
	for _, line := range lines {
		_, parserErr := parseHeadField(line)
		checkErr := checkHeadField(line)
		if parserErr == nil {
			require.NoError(t, checkErr, "line %q", line)
			continue
		}
		require.Error(t, checkErr, "line %q", line)
		require.Equal(t, parserErr.Error(), checkErr.Error(), "line %q keeps the same error text", line)
		for _, sentinel := range sentinels {
			require.Equal(t, errors.Is(parserErr, sentinel), errors.Is(checkErr, sentinel), "line %q", line)
		}
	}
}

// TestHeadLineLengthBoundary pins the 16 KiB per-line cap: the longest line the
// parser accepts is headMaxLineBytes-1 content bytes plus its CRLF.
func TestHeadLineLengthBoundary(t *testing.T) {
	const prefix = "X-Big: "
	value := strings.Repeat("a", headMaxLineBytes-1-len(prefix))
	head := mustReadHead(t, "GET / HTTP/1.1\r\n"+prefix+value+"\r\n\r\n")
	require.Len(t, head.Fields, 1)
	assert.Equal(t, value, head.Fields[0].Value)
}

// TestHeadEmptyStartLine pins that a head opening with the terminator is a
// protocol error, not an empty head.
func TestHeadEmptyStartLine(t *testing.T) {
	_, err := readHead(bufio.NewReader(strings.NewReader("\r\n\r\n")))
	require.ErrorIs(t, err, errHeadEmptyLine)
}

// sizedHeadFieldLine builds one legal field line whose content plus CRLF is
// exactly total bytes.
func sizedHeadFieldLine(total int) string {
	const prefix = "X-Fill: "
	return prefix + strings.Repeat("a", total-2-len(prefix)) + "\r\n"
}

// headOfSize builds a head of exactly total bytes: a start line, as many
// maximum-size field lines as needed, one fitted field line and the terminator.
func headOfSize(t *testing.T, total int) string {
	t.Helper()
	const startLine = "GET / HTTP/1.1\r\n"
	var head strings.Builder
	head.WriteString(startLine)
	remaining := total - len(startLine) - len("\r\n")
	for remaining > 0 {
		size := min(remaining, headMaxLineBytes+1)
		head.WriteString(sizedHeadFieldLine(size))
		remaining -= size
	}
	head.WriteString("\r\n")
	raw := head.String()
	require.Len(t, raw, total)
	return raw
}

// TestHeadByteCapBoundary pins the 64 KiB total cap shared by every line of one
// head: exactly headMaxBytes is accepted, one more byte is rejected.
func TestHeadByteCapBoundary(t *testing.T) {
	head, err := readHead(bufio.NewReader(strings.NewReader(headOfSize(t, headMaxBytes))))
	require.NoError(t, err, "a head of exactly 64 KiB is accepted")
	require.Len(t, head.Fields, 4)

	_, err = readHead(bufio.NewReader(strings.NewReader(headOfSize(t, headMaxBytes+1))))
	require.ErrorIs(t, err, errHeadTooLarge, "one byte over 64 KiB is rejected")
}

// TestHeadFieldCountBoundary pins that the field cap is "more than 128", not
// "128 or more": a head carrying exactly headMaxFields fields is accepted, and
// the strict table already rejects one field more.
func TestHeadFieldCountBoundary(t *testing.T) {
	var head strings.Builder
	head.WriteString("GET / HTTP/1.1\r\n")
	for index := range headMaxFields {
		fmt.Fprintf(&head, "X-F%d: v\r\n", index)
	}
	head.WriteString("\r\n")
	parsed, err := readHead(bufio.NewReader(strings.NewReader(head.String())))
	require.NoError(t, err)
	require.Len(t, parsed.Fields, headMaxFields)
}

// TestHeadStrictRejects is the strict-parser table (§15.4): obs-fold, NUL,
// Content-Length with Transfer-Encoding, an oversized field line, more than
// 128 fields, and CONNECT without host:port.
func TestHeadStrictRejects(t *testing.T) {
	t.Run("obs-fold", func(t *testing.T) {
		_, err := readHead(bufio.NewReader(strings.NewReader(
			"GET / HTTP/1.1\r\nHost: a\r\n\tfolded\r\n\r\n")))
		require.ErrorIs(t, err, errHeadObsFold)
	})
	t.Run("nul", func(t *testing.T) {
		_, err := readHead(bufio.NewReader(strings.NewReader(
			"GET /\x00 HTTP/1.1\r\n\r\n")))
		require.ErrorIs(t, err, errHeadNUL)
	})
	t.Run("content-length-with-transfer-encoding", func(t *testing.T) {
		_, err := readHead(bufio.NewReader(strings.NewReader(
			"POST / HTTP/1.1\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n")))
		require.ErrorIs(t, err, errHeadFramingConflict)
	})
	t.Run("oversized-field-line", func(t *testing.T) {
		raw := "GET / HTTP/1.1\r\nX-Big: " + strings.Repeat("a", headMaxLineBytes+64) + "\r\n\r\n"
		_, err := readHead(bufio.NewReader(strings.NewReader(raw)))
		require.ErrorIs(t, err, errHeadLineTooLong)
	})
	t.Run("too-many-fields", func(t *testing.T) {
		var b strings.Builder
		b.WriteString("GET / HTTP/1.1\r\n")
		for range headMaxFields + 1 {
			b.WriteString("X-F: v\r\n")
		}
		b.WriteString("\r\n")
		_, err := readHead(bufio.NewReader(strings.NewReader(b.String())))
		require.ErrorIs(t, err, errHeadTooManyFields)
	})
	t.Run("bare-lf", func(t *testing.T) {
		_, err := readHead(bufio.NewReader(strings.NewReader("GET / HTTP/1.1\nHost: a\r\n\r\n")))
		require.ErrorIs(t, err, errHeadBadLineEnding)
	})
	t.Run("embedded-cr", func(t *testing.T) {
		// The line does end in CRLF, but a CR also sits inside the value. The
		// line-by-line parser rejected that with errHeadBadLineEnding (it was
		// not "terminated by exactly one CRLF"), and the byte scanner keeps the
		// same sentinel rather than inventing a new error type.
		_, err := readHead(bufio.NewReader(strings.NewReader(
			"GET / HTTP/1.1\r\nX: a\rb\r\n\r\n")))
		require.ErrorIs(t, err, errHeadBadLineEnding)
	})
	t.Run("malformed-field", func(t *testing.T) {
		_, err := readHead(bufio.NewReader(strings.NewReader(
			"GET / HTTP/1.1\r\nNoColonHere\r\n\r\n")))
		require.ErrorIs(t, err, errHeadMalformedField)
	})
	t.Run("content-length-not-a-number", func(t *testing.T) {
		_, err := readHead(bufio.NewReader(strings.NewReader(
			"POST / HTTP/1.1\r\nContent-Length: 1x\r\n\r\n")))
		require.ErrorIs(t, err, errHeadMalformedField)
		require.Contains(t, err.Error(), `Content-Length "1x"`,
			"the message names the offending value, as before")
	})
	t.Run("connect-without-port", func(t *testing.T) {
		head := &Head{Line: "CONNECT example.com HTTP/1.1"}
		_, _, err := requestDestination(head, "CONNECT", "example.com")
		require.Error(t, err)
	})
	t.Run("connect-well-formed", func(t *testing.T) {
		head := &Head{Line: "CONNECT example.com:443 HTTP/1.1"}
		target, hostport, err := requestDestination(head, "CONNECT", "example.com:443")
		require.NoError(t, err)
		require.Equal(t, "example.com:443", target)
		require.Equal(t, "example.com:443", hostport)
	})
}

// TestHeadConnectionNamedStripped pins that every field named by Connection is
// stripped along with the fixed hop-by-hop set, and nothing else is (§15.4).
func TestHeadConnectionNamedStripped(t *testing.T) {
	head := mustReadHead(t, "GET / HTTP/1.1\r\n"+
		"Host: example.com\r\n"+
		"Connection: X-Custom, Keep-Alive\r\n"+
		"X-Custom: drop-me\r\n"+
		"Keep-Alive: timeout=5\r\n"+
		"X-Keep: survive\r\n\r\n")
	forwarded := stripHopByHop(head.Fields)

	assert.False(t, hasHeadField(forwarded, "Connection"))
	assert.False(t, hasHeadField(forwarded, "X-Custom"))
	assert.False(t, hasHeadField(forwarded, "Keep-Alive"))
	assert.True(t, hasHeadField(forwarded, "X-Keep"))
	assert.True(t, hasHeadField(forwarded, "Host"))
	assert.Equal(t, []string{"Host", "X-Keep"}, headFieldNames(forwarded),
		"surviving fields keep their original relative order")
}

// TestHeadDuplicateContentLengthIdentical pins RFC 9112 §6.3: identical
// duplicates are one framing value and the head itself forwards unchanged.
func TestHeadDuplicateContentLengthIdentical(t *testing.T) {
	head := mustReadHead(t, "POST /submit HTTP/1.1\r\nHost: example.com\r\n"+
		"Content-Length: 5\r\nContent-Length: 5\r\n\r\n")
	framing, err := requestFraming(head)
	require.NoError(t, err)
	assert.Equal(t, framingContentLength, framing.mode)
	assert.Equal(t, int64(5), framing.length)
	assert.Equal(t, []string{"Host", "Content-Length", "Content-Length"}, headFieldNames(head.Fields),
		"the head forwards unchanged")

	response := mustReadHead(t, "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nContent-Length: 7\r\n\r\n")
	responseFramingValue, err := responseFraming(response, 200, "GET")
	require.NoError(t, err)
	assert.Equal(t, framingContentLength, responseFramingValue.mode)
	assert.Equal(t, int64(7), responseFramingValue.length)
}

// TestHeadDuplicateContentLengthConflicting pins the smuggling guard: differing
// duplicates are a protocol error on both legs (RFC 9112 §6.3).
func TestHeadDuplicateContentLengthConflicting(t *testing.T) {
	head := mustReadHead(t, "POST /submit HTTP/1.1\r\nHost: example.com\r\n"+
		"Content-Length: 5\r\nContent-Length: 6\r\n\r\n")
	_, err := requestFraming(head)
	require.ErrorIs(t, err, errHeadConflictingContentLength)

	response := mustReadHead(t, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n")
	_, err = responseFraming(response, 200, "GET")
	require.ErrorIs(t, err, errHeadConflictingContentLength)
}

// TestChunkFramingRequiresCRLF pins R38: chunk-size lines, chunk-data
// terminators and trailers require CRLF; a bare LF is a protocol error.
func TestChunkFramingRequiresCRLF(t *testing.T) {
	t.Run("size-line", func(t *testing.T) {
		var out bytes.Buffer
		err := copyChunked(&out, bufio.NewReader(strings.NewReader("5\nhello\r\n0\r\n\r\n")))
		require.ErrorIs(t, err, errHeadBadLineEnding)
	})
	t.Run("terminator", func(t *testing.T) {
		var out bytes.Buffer
		err := copyChunked(&out, bufio.NewReader(strings.NewReader("5\r\nhello\n0\r\n\r\n")))
		require.ErrorIs(t, err, errChunkTerminator)
	})
	t.Run("trailer", func(t *testing.T) {
		var out bytes.Buffer
		err := copyChunked(&out, bufio.NewReader(strings.NewReader("0\r\nX-Trailer: v\n\r\n")))
		require.ErrorIs(t, err, errHeadBadLineEnding)
	})
	t.Run("size-charset", func(t *testing.T) {
		var out bytes.Buffer
		err := copyChunked(&out, bufio.NewReader(strings.NewReader("0x5\r\nhello\r\n0\r\n\r\n")))
		require.ErrorIs(t, err, errChunkSize)
	})
	t.Run("size-above-maxint64", func(t *testing.T) {
		var out bytes.Buffer
		err := copyChunked(&out, bufio.NewReader(strings.NewReader("8000000000000000\r\n0\r\n\r\n")))
		require.ErrorIs(t, err, errChunkSize)
	})
}

// TestParseChunkSizeRejectsOverflowingSizes pins R40: a chunk must be able to
// carry its own two-byte CRLF terminator, so sizes above MaxInt64-2 are a
// framing error rather than an int64 overflow waiting to happen.
func TestParseChunkSizeRejectsOverflowingSizes(t *testing.T) {
	for _, line := range []string{
		"7fffffffffffffff",
		"7ffffffffffffffe",
		"ffffffffffffffff",
		"8000000000000000",
	} {
		_, err := parseChunkSize(line)
		require.ErrorIs(t, err, errChunkSize, "size %q cannot carry its own terminator", line)
	}
	size, err := parseChunkSize("7ffffffffffffffd")
	require.NoError(t, err)
	assert.Equal(t, int64(1<<63-3), size, "MaxInt64-2 is the largest representable chunk")
}
