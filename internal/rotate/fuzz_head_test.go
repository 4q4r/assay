package rotate

import (
	"bufio"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// knownHeadErrors is every error readHead may return. A fuzz input that fails
// with anything else is a bug: the parser must reject with a sentinel callers
// can classify, never with an ad-hoc error.
var knownHeadErrors = []error{
	io.EOF,
	io.ErrUnexpectedEOF,
	errHeadTooLarge,
	errHeadLineTooLong,
	errHeadNUL,
	errHeadBadLineEnding,
	errHeadEmptyLine,
	errHeadTooManyFields,
	errHeadMalformedField,
	errHeadObsFold,
	errHeadFramingConflict,
}

// FuzzReadHead pins the parser contract on arbitrary bytes: it never panics,
// it consumes exactly one head including its terminator, the parsed start line
// and every field line account for every consumed byte in arrival order, and a
// rejection always carries a known sentinel.
func FuzzReadHead(f *testing.F) {
	seeds := []string{
		testHeadRaw,
		"HTTP/1.1 200 Connection established\r\n\r\n",
		"HTTP/1.1 200 OK\r\nx-LoWeR: v\r\nX-Dup: one\r\nX-Dup: two\r\nX-Empty:\r\nX-Blank:   \r\n\r\n",
		"GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nbody",
		"GET / HTTP/1.1\r\nX: \t v \t\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: a\r\n\r\nleftover bytes",
		"GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: a\r\n\tfolded\r\n\r\n",
		"\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: a\r\nX-NUL: \x00\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Length: nope\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: a",
		"",
	}
	for _, seed := range seeds {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		reader := strings.NewReader(input)
		buffered := bufio.NewReader(reader)
		head, err := readHead(buffered)
		if err != nil {
			knownHeadError(t, err)
			return
		}
		require.NotNil(t, head)
		consumed := len(input) - reader.Len() - buffered.Buffered()
		checkConsumedHead(t, input, consumed, head)
	})
}

// knownHeadError fails the fuzz iteration unless err matches a parser sentinel.
func knownHeadError(t *testing.T, err error) {
	t.Helper()
	for _, sentinel := range knownHeadErrors {
		if errors.Is(err, sentinel) {
			return
		}
	}
	t.Fatalf("parser returned an unknown error: %v", err)
}

// checkConsumedHead verifies the successful-parse contract against the exact
// bytes the reader handed to the parser.
func checkConsumedHead(t *testing.T, input string, consumed int, head *Head) {
	t.Helper()
	terminator := strings.Index(input, "\r\n\r\n")
	require.GreaterOrEqual(t, terminator, 0, "a successful parse must end with CRLFCRLF")
	require.Equal(t, terminator+len("\r\n\r\n"), consumed,
		"the parser must consume exactly one head including its terminator")

	lines := strings.Split(input[:consumed], "\r\n")
	require.Len(t, lines, len(head.Fields)+3,
		"a head is the start line, its fields, an empty line and the terminator")
	assert.Equal(t, head.Line, lines[0], "the start line is the consumed bytes")
	assert.Empty(t, lines[len(lines)-1])
	assert.Empty(t, lines[len(lines)-2])
	for index, field := range head.Fields {
		line := lines[index+1]
		prefix := field.Name + ":"
		require.True(t, strings.HasPrefix(line, prefix),
			"field line %q must begin with its parsed name %q", line, field.Name)
		assert.Equal(t, field.Value, strings.Trim(line[len(prefix):], " \t"),
			"field line %q is its name, colon, optional whitespace and value", line)
		assert.Equal(t, field.Value, strings.Trim(field.Value, " \t"),
			"parsed values carry no optional whitespace")
	}
}
