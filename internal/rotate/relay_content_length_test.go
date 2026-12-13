package rotate

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// errRelayTest is the reader or writer failure the relay must propagate.
var errRelayTest = errors.New("relay test failure")

// relayStep is one scripted Read result.
type relayStep struct {
	data string
	err  error
}

// relayStepReader returns the scripted results in order: any read past the
// script fails the test instead of silently returning EOF.
type relayStepReader struct {
	t     *testing.T
	steps []relayStep
	calls int
}

func (r *relayStepReader) Read(buffer []byte) (int, error) {
	r.t.Helper()
	if r.calls >= len(r.steps) {
		r.t.Fatalf("read %d past the scripted results", r.calls+1)
	}
	step := r.steps[r.calls]
	r.calls++
	return copy(buffer, step.data), step.err
}

// relayStepWriter records the relayed bytes. limit shortens each accepted write
// (a short write), err replaces every write with a failure.
type relayStepWriter struct {
	limit  int
	err    error
	writes int
	out    bytes.Buffer
}

func (w *relayStepWriter) Write(buffer []byte) (int, error) {
	w.writes++
	if w.err != nil {
		return 0, w.err
	}
	if w.limit > 0 && len(buffer) > w.limit {
		return w.out.Write(buffer[:w.limit])
	}
	return w.out.Write(buffer)
}

// drainRelayBuffers empties the process-wide free list so a test can control
// exactly which buffer the relay borrows.
func drainRelayBuffers() [][]byte {
	var buffers [][]byte
	for {
		select {
		case buffer := <-proxyRelayBuffers:
			buffers = append(buffers, buffer)
		default:
			return buffers
		}
	}
}

// ensureRelayBuffer guarantees that the free list holds at least one buffer, so
// a borrow-and-return is observable as an unchanged length: with an empty list
// a leaking branch would allocate and stay invisible to the count check.
func ensureRelayBuffer() {
	if len(proxyRelayBuffers) == 0 {
		proxyRelayBuffers <- make([]byte, 32<<10)
	}
}

// TestRelayContentLength pins io.CopyN parity for every exit path: the exact
// byte count, truncation, short writes, and reader or writer failures all
// surface the same result io.CopyN reports, and the borrowed free-list buffer
// is returned on the failure paths too.
func TestRelayContentLength(t *testing.T) {
	fifty := strings.Repeat("a", 50)
	cases := []struct {
		name      string
		remaining int64
		steps     []relayStep
		limit     int
		writeErr  error
		wantOut   string
		wantErr   error
		wantCalls int
		countFree bool
	}{
		{
			name:      "exact body",
			remaining: 10,
			steps:     []relayStep{{data: "0123456789"}},
			wantOut:   "0123456789",
			wantCalls: 1,
		},
		{
			name:      "truncated across two reads",
			remaining: 100,
			steps:     []relayStep{{data: fifty}, {err: io.EOF}},
			wantOut:   fifty,
			wantErr:   io.EOF,
			wantCalls: 1,
			countFree: true,
		},
		{
			name:      "truncated with EOF on the data read",
			remaining: 100,
			steps:     []relayStep{{data: fifty, err: io.EOF}},
			wantOut:   fifty,
			wantErr:   io.EOF,
			wantCalls: 1,
			countFree: true,
		},
		{
			name:      "empty body",
			remaining: 100,
			steps:     []relayStep{{}, {err: io.EOF}},
			wantErr:   io.EOF,
			wantCalls: 0,
			countFree: true,
		},
		{
			name:      "short write",
			remaining: 10,
			steps:     []relayStep{{data: "0123456789"}},
			limit:     3,
			wantOut:   "012",
			wantErr:   io.ErrShortWrite,
			wantCalls: 1,
			countFree: true,
		},
		{
			name:      "write error",
			remaining: 10,
			steps:     []relayStep{{data: "0123456789"}},
			writeErr:  errRelayTest,
			wantErr:   errRelayTest,
			wantCalls: 1,
			countFree: true,
		},
		{
			name:      "reader error mid stream",
			remaining: 100,
			steps:     []relayStep{{data: "hello"}, {err: errRelayTest}},
			wantOut:   "hello",
			wantErr:   errRelayTest,
			wantCalls: 1,
			countFree: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reader := &relayStepReader{t: t, steps: tc.steps}
			writer := &relayStepWriter{limit: tc.limit, err: tc.writeErr}
			ensureRelayBuffer()
			before := len(proxyRelayBuffers)
			err := relayContentLength(writer, reader, tc.remaining)
			if tc.wantErr == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tc.wantErr)
			}
			assert.Equal(t, tc.wantOut, writer.out.String(),
				"exactly the current response bytes are written")
			assert.Equal(t, tc.wantCalls, writer.writes, "no write after the failure")
			if tc.countFree {
				assert.Len(t, proxyRelayBuffers, before,
					"the borrowed buffer is returned on every path")
			}
		})
	}
}

// TestRelayContentLengthReusesBufferWithoutStaleBytes pins that a reused buffer
// never leaks the previous response: after a short body leaves the canary in
// the tail of the buffer, a full body must overwrite every byte before it is
// written.
func TestRelayContentLengthReusesBufferWithoutStaleBytes(t *testing.T) {
	saved := drainRelayBuffers()
	t.Cleanup(func() {
		for _, buffer := range saved {
			releaseRelayBuffer(buffer)
		}
	})
	canary := bytes.Repeat([]byte{0xCC}, 32<<10)
	proxyRelayBuffers <- canary

	var short bytes.Buffer
	require.NoError(t, relayContentLength(&short, strings.NewReader("abcd"), 4))
	assert.Equal(t, "abcd", short.String(),
		"a short body writes only its own bytes, never the buffer tail")

	body := bytes.Repeat([]byte("A"), 32<<10)
	var full bytes.Buffer
	require.NoError(t, relayContentLength(&full, bytes.NewReader(body), int64(len(body))))
	assert.Equal(t, body, full.Bytes(), "the full body is relayed exactly")
	assert.NotContains(t, full.String(), "\xcc",
		"no canary byte from the previous response escapes")
}
