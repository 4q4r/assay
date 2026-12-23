package rotate

// Journal-shape tests for the rotation events a proxy session writes: every
// event is one line that starts with its event name and ends with exactly one
// newline. Four lines used to be written without their newline, which glued
// the next event onto them in the journal.

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// eventLine matches one rotation event line: the event name, then a field.
var eventLine = regexp.MustCompile(`^event=rotation_[a-z_]+ `)

// requireEventLines asserts that the journal holds exactly the want lines in
// this order: one newline per event, and an event name at the start of each.
func requireEventLines(t *testing.T, journal string, want ...string) {
	t.Helper()
	if len(want) == 0 {
		require.Empty(t, journal, "the journal must hold no line")
		return
	}
	require.Equal(t, len(want), strings.Count(journal, "\n"),
		"exactly one newline per event; journal:\n%s", journal)
	lines := strings.Split(strings.TrimSuffix(journal, "\n"), "\n")
	require.Len(t, lines, len(want), "journal:\n%s", journal)
	for i, line := range lines {
		assert.Regexp(t, eventLine, line, "line %d is one rotation event; journal:\n%s", i, journal)
		assert.Equal(t, want[i], line, "line %d; journal:\n%s", i, journal)
	}
}

// requireJournalLine waits, bounded, until the journal holds line: the re-pin
// worker and the session goroutines write from their own goroutines.
func requireJournalLine(t *testing.T, logs *safeLog, line string) {
	t.Helper()
	if !assert.Eventually(t, func() bool { return strings.Contains(logs.String(), line) },
		2*time.Second, 5*time.Millisecond, "the journal never received %q", line) {
		t.Fatalf("journal:\n%s", logs.String())
	}
}

// pipeSession hands one net.Pipe server end to the proxy's ServeHTTP and
// returns the client end. The handler is joined when the test ends; a test
// that already joined it may still use the client end's cleanup.
func pipeSession(t *testing.T, server *Server) net.Conn {
	t.Helper()
	serverConn, clientConn := net.Pipe()
	done := startProxyHandler(server, serverConn)
	t.Cleanup(func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
		joinProxyHandler(t, done)
	})
	return clientConn
}

// failingReadConn is a connection whose every read fails with err, like a
// peer reset while the proxy waits for the first byte.
type failingReadConn struct {
	net.Conn

	err error
}

func (c *failingReadConn) Read([]byte) (int, error) { return 0, c.err }

// TestRotationEventLogLinesAreNewlineTerminated pins the journal shape of the
// rotation events a session writes: every event is one line that starts with
// its event name and ends with exactly one newline.
func TestRotationEventLogLinesAreNewlineTerminated(t *testing.T) {
	t.Run("session without an address", func(t *testing.T) {
		logs := &safeLog{}
		server := NewServer(testEngineMode(t, &fakeCore{}, 2, ModePerIP, newFakeClock()), ServerOptions{LogOut: logs})
		pipeSession(t, server) // the per-ip refusal closes before anything is read

		requireJournalLine(t, logs, "event=rotation_client_unknown")
		requireEventLines(t, logs.String(), "event=rotation_client_unknown stage=session_start")
	})

	t.Run("refused proxy credentials", func(t *testing.T) {
		logs := &safeLog{}
		server := NewServer(testEngine(t, &fakeCore{}, 1),
			ServerOptions{LogOut: logs, AuthUser: "proxy-user", AuthPassword: "proxy-pass"})
		client := pipeSession(t, server)
		require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
		_, err := io.WriteString(client, "GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\nProxy-Authorization: "+
			proxyAuthField("proxy-user", "wrong")+"\r\n\r\n")
		require.NoError(t, err)
		_, status, _ := readResponse(t, bufio.NewReader(client))
		require.Equal(t, http.StatusProxyAuthRequired, status)

		requireEventLines(t, logs.String(), "event=rotation_auth_failed proto=http")
	})

	t.Run("session dropped at the first byte", func(t *testing.T) {
		logs := &safeLog{}
		server := NewServer(testEngine(t, &fakeCore{}, 1), ServerOptions{LogOut: logs})
		serverConn, clientConn := net.Pipe()
		done := startProxyHandler(server, &failingReadConn{Conn: serverConn, err: errors.New("connection reset by peer")})
		t.Cleanup(func() {
			_ = clientConn.Close()
			_ = serverConn.Close()
			joinProxyHandler(t, done)
		})
		joinProxyHandler(t, done) // the failed first read ends the session

		requireEventLines(t, logs.String(),
			"event=rotation_session_dropped stage=first_byte err=connection reset by peer")
	})

	t.Run("non-HTTP first byte", func(t *testing.T) {
		logs := &safeLog{}
		server := NewServer(testEngine(t, &fakeCore{}, 1), ServerOptions{LogOut: logs})
		client := pipeSession(t, server)
		require.NoError(t, client.SetWriteDeadline(time.Now().Add(5*time.Second)))
		_, err := client.Write([]byte{0x16}) // a TLS ClientHello: not SOCKS5, not an HTTP method
		require.NoError(t, err)

		requireJournalLine(t, logs, "event=rotation_non_http_probe")
		requireEventLines(t, logs.String(), "event=rotation_non_http_probe first_byte=0x16")
	})

	// The production shape: a refused rotate key wrote its line without a
	// newline, and the endpoint's own answer was glued onto it
	// (`proto=rotate-keyevent=rotation_rotate ...`).
	t.Run("refused rotate key and its answer", func(t *testing.T) {
		logs := &safeLog{}
		server := NewServer(testEngine(t, &fakeCore{}, 1),
			ServerOptions{LogOut: logs, Keys: []RotateKey{{Key: "secret-1"}}})
		client := pipeSession(t, server)
		require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
		_, err := io.WriteString(client, "GET /rotate?key=wrong HTTP/1.1\r\nHost: proxy.test\r\n\r\n")
		require.NoError(t, err)
		_, status, _ := readResponse(t, bufio.NewReader(client))
		require.Equal(t, http.StatusForbidden, status)

		requireJournalLine(t, logs, "outcome=forbidden")
		requireEventLines(t, logs.String(),
			"event=rotation_auth_failed proto=rotate-key",
			"event=rotation_rotate mode=per-hit outcome=forbidden")
	})
}
