package testutil

import (
	"context"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
)

// timeoutDialError is what a dropped SYN produces: the dial gets no answer and
// reports a timeout. It implements net.Error so DialRefused's type assertion
// takes the timeout branch.
type timeoutDialError struct{}

func (timeoutDialError) Error() string   { return "dial tcp: i/o timeout" }
func (timeoutDialError) Timeout() bool   { return true }
func (timeoutDialError) Temporary() bool { return false }

// refusedDialError is an ordinary non-timeout dial failure.
type refusedDialError struct{}

func (refusedDialError) Error() string { return "connect: connection refused" }

// TestDialRefusedClassifiesDialTimeouts pins the branch the cli comment
// advertises: a dial that times out is ambiguous, not a refusal. The branch is
// reachable (a bound-not-listening socket whose accept queue is full yields a
// timeout on Linux loopback), but it needs a rare socket state, so the dial
// operation is swapped through the package seam instead: with the branch
// disabled the rest of this package's suite stays green, which is exactly the
// hole this test closes.
func TestDialRefusedClassifiesDialTimeouts(t *testing.T) {
	original := dialRefused
	t.Cleanup(func() { dialRefused = original })

	t.Run("a timeout is not a refusal", func(t *testing.T) {
		dialRefused = func(context.Context, string, string) (net.Conn, error) {
			return nil, timeoutDialError{}
		}
		refused, reason := DialRefused("127.0.0.1", RefusedBandLow)
		assert.False(t, refused, "a dial timeout is ambiguous: a dropped SYN is not a refusal")
		assert.Equal(t, "connect timed out — the SYN was dropped, which is not a refusal", reason)
	})

	t.Run("a non-timeout dial error is a refusal", func(t *testing.T) {
		attempts := 0
		dialRefused = func(context.Context, string, string) (net.Conn, error) {
			attempts++
			return nil, refusedDialError{}
		}
		refused, reason := DialRefused("127.0.0.1", RefusedBandLow)
		assert.True(t, refused, "a plain dial failure is the refusal the fixture is built on")
		assert.Empty(t, reason)
		assert.Equal(t, 3, attempts, "all three attempts must agree before a port counts as refused")
	})
}
