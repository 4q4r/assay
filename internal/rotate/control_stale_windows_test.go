//go:build windows

package rotate

import (
	"os"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestIsStaleSocketError pins the Windows unlink classification (§12.2). A real
// AF_UNIX refused connect surfaces WSAECONNREFUSED (10061), not the invented
// syscall.ECONNREFUSED pseudo-errno, so the literal must be classified stale;
// timeouts and permission failures may belong to a live owner and must not be.
// The Windows CI leg executes this table; local cross-compilation only builds
// it.
func TestIsStaleSocketError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "winsock connection refused", err: syscall.Errno(10061), want: true},
		{name: "path vanished", err: syscall.ENOENT, want: true},
		{name: "deadline exceeded", err: os.ErrDeadlineExceeded, want: false},
		{name: "connect timeout", err: syscall.ETIMEDOUT, want: false},
		{name: "permission denied", err: syscall.EACCES, want: false},
	}
	for _, row := range tests {
		t.Run(row.name, func(t *testing.T) {
			assert.Equal(t, row.want, isStaleSocketError(row.err))
		})
	}
}
