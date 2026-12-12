//go:build unix

package rotate

import (
	"fmt"
	"os"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestIsStaleSocketError pins the unix unlink classification (§12.2): only a
// refused connect or a vanished path marks the socket stale; a timeout or a
// permission failure may belong to a live owner and must never unlink.
func TestIsStaleSocketError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "connection refused", err: syscall.ECONNREFUSED, want: true},
		{name: "wrapped connection refused", err: fmt.Errorf("dial: %w", syscall.ECONNREFUSED), want: true},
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
