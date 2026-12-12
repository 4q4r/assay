//go:build unix

package rotate

import (
	"errors"
	"io/fs"
	"syscall"
)

// isStaleSocketError reports whether a failed control-socket probe means the
// path was left behind by a dead daemon and may be taken over (§12.2): the
// connect attempt was refused, or the path vanished between inspection and
// dial. Timeouts, permission errors and every other failure may belong to a
// live owner and must never unlink the socket.
func isStaleSocketError(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, fs.ErrNotExist)
}
