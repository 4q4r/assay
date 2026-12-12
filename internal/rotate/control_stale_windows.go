//go:build windows

package rotate

import (
	"errors"
	"io/fs"
	"syscall"
)

// wsaECONNREFUSED is Winsock's connection-refused code. Windows syscall has no
// WSAECONNREFUSED constant, and syscall.ECONNREFUSED there is an invented
// pseudo-errno (APPLICATION_ERROR+22, GOROOT syscall/zerrors_windows.go) that
// a real AF_UNIX refused connect never returns, so the literal is required for
// a crashed daemon's socket to stay reclaimable (§12.2, §17.4).
const wsaECONNREFUSED = syscall.Errno(10061)

// isStaleSocketError reports whether a failed control-socket probe means the
// path was left behind by a dead daemon and may be taken over (§12.2): the
// connect attempt was refused, or the path vanished between inspection and
// dial. Timeouts, permission errors and every other failure may belong to a
// live owner and must never unlink the socket. syscall.ENOENT maps to
// fs.ErrNotExist through Errno.Is on Windows.
func isStaleSocketError(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, wsaECONNREFUSED) ||
		errors.Is(err, fs.ErrNotExist)
}
