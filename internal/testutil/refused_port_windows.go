//go:build windows

package testutil

import (
	"fmt"
	"syscall"
)

// Winsock constants the syscall package does not spell: SOL_SOCKET is 0xffff
// on Winsock, and SO_EXCLUSIVEADDRUSE is ~SO_REUSEADDR. Windows permits a
// second bind onto a live port by default (SO_REUSEADDR semantics are
// permissive there), so the holder must opt into exclusive addressing or a
// later net.Listen could steal the endpoint.
const (
	winsockSOL           = 0xffff
	winsockExclusiveAddr = ^syscall.SO_REUSEADDR
)

// RefusedArm names the mechanism for failure messages.
const RefusedArm = "held"

// AcquireRefusedEndpoint is the Windows arm of the refusal holder: a Winsock
// TCP socket bound to 127.0.0.1:0 and never listened on. A bound,
// non-listening Winsock endpoint answers connects with WSAECONNREFUSED;
// SO_EXCLUSIVEADDRUSE keeps every other bind (including net.Listen, which Go
// creates on this platform's permissive default) out for the test's lifetime.
// The socket is closed with syscall.Closesocket — the call Go's own net stack
// installs as internal/poll.CloseFunc for sockets; CloseHandle is only for
// non-socket handles. The caller owns release and must call it once (or hand
// it to t.Cleanup); exclusive is true because a competing bind must fail.
func AcquireRefusedEndpoint() (int, bool, func(), error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, syscall.IPPROTO_TCP)
	if err != nil {
		return 0, false, nil, fmt.Errorf("socket(AF_INET, SOCK_STREAM): %w", err)
	}
	release := func() { _ = syscall.Closesocket(fd) }
	if err := syscall.SetsockoptInt(fd, winsockSOL, winsockExclusiveAddr, 1); err != nil {
		release()
		return 0, false, nil, fmt.Errorf("setsockopt SO_EXCLUSIVEADDRUSE: %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		release()
		return 0, false, nil, fmt.Errorf("bind 127.0.0.1:0: %w", err)
	}
	sa, err := syscall.Getsockname(fd)
	if err != nil {
		release()
		return 0, false, nil, fmt.Errorf("getsockname: %w", err)
	}
	bound, ok := sa.(*syscall.SockaddrInet4)
	if !ok {
		release()
		return 0, false, nil, fmt.Errorf("getsockname returned %T, want *syscall.SockaddrInet4", sa)
	}
	return bound.Port, true, release, nil
}
