//go:build !windows

package probe

import (
	"fmt"
	"syscall"
)

// holdRefusedPort binds an IPv4 TCP socket to 127.0.0.1:0 and keeps it bound
// WITHOUT listening. In that state the kernel answers every connect with RST
// (a real ECONNREFUSED) and refuses every other bind of the address
// (EADDRINUSE), so the returned port is a refusal that cannot be taken for the
// lifetime of the test. The caller owns release and must call it once.
//
// A specific 127.0.0.1 bind, never the wildcard: the fixture endpoint is
// 127.0.0.1, and a wildcard holder would squat on unrelated services' ports.
func holdRefusedPort() (int, func(), error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, syscall.IPPROTO_TCP)
	if err != nil {
		return 0, nil, fmt.Errorf("socket(AF_INET, SOCK_STREAM): %w", err)
	}
	release := func() { _ = syscall.Close(fd) }
	syscall.CloseOnExec(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		release()
		return 0, nil, fmt.Errorf("bind 127.0.0.1:0: %w", err)
	}
	sa, err := syscall.Getsockname(fd)
	if err != nil {
		release()
		return 0, nil, fmt.Errorf("getsockname: %w", err)
	}
	bound, ok := sa.(*syscall.SockaddrInet4)
	if !ok {
		release()
		return 0, nil, fmt.Errorf("getsockname returned %T, want *syscall.SockaddrInet4", sa)
	}
	return bound.Port, release, nil
}
