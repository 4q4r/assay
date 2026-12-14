//go:build linux

package testutil

import (
	"fmt"
	"syscall"
)

// RefusedArm names the mechanism for failure messages.
const RefusedArm = "held"

// AcquireRefusedEndpoint binds an IPv4 TCP socket to 127.0.0.1:0 and keeps it
// bound WITHOUT listening. In that state the kernel answers every connect
// with RST (a real ECONNREFUSED) and refuses every other bind of the address
// (EADDRINUSE), so the returned port is a refusal that cannot be taken for the
// lifetime of the test. The caller owns release and must call it once (or hand
// it to t.Cleanup); exclusive is true because a competing bind must fail.
//
// Linux-only: the RST-on-unlistened-bind behaviour is verified here and holds
// on Windows (CI), but not on XNU — see refused_port_other.go.
//
// A specific 127.0.0.1 bind, never the wildcard: the fixture endpoint is
// 127.0.0.1, and a wildcard holder would squat on unrelated services' ports.
func AcquireRefusedEndpoint() (int, bool, func(), error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, syscall.IPPROTO_TCP)
	if err != nil {
		return 0, false, nil, fmt.Errorf("socket(AF_INET, SOCK_STREAM): %w", err)
	}
	release := func() { _ = syscall.Close(fd) }
	syscall.CloseOnExec(fd)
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
