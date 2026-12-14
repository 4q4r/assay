// Package testutil is TEST-ONLY infrastructure: fixtures shared by the test
// files of several packages. No production package may import it — the daemon
// must never depend on a test fixture.
//
// The refusal fixture answers "an endpoint that verifiably refuses for the
// rest of the test" for the probe pre-filter and the cli probe-stage pins
// (PR #103; the PR #101 flake). A freed-but-unheld port is not a refusal: the
// suites' own :0 listeners draw from the same ephemeral pool, the kernel
// re-hands a just-freed port readily, and a listener that takes it answers the
// fixture's dial honestly. Each platform arm removes that window structurally:
// refused_port_linux.go and refused_port_windows.go hold a bind the kernel
// answers with RST and refuses to re-bind; refused_port_other.go (darwin/XNU
// and the rest) dials a closed port from a documentation-only band where no
// :0 bind can be handed one. Callers re-verify the refusal, so a platform
// whose arm does not hold fails loudly at the fixture instead of as a mystery
// assertion later.
//
// The per-GOOS split mirrors the internal/testproc and internal/core GOOS
// convention: one mechanism per file, selected by build tag, and the shared
// dial check here.
package testutil

import (
	"context"
	"errors"
	"net"
	"strconv"
	"time"
)

// The closed test-band arm's documented range: non-privileged, below Linux's
// default ephemeral start (32768) and the macOS and Windows ranges
// (49152-65535), and disjoint from the repository's fixed listener bands
// (cli 21800-21999, probe 22900-22999, checker 28500-28799) and from the
// 18500-18999 probe-instance band. Exported so a consumer can state which arm
// it observed without repeating the numbers.
const (
	RefusedBandLow  = 20000
	RefusedBandHigh = 20031
)

// dialRefused is the dial operation DialRefused classifies. It is a variable so
// the timeout branch can be pinned by a test seam; production call sites use
// DialRefused, never this directly, and the pinning test restores the production
// operation with t.Cleanup. The signature matches (*net.Dialer).DialContext.
var dialRefused = (&net.Dialer{Timeout: 250 * time.Millisecond}).DialContext

// DialRefused reports whether dialing host:port reliably refuses: three
// consecutive dial attempts must fail with a non-timeout dial error
// (ECONNREFUSED on loopback). A successful dial means a foreign listener
// owns the port; a timeout is an ambiguous state (a dropped SYN is not a
// refusal) — both disqualify the candidate, and the second result names the
// observed class so a platform failure says WHICH way the arm broke instead
// of forcing the reader to infer it.
func DialRefused(host string, port int) (bool, string) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	for range 3 {
		c, err := dialRefused(context.Background(), "tcp", addr)
		if err == nil {
			_ = c.Close() // a foreign listener owns the port — not refused
			return false, "connect succeeded — a listener owns the port"
		}
		var nerr net.Error
		if errors.As(err, &nerr) && nerr.Timeout() {
			return false, "connect timed out — the SYN was dropped, which is not a refusal"
		}
	}
	return true, ""
}
