//go:build !linux && !windows

package probe

import (
	"fmt"
	"sync"
)

// refusedArm names the mechanism for failure messages.
const refusedArm = "closed low port"

// On these platforms a refusal cannot be manufactured by holding a bind. XNU
// (darwin) does not answer a connect to a bound-but-not-listening socket with
// RST — the SYN is dropped, so the hold reads as a timeout, not a refusal.
// The macOS leg of PR #103 proved it: all 13 fixture consumers failed with
// "did not refuse a connect" while the linux and windows legs passed with the
// very same holder. A CLOSED loopback port does refuse there; the original
// fixture did exactly that for months.
//
// The candidates are below 1024 and therefore outside every supported
// platform's ephemeral range: macOS allocates 49152-65535
// (net.inet.ip.portrange.first/last), Windows 49152-65535 (the IANA-aligned
// default since Vista), and Linux 32768-60999 by default. No bind to
// 127.0.0.1:0 — this package's, another test's, or any other process's — can
// ever be handed one, so the capture class behind the PR #101 flake is
// impossible by construction rather than merely unlikely. Ports below 1024
// are privileged to BIND; this arm never binds one, it only dials the loopback
// address and verifies that nothing answers.
//
// The candidates are IANA well-known ports that are unassigned or long
// obsolete, deliberately avoiding every service a stock CI image or a desktop
// commonly runs (22 ssh, 25 smtp, 80/443 http, 548 afp, 631 cups). A machine
// service that does occupy a candidate makes it fail the refusal check, so it
// is skipped; when no candidate refuses, acquisition fails loudly rather than
// handing the tests an endpoint that could accept a dial.
//
// Distinctness matters: journal keys are scheme|host|port and three tests
// call the fixture in one test (at most three times), so the arm keeps each
// delivery distinct from the last eight. The package's tests run sequentially
// (no t.Parallel in internal/probe), which makes that window a strict
// guarantee for every call sequence the tests can produce.
var lowPortCandidates = [...]int{
	2, 4, 6, 8, 10, 12, 14, 16,
	26, 28, 30, 32, 34, 36, 38, 40,
	44, 46, 48, 50, 52, 54, 56, 58,
	60, 62, 64, 66, 68, 72, 74, 76,
}

type lowPortAllocator struct {
	sync.Mutex
	next   int
	recent [8]int
	filled int
}

var lowPortState lowPortAllocator

func (s *lowPortAllocator) recentlyDelivered(port int) bool {
	for i := 0; i < s.filled; i++ {
		if s.recent[i] == port {
			return true
		}
	}
	return false
}

func (s *lowPortAllocator) remember(port int) {
	if s.filled < len(s.recent) {
		s.recent[s.filled] = port
		s.filled++
		return
	}
	copy(s.recent[:], s.recent[1:])
	s.recent[len(s.recent)-1] = port
}

func acquireRefusedEndpoint() (int, bool, func(), error) {
	lowPortState.Lock()
	defer lowPortState.Unlock()
	for i := range lowPortCandidates {
		idx := (lowPortState.next + i) % len(lowPortCandidates)
		port := lowPortCandidates[idx]
		if lowPortState.recentlyDelivered(port) {
			continue
		}
		if refused, _ := dialRefused("127.0.0.1", port); !refused {
			continue
		}
		lowPortState.next = (idx + 1) % len(lowPortCandidates)
		lowPortState.remember(port)
		return port, false, nil, nil
	}
	return 0, false, nil, fmt.Errorf(
		"no refused port among %d documented low candidates — every one is occupied or filters loopback", len(lowPortCandidates))
}
