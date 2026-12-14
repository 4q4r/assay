//go:build !linux && !windows

package testutil

import (
	"fmt"
	"sync"
)

// RefusedArm names the mechanism for failure messages.
const RefusedArm = "closed test-band port"

// On these platforms a refusal cannot be manufactured by holding a bind. XNU
// (darwin) does not answer a connect to a bound-but-not-listening socket with
// RST — it DROPS the SYN. The macOS leg of PR #103 proved it: all 13 fixture
// consumers failed after 0.25-0.26 s, exactly one 250 ms dialRefused timeout;
// a successful connect would have returned in microseconds. The linux and
// windows legs passed with the very same holder. A CLOSED loopback port does
// refuse there; the original fixture did exactly that for months.
//
// The candidates are a documentation-only band (RefusedBandLow-RefusedBandHigh,
// 20000-20031): non-privileged, below Linux's default ephemeral start (32768)
// and below the macOS and Windows ephemeral ranges (49152-65535), and disjoint
// from the repository's other fixed listener bands (cli 21800-21999, probe
// 22900-22999, checker 28500-28799) and from the 18500-18999 probe-instance
// band. On the platforms this repository ships and gates (linux, darwin,
// windows) no bind to 127.0.0.1:0 — this package's, another test's, or any
// other process's — can be handed one of these ports, so the capture class
// behind the PR #101 flake is impossible by construction rather than merely
// unlikely. The build tag also selects other GOOS: FreeBSD's default ephemeral
// range (10000-65535) includes the band, so there the construction is not a
// guarantee and the per-call refusal check is what keeps it correct — a
// captured candidate fails the gate and is skipped rather than dialed. This
// arm never binds these ports; it only dials the loopback address and verifies
// that nothing answers.
//
// A machine service that does occupy a candidate makes it fail the refusal
// check, so it is skipped; when no candidate refuses, acquisition fails loudly
// rather than handing the tests an endpoint that could accept a dial.
//
// Distinctness matters: journal keys are scheme|host|port and three tests call
// the fixture in one test (at most three times), so the arm keeps each
// delivery distinct from the last eight. The package's tests run sequentially
// (no t.Parallel in internal/probe), which makes that window a strict
// guarantee for every call sequence the tests can produce. The cli consumers
// additionally enforce their own pairwise exclusions on top.
var lowPortCandidates = [...]int{
	20000, 20001, 20002, 20003, 20004, 20005, 20006, 20007,
	20008, 20009, 20010, 20011, 20012, 20013, 20014, 20015,
	20016, 20017, 20018, 20019, 20020, 20021, 20022, 20023,
	20024, 20025, 20026, 20027, 20028, 20029, 20030, 20031,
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

// AcquireRefusedEndpoint returns a closed loopback port that refused every
// dial at acquisition, outside every OS ephemeral range this repository gates.
// release is nil: the arm holds nothing.
func AcquireRefusedEndpoint() (int, bool, func(), error) {
	lowPortState.Lock()
	defer lowPortState.Unlock()
	for i := range lowPortCandidates {
		idx := (lowPortState.next + i) % len(lowPortCandidates)
		port := lowPortCandidates[idx]
		if lowPortState.recentlyDelivered(port) {
			continue
		}
		if refused, _ := DialRefused("127.0.0.1", port); !refused {
			continue
		}
		lowPortState.next = (idx + 1) % len(lowPortCandidates)
		lowPortState.remember(port)
		return port, false, nil, nil
	}
	return 0, false, nil, fmt.Errorf(
		"no refused port among %d documented candidates (%d-%d) — every one is occupied or filters loopback",
		len(lowPortCandidates), lowPortCandidates[0], lowPortCandidates[len(lowPortCandidates)-1])
}
