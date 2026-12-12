//go:build nomimicry

package mimicry

import (
	"context"
	"fmt"
	"net"
)

// stubShim is the -tags nomimicry implementation: every method reports
// ErrUnsupported. An enabled configuration additionally names the key that
// must be turned off, which is the runtime half of the two-layer gate (config
// load rejects it first).
type stubShim struct {
	enabled bool
}

func newShim(opts Options) Shim {
	return &stubShim{enabled: opts.Enabled}
}

// unsupported builds the stub's error. It never performs I/O.
func (s *stubShim) unsupported() error {
	if s.enabled {
		return fmt.Errorf("mimicry: %s=true is not available in this build: %w", KeyEnabled, ErrUnsupported)
	}
	return ErrUnsupported
}

// Capture implements Shim.
func (s *stubShim) Capture(net.Conn) (*Capture, error) {
	return nil, s.unsupported()
}

// ReplayDial implements Shim.
func (s *stubShim) ReplayDial(context.Context, *Capture, string, net.Conn) (net.Conn, error) {
	return nil, s.unsupported()
}

// InternalReplayDial implements Shim.
func (s *stubShim) InternalReplayDial(context.Context, string, net.Conn) (net.Conn, *Capture, error) {
	return nil, nil, s.unsupported()
}

// ResolveProfile implements Shim.
func (s *stubShim) ResolveProfile(string) (Profile, error) {
	return Profile{}, s.unsupported()
}

// H2Client implements Shim.
func (s *stubShim) H2Client(*Capture) (H2Client, error) {
	return nil, s.unsupported()
}

// InternalReplayCounts implements Shim: the stub build never replays, so both
// counters stay zero.
func (s *stubShim) InternalReplayCounts() (uint64, uint64) { return 0, 0 }

var _ Shim = (*stubShim)(nil)
