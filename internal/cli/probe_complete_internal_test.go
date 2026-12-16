package cli

import (
	"testing"

	"assay/internal/probe"

	"github.com/stretchr/testify/assert"
)

// TestProbeCompleteLineControlDegraded pins the wave summary line in both
// cases: with zero degraded refusals the line is byte-identical to the
// pre-control-guard output; with N>0 it carries the
// "pre-filter-degraded N (control refused M× — refusals not written as
// verdicts); " segment directly after the pre-filter-dropped segment.
func TestProbeCompleteLineControlDegraded(t *testing.T) {
	base := probe.WaveReport{
		Candidates:        5,
		Probed:            2,
		ProbedAlive:       1,
		PrefilterDropped:  1,
		PrefilterReasons:  map[string]int{"refused": 1},
		CarriedOver:       1,
		SkippedFresh:      1,
		CarryClasses:      map[string]int{"control-degraded": 1},
		PrefilterDegraded: 0,
		ControlRefused:    0,
	}
	assert.Equal(t,
		"probe complete: 1/2 alive — really probed 2 of 5 candidates; "+
			"pre-filter-dropped 1 (refused 1; failed verdict, never probed); "+
			"carried over without a verdict 1; skipped 1 → /tmp/probe.jsonl",
		probeCompleteLine(base, "/tmp/probe.jsonl"),
		"zero degraded -> byte-identical legacy line")

	degraded := base
	degraded.PrefilterDegraded = 7
	degraded.ControlRefused = 2
	assert.Equal(t,
		"probe complete: 1/2 alive — really probed 2 of 5 candidates; "+
			"pre-filter-dropped 1 (refused 1; failed verdict, never probed); "+
			"pre-filter-degraded 7 (control refused 2× — refusals not written as verdicts); "+
			"carried over without a verdict 1; skipped 1 → /tmp/probe.jsonl",
		probeCompleteLine(degraded, "/tmp/probe.jsonl"))
}
