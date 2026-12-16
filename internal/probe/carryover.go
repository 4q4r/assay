package probe

import (
	"context"
	"errors"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"assay/internal/checker"
	"assay/internal/model"
	"assay/internal/store"
)

// Carry-over (owner ruling 2026-11-30, item 1: unprobed is not failed).
//
// A node that ends the wave without a REAL probe outcome for an
// INFRASTRUCTURE reason — the port band could not host its instance, the
// instance failed to boot, the wave context ended first — gets NO verdict:
// its store records stay exactly as they were, the wave prints ONE summary
// line naming how many nodes carried over and why, and nothing downstream
// (select, prune, the next wave's skips) sees a change. A real probe
// failure still writes its verdict.
//
// NOT a carry-over: a node whose endpoint fails the cheap TCP pre-filter
// dial. Owner ruling «А» (2026-11-30): the pre-filter dial is a check, so
// that node gets a real FAILED verdict in the wave (FailureKindPrefilter)
// and follows the same store path as any probe failure.
//
// Also not a carry-over: the skip sets (skip_fresh_within, known-alive).
// They are resolved before the pre-filter and keep producing no record, as
// they always did.

// Carry-over classes: one stable token per infrastructure cause. The
// per-wave summary line prints every class in this order, so the line is
// greppable and its shape is pinned by test.
const (
	carryNoPort          = "no-port"          // the instance port band could not host the batch
	carryInstanceBoot    = "instance-boot"    // the temp instance failed to boot for another reason
	carryWaveEnded       = "wave-ended"       // the wave context ended before the node was probed
	carryControlDegraded = "control-degraded" // pre-filter refusal inside a control-dial refusal window (no verdict)
	carryUnclassified    = "unclassified"     // an empty outcome slot with no class (engine defect)
)

// carryClassOrder is the print order of the summary line.
var carryClassOrder = []string{carryNoPort, carryInstanceBoot, carryWaveEnded}

// FailureKindPrefilter is the failure_kind of a pre-filter verdict: the
// endpoint failed the cheap TCP dial and the node was never probed. It is
// distinct from every probe failure kind (the node never reached a probe),
// and the drop reason travels in Reason. No consumer may branch on it to
// treat the node differently from a probe failure (owner ruling «А» (d)),
// except the probe timeout calibration, which must not count it.
const FailureKindPrefilter = "prefilter-dead"

// prefilterVerdict builds the store record of a pre-filter verdict: a real
// failed record with its own kind and the drop reason in Reason. Checks and
// TotalChecks are zero — no probe attempt was made.
func prefilterVerdict(key, host, dropClass string, now time.Time) store.ProbeResult {
	return store.ProbeResult{
		Key:         key,
		Host:        host,
		Alive:       false,
		Status:      "failed",
		Reason:      "tcp pre-filter: " + dropClass + " (endpoint closed to a plain TCP dial; never probed)",
		FailureKind: FailureKindPrefilter,
		CheckedAt:   now,
	}
}

// NoFreshResult describes one candidate that ends the wave without a real
// probe result for an infrastructure reason.
type NoFreshResult struct {
	Key    string
	Host   string
	Class  string // one of the carry classes
	Reason string // one-lined cause, diagnostics only
}

// verdictWithoutFreshResult is THE single decision point where an
// infrastructure carry-over is classified. Every carry-over cause flows
// through it. Today it writes nothing for every class: an unverified node
// is not a dead node. A staleness policy for carried-over nodes is a change
// inside this function and nowhere else. The skip sets and the pre-filter
// verdict never reach it.
func verdictWithoutFreshResult(nr NoFreshResult) (store.ProbeResult, bool) {
	_ = nr
	return store.ProbeResult{}, false
}

// carried reports whether the slot is a carry-over sentinel (nil-safe: an
// empty slot is not a sentinel).
func (o *outcome) carried() bool { return o != nil && o.carryClass != "" }

// carryClass names the carry-over class of a batch- or instance-level
// failure: a dead wave context is wave-ended whatever the error says (the
// failure is the cancellation's consequence, not the node's); the port-band
// sentinel is no-port; everything else is an instance that failed to boot.
func carryClass(ctx context.Context, err error) string {
	if ctx.Err() != nil {
		return carryWaveEnded
	}
	if errors.Is(err, checker.ErrPortBandExhausted) {
		return carryNoPort
	}
	return carryInstanceBoot
}

// carryRemedy is the operator line appended to a terminal carry-over report
// for the class it can explain (empty for the others: false loudness
// dilutes the real remedy).
func carryRemedy(class string) string {
	if class != carryNoPort {
		return ""
	}
	return "; to stop the shortage for good, widen or repoint [probe].instance_port_band " +
		"or lower [probe].batch_size"
}

// WaveReport is one wave's node accounting. RunWithBatchFactory fills the
// Options.Report value it is handed; a nil Options.Report means no report.
// Every candidate ends the wave in exactly ONE row — the rows sum to
// Candidates (pinned by test) — so the wave's summary line can say how many
// nodes were really probed, how many the cheap pre-filter dial dropped, how
// many carried over without a verdict, and how many were skipped.
type WaveReport struct {
	Candidates        int            // nodes handed to the wave
	SkippedFresh      int            // skip_fresh_within: fresh PASS kept, not probed
	SkippedKnownAlive int            // known-alive inside its TTL: not probed
	PrefilterDropped  int            // pre-filter verdicts: failed, never probed
	PrefilterReasons  map[string]int // pre-filter verdicts per drop reason (refused, timeout, dns, unreachable, …)
	// PrefilterDegraded counts pre-filter REFUSALS that fell inside a
	// LAN-band control-refusal window and were therefore NOT written as a
	// node-failure verdict (carried over without a verdict instead).
	PrefilterDegraded int
	// ControlRefused counts the DISTINCT matched control-dial refusal
	// samples that degraded at least one node refusal in this wave (N > 0
	// implies ControlRefused > 0).
	ControlRefused int
	Probed         int            // real probe verdicts (alive or dead)
	ProbedAlive    int            // real probe verdicts that passed
	CarriedOver    int            // no verdict (infrastructure); see CarryClasses
	CarryClasses   map[string]int // carried-over nodes per infrastructure class
}

// carry routes ONE infrastructure carry-over through the decision point and
// returns the record to persist, if the policy writes one. The per-node
// line goes to the debug sink only (the S7 journal-flood lesson).
func (r *WaveReport) carry(opts Options, nr NoFreshResult) []store.ProbeResult {
	r.CarriedOver++
	r.CarryClasses[nr.Class]++
	progressf(opts.DebugProgress, "carried over without a verdict: %s (%s) — %s: %s",
		nr.Key, nr.Host, nr.Class, nr.Reason)
	rec, write := verdictWithoutFreshResult(nr)
	if !write {
		return nil
	}
	return []store.ProbeResult{rec}
}

// PrefilterDropReasons renders the per-reason split of the pre-filter
// verdicts for the wave summary line: every dial class in the fixed order,
// only those with a non-zero count, "<reason> <n>" joined by ", " — so a
// wave where the cheap dial refused nearly everything reads
// "pre-filter-dropped 38483 (refused 38483, timeout 19; failed verdict,
// never probed)" at a glance, and "none" when nothing was dropped.
func (r *WaveReport) PrefilterDropReasons() string {
	parts := make([]string, 0, len(r.PrefilterReasons))
	for _, class := range dialClassOrder {
		if n := r.PrefilterReasons[class]; n > 0 {
			parts = append(parts, class+" "+strconv.Itoa(n))
		}
	}
	// A class outside the fixed order (a future dial class) must never be
	// lost from the line: append it after the known ones, in sorted order.
	var extra []string
	for class, n := range r.PrefilterReasons {
		if n > 0 && !slices.Contains(dialClassOrder, class) {
			extra = append(extra, class+" "+strconv.Itoa(n))
		}
	}
	sort.Strings(extra)
	parts = append(parts, extra...)
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}

// carryLine is THE per-wave carry-over report: how many nodes carried over
// without a verdict and why, every class in the fixed order, one bounded
// line.
func (r *WaveReport) carryLine() string {
	total := 0
	parts := make([]string, 0, len(carryClassOrder)+1)
	for _, class := range carryClassOrder {
		n := r.CarryClasses[class]
		total += n
		parts = append(parts, class+" "+strconv.Itoa(n))
	}
	if n := r.CarryClasses[carryControlDegraded]; n > 0 {
		total += n
		parts = append(parts, carryControlDegraded+" "+strconv.Itoa(n))
	}
	if n := r.CarryClasses[carryUnclassified]; n > 0 {
		total += n
		parts = append(parts, carryUnclassified+" "+strconv.Itoa(n)+
			" (engine defect: an empty outcome slot had no class — report it)")
	}
	return "probe carry-over: " + strconv.Itoa(total) + " nodes carried over without a verdict " +
		"(no real probe outcome this wave; stored state unchanged): " + strings.Join(parts, ", ")
}

// report returns the wave report the caller handed in, or a scratch one.
func (o Options) report() *WaveReport {
	if o.Report != nil {
		return o.Report
	}
	return &WaveReport{}
}

// settleWave is the wave's accounting pass over the INPUT node order: every
// candidate ends the wave in exactly one WaveReport row and yields at most
// one store record — a real probe verdict, a pre-filter verdict, an
// infrastructure carry-over (no verdict; see verdictWithoutFreshResult), or
// a skip (no record, as it always was).
func settleWave(
	nodes []*model.Node,
	fresh, knownAlive map[string]bool,
	byKey map[string]*probeJob,
	outcomes []*outcome,
	opts Options,
	now time.Time,
) ([]store.ProbeResult, *WaveReport) {
	report := opts.report()
	*report = WaveReport{
		Candidates: len(nodes), CarryClasses: make(map[string]int, len(carryClassOrder)),
		PrefilterReasons: make(map[string]int, len(dialClassOrder)),
	}
	controlRefs := make(map[string]struct{})
	out := make([]store.ProbeResult, 0, len(nodes))
	for _, n := range nodes {
		switch {
		case fresh[n.Key]:
			report.SkippedFresh++
			continue
		case knownAlive[n.Key]:
			report.SkippedKnownAlive++
			continue
		}
		job := byKey[n.Key]
		if job.degraded {
			// Environment-degraded pre-filter refusal: no verdict, no store
			// record — carried over like any other unprobed node.
			reason := "TCP pre-filter refusal inside a control-dial refusal window; refusals not written as verdicts"
			if job.controlRef != "" {
				reason += " (matched " + job.controlRef + ")"
				controlRefs[job.controlRef] = struct{}{}
			}
			out = append(out, report.carry(opts, NoFreshResult{
				Key: n.Key, Host: job.host, Class: carryControlDegraded, Reason: reason,
			})...)
			report.PrefilterDegraded++
			continue
		}
		if job.excluded {
			// A pre-filter-excluded job never entered `ordered`: its order
			// index is stale and it has no outcome slot.
			out = append(out, prefilterVerdict(n.Key, job.host, job.dropReason, now))
			report.PrefilterDropped++
			report.PrefilterReasons[job.dropReason]++
			continue
		}
		o := outcomes[job.order]
		switch {
		case o == nil:
			out = append(out, report.carry(opts, NoFreshResult{
				Key: n.Key, Host: job.host, Class: carryUnclassified,
				Reason: "no probe outcome and no carry-over class (engine defect)",
			})...)
		case o.carryClass != "":
			out = append(out, report.carry(opts, NoFreshResult{
				Key: n.Key, Host: job.host, Class: o.carryClass, Reason: o.reason,
			})...)
		default:
			rec := outcomeFor(n.Key, o, now)
			out = append(out, rec)
			report.Probed++
			if rec.Alive {
				report.ProbedAlive++
			}
		}
	}
	report.ControlRefused = len(controlRefs)
	return out, report
}
