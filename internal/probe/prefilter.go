package probe

// Wave-1 TCP pre-filter (owner-approved probe-optimization program): a plain
// TCP dial per unique node endpoint kills closed-port endpoints in
// milliseconds, BEFORE any temp-xray boot spends CPU on them. The pipeline's
// pool is ~95% dead (2,893 alive of 65,865 keys) and every batch boot is a
// full xray process, so skipping dead endpoints before batching is the single
// largest CPU win available.
//
// Honest-by-construction: a failed TCP dial means no TCP listener — an xray
// TCP transport cannot connect either — so the exclusion is strictly safe and
// false-negative-free. A successful dial proves nothing beyond reachability,
// so those nodes still run the full probe. Reference mechanics (xray-knife
// pkg/http/prescan.go, verified against the tagged source 2026-11-06):
// dial each unique host:port once and fan the verdict out to every config
// sharing it; UDP-based protocols bypass; links without a dialable endpoint
// pass through so the full probe reports them exactly as it would without the
// stage; a canceled dial is NOT a verdict.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"assay/internal/model"
)

// dialFunc is one TCP dial (production: net.Dialer.DialContext; tests: the
// Options.dialer seam).
type dialFunc = func(ctx context.Context, network, address string) (net.Conn, error)

// Prefilter tuning defaults (config knobs: [probe].tcp_prefilter_workers,
// [probe].tcp_prefilter_timeout). The knife runs 512 workers / 2s; 256
// workers keep fd pressure modest while still saturating any realistic
// endpoint count (a plain SYN handshake is cheap — no core instance), and a
// 1s bound is generous for a connect() that would take ~RTT to refuse.
const (
	DefaultPrefilterWorkers = 256
	DefaultPrefilterTimeout = time.Second
)

// prefilterEnabled resolves the tri-state stage knob on Options: nil
// (absent) = ON — the owner default (the pre-filter ships on, like every
// probe wave); an explicit false keeps the stage off with zero dials.
func (o Options) prefilterEnabled() bool {
	return o.TCPPrefilter == nil || *o.TCPPrefilter
}

// isUDPTransport reports whether the node runs over a UDP transport, so a
// TCP dial would produce a false negative (xray-knife isUDPBased parity,
// restricted to the schemes this pipeline can carry: tuic/wireguard/hysteria
// v1 never pass parse; hysteria2 and the kcp/mkcp/quic transport types do).
func isUDPTransport(n *model.Node) bool {
	if n == nil {
		return false
	}
	switch strings.ToLower(n.Scheme) {
	case "hysteria2", "hy2":
		return true
	}
	switch strings.ToLower(strings.TrimSpace(n.Network)) {
	case "kcp", "mkcp", "quic":
		return true
	}
	return false
}

// endpointForNode returns the host:port to TCP-dial for the node, or "" when
// the dial is meaningless (empty host, invalid port): those nodes pass
// through untouched so the full probe reports them exactly as it would
// without the stage. The host is lowercased for the dedup key (DNS is
// case-insensitive — variant spellings of one endpoint must dial once), and
// surrounding brackets are stripped from bracketed IPv6 literals so
// net.JoinHostPort does not double-wrap (xray-knife endpointForProto parity).
func endpointForNode(n *model.Node) string {
	if n == nil {
		return ""
	}
	host := strings.ToLower(strings.TrimSpace(n.Host))
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	if host == "" || n.Port <= 0 || n.Port > 65535 {
		return ""
	}
	return net.JoinHostPort(host, strconv.Itoa(n.Port))
}

// prefilterStats is the stage's per-wave accounting (LINK counts: a link is
// one unique probeJob; every node carrying the link takes its verdict).
type prefilterStats struct {
	linksTotal      int            // links entering the stage
	uniqueEndpoints int            // distinct host:port pairs actually dialed
	linksDead       int            // links excluded (TCP verdict: dead)
	linksBypassed   int            // links kept without dialing (UDP transport / no endpoint)
	linksPassed     int            // links reaching batching with an alive verdict
	linksUnchecked  int            // links passing through unchecked (wave torn down mid-dial — no verdict)
	linksDegraded   int            // refused dials inside a control-refusal window: no verdict (deferred carry-over)
	drops           map[string]int // drop-reason class → link count (the filter-style drop report)
}

// logLine renders the one-line stage report in the pipeline's stage style
// ("filter complete: … kept, … dropped %v"): the dedup saving is visible as
// links vs unique-endpoints, the verdict split as filtered-dead /
// bypassed-udp / passed-through, dials interrupted by wave teardown rendered
// separately (a canceled dial is not a passed-through verdict), and the
// drop-reason breakdown last. The degraded segment appears only when the
// control guard downgraded at least one refusal — with no degradation the
// line is byte-identical to the pre-control-guard output.
func (s *prefilterStats) logLine() string {
	degraded := ""
	if s.linksDegraded > 0 {
		degraded = fmt.Sprintf(", degraded %d", s.linksDegraded)
	}
	return fmt.Sprintf(
		"probe pre-filter: links %d → unique-endpoints %d — "+
			"filtered-dead %d, bypassed-udp %d, passed-through %d, unchecked %d%s; drops %v",
		s.linksTotal, s.uniqueEndpoints, s.linksDead, s.linksBypassed, s.linksPassed, s.linksUnchecked,
		degraded, s.drops,
	)
}

// prefilterOrdered applies the wave-1 TCP pre-filter to the engine's ordered
// job list and prints the stage line — a no-op when the stage is disabled or
// there is nothing to filter (RunWithBatchFactory calls exactly this).
func prefilterOrdered(ctx context.Context, ordered []*probeJob, opts Options) []*probeJob {
	if !opts.prefilterEnabled() || len(ordered) == 0 {
		return ordered
	}
	survivors, stats := runTCPPrefilter(ctx, ordered, opts)
	progressf(opts.Progress, "%s", stats.logLine())
	return survivors
}

// dialOutcome is one endpoint's pre-filter result: reason is the drop-reason
// class ("" = alive); checked=false means the wave was torn down mid-dial and
// the result carries no verdict at all. at is the dial completion instant
// (the control-guard window query timestamp).
type dialOutcome struct {
	reason  string
	checked bool
	at      time.Time
}

// dialVerdicts dials each unique endpoint once across a fixed worker pool
// (capped at the endpoint count, floor 1) and returns endpoint → outcome. The
// map is filled under a mutex; goroutine count is O(workers), not O(endpoints).
// now stamps each dial's completion instant (nil = time.Now).
func dialVerdicts(
	ctx context.Context, dial dialFunc, eps []string, timeout time.Duration, workers int, now func() time.Time,
) map[string]dialOutcome {
	if workers > len(eps) {
		workers = len(eps)
	}
	if workers < 1 {
		workers = 1
	}
	if now == nil {
		now = time.Now
	}
	verdicts := make(map[string]dialOutcome, len(eps))
	var mu sync.Mutex
	runIndexedWorkers(workers, len(eps), func(i int) {
		endpoint := eps[i]
		reason, checked := dialEndpoint(ctx, dial, endpoint, timeout)
		at := now()
		mu.Lock()
		verdicts[endpoint] = dialOutcome{reason: reason, checked: checked, at: at}
		mu.Unlock()
	})
	return verdicts
}

// runTCPPrefilter dials each unique endpoint once (worker pool capped at the
// endpoint count) and returns the jobs that survive, preserving input order.
// A dial failure classifies the endpoint dead and every job sharing it is
// excluded from the wave with a per-reason drop count. Dials interrupted by
// wave teardown (parent context canceled) produce NO verdict — those jobs
// pass through unchecked (xray-knife FailCanceled parity: an unchecked node
// is not a dead node, and writing it as one would be a fake verdict).
func runTCPPrefilter(ctx context.Context, jobs []*probeJob, opts Options) ([]*probeJob, prefilterStats) {
	timeout := opts.TCPPrefilterTimeout
	if timeout <= 0 {
		timeout = DefaultPrefilterTimeout
	}
	workers := opts.TCPPrefilterWorkers
	if workers <= 0 {
		workers = DefaultPrefilterWorkers
	}

	stats := prefilterStats{linksTotal: len(jobs), drops: map[string]int{}}
	jobEndpoint, eps := prefilterJobEndpoints(jobs)
	stats.uniqueEndpoints = len(eps)

	dial := opts.dialer
	if dial == nil {
		var d net.Dialer
		dial = d.DialContext
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	verdicts := dialVerdicts(ctx, dial, eps, timeout, workers, nowFn)

	// Control-dial guard: a REFUSED pre-filter dial inside a LAN-band
	// control-refusal window is environment-degraded — never written as a
	// node-failure verdict and never counted as a drop/eviction. Evaluated
	// once per unique endpoint after the dial phase (not per job), and after
	// any control samples that arrived during the dial phase exist, so the
	// full ±interval window is visible.
	degradedByEndpoint := degradedRefusals(opts.ControlGuard, verdicts)

	// Fan the verdicts out in input order: bypassed jobs (no dialable
	// endpoint), survivors, and dead links assemble into the passing slice
	// in exactly the engine's input order.
	passing := make([]*probeJob, 0, len(jobs))
	for i, job := range jobs {
		ep := jobEndpoint[i]
		ref, isDegraded := degradedByEndpoint[ep]
		switch {
		case ep == "":
			stats.linksBypassed++
			passing = append(passing, job)
		case !verdicts[ep].checked:
			// Teardown mid-dial: no verdict — the job passes through
			// unchecked and is counted separately so the stage report
			// never overstates passed-through after a canceled wave
			// (xray-knife FailCanceled parity).
			stats.linksUnchecked++
			passing = append(passing, job)
		case verdicts[ep].reason == "":
			stats.linksPassed++
			passing = append(passing, job)
		case isDegraded:
			// Environment-degraded refusal: no verdict, no drop count, no
			// batching — settleWave carries this node over without a
			// verdict (stored state unchanged; next wave re-tries it).
			stats.linksDegraded++
			job.degraded = true
			job.controlRef = controlRefusalKey(ref)
		default:
			stats.linksDead++
			stats.drops[verdicts[ep].reason]++
			// Leaves the wave here with the pre-filter failed verdict (owner
			// ruling «А»); the dial class travels into the record's Reason.
			job.excluded = true
			job.dropReason = verdicts[ep].reason
		}
	}
	// Re-normalize the order indices: the surviving slice feeds batching
	// directly, and both engine paths (runJobs/runBatchJobs) address their
	// outcome slices by these indices — stale pre-filter indices would index
	// the outcome slice out of range.
	for i, job := range passing {
		job.order = i
	}
	return passing, stats
}

// prefilterJobEndpoints computes each job's dial endpoint ("" = bypassed, no
// dial: UDP transports) and the deduplicated non-empty endpoint list (dial
// order is whatever the unique set yields — the verdict map is keyed by
// endpoint, not order).
func prefilterJobEndpoints(jobs []*probeJob) ([]string, []string) {
	jobEndpoint := make([]string, len(jobs))
	unique := make(map[string]struct{})
	for i, job := range jobs {
		if isUDPTransport(job.node) {
			continue
		}
		ep := endpointForNode(job.node)
		jobEndpoint[i] = ep
		if ep != "" {
			unique[ep] = struct{}{}
		}
	}
	eps := make([]string, 0, len(unique))
	for ep := range unique {
		eps = append(eps, ep)
	}
	return jobEndpoint, eps
}

// degradedRefusals resolves the control-dial guard for refused pre-filter
// dials: an endpoint whose refused dial falls inside a LAN-band
// control-refusal window maps to that matched control refusal.
func degradedRefusals(
	guard ControlDialGuard, verdicts map[string]dialOutcome,
) map[string]ControlRefusal {
	if guard == nil {
		return nil
	}
	degraded := map[string]ControlRefusal{}
	for ep, v := range verdicts {
		if !v.checked || v.reason != dialClassRefused {
			continue
		}
		if ref, ok := guard.ControlRefusal(v.at); ok {
			degraded[ep] = ref
		}
	}
	return degraded
}

// dialEndpoint performs ONE TCP dial bounded by the per-dial timeout (DNS
// resolution included — a DNS failure means xray cannot resolve the endpoint
// either). Returns (reason, checked): checked=false means the wave was torn
// down mid-dial and the result carries no verdict.
func dialEndpoint(ctx context.Context, dial dialFunc, endpoint string, timeout time.Duration) (string, bool) {
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := dial(dialCtx, "tcp", endpoint)
	if err == nil {
		_ = conn.Close()
		return "", true
	}
	if ctx.Err() != nil {
		return "", false // wave teardown: not a verdict
	}
	return classifyDialFailure(err), true
}

// The REAL windows WSA socket errnos. Go's syscall.ECONN* constants on
// windows are invented APPLICATION_ERROR offsets that never equal a live
// socket error (verified in $GOROOT/src/syscall/zerrors_windows.go), so the
// errno table below carries the Winsock2 values explicitly (WSAECONNREFUSED
// 10061, WSAECONNRESET 10054, WSAETIMEDOUT 10060, WSAEHOSTUNREACH 10065,
// WSAENETUNREACH 10051). The windows error TEXT never contains "connection
// refused" — a windows refusal classified by string landed in "other" and
// poisoned the drop report (run 43330792666).
const (
	wsaConnRefused = 10061
	wsaConnReset   = 10054
	wsaTimedOut    = 10060
	wsaHostUnreach = 10065
	wsaNetUnreach  = 10051
)

// The drop-reason classes the stage report counts — one spelling each,
// defined once (the scheduler-name constants pattern). The stage report and
// the aggregation read them back verbatim.
const (
	dialClassRefused     = "refused"
	dialClassTimeout     = "timeout"
	dialClassDNS         = "dns"
	dialClassUnreachable = "unreachable"
	dialClassReset       = "reset"
	dialClassOther       = "other"
)

// dialClassOrder is the print order of the per-reason split (the wave
// summary line and the stage line share it, so the two never disagree).
var dialClassOrder = []string{
	dialClassRefused, dialClassTimeout, dialClassDNS, dialClassUnreachable, dialClassReset, dialClassOther,
}

// errnoDialClasses maps a wrapped OS errno to its drop-reason class. The
// unix and windows families carry the same classes as DIFFERENT numeric
// values, so both tables live side by side; no collision is possible — the
// windows syscall constants start above APPLICATION_ERROR (1<<29) and the
// WSA values sit in an unassigned band of the linux errno range.
var errnoDialClasses = map[syscall.Errno]string{
	syscall.ECONNREFUSED: dialClassRefused,
	syscall.ECONNRESET:   dialClassReset,
	syscall.ETIMEDOUT:    dialClassTimeout,
	syscall.EHOSTUNREACH: dialClassUnreachable,
	syscall.ENETUNREACH:  dialClassUnreachable,
	wsaConnRefused:       dialClassRefused,
	wsaConnReset:         dialClassReset,
	wsaTimedOut:          dialClassTimeout,
	wsaHostUnreach:       dialClassUnreachable,
	wsaNetUnreach:        dialClassUnreachable,
}

// classifyDialFailure buckets a dial error into the drop-reason classes the
// stage report counts (the filter-policy drop-report pattern: classes, not
// raw error strings). Errno identity comes first — every platform carries
// the class in the wrapped errno while the TEXT spellings diverge (windows
// refusals never say "connection refused") — and the string table stays as
// the fallback for exotic unwrapped shapes.
func classifyDialFailure(err error) string {
	if _, ok := errors.AsType[*net.DNSError](err); ok {
		return dialClassDNS
	}
	if opErr, ok := errors.AsType[*net.OpError](err); ok && errors.Is(opErr.Err, os.ErrDeadlineExceeded) {
		return dialClassTimeout
	}
	if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return dialClassTimeout
	}
	if errno, ok := errors.AsType[syscall.Errno](err); ok {
		if class, mapped := errnoDialClasses[errno]; mapped {
			return class
		}
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "connection refused"):
		return dialClassRefused
	case strings.Contains(msg, "no such host"), strings.Contains(msg, "DNS"):
		return dialClassDNS
	case strings.Contains(msg, "i/o timeout"):
		return dialClassTimeout
	case strings.Contains(msg, "unreachable"):
		return dialClassUnreachable
	case strings.Contains(msg, "connection reset"):
		return dialClassReset
	default:
		return dialClassOther
	}
}
