package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"
)

const (
	// xrayObservatoryDefaultInterval is xray-core v26.11.9's built-in
	// fallback sleepTime when observatory.probeInterval is 0 or omitted
	// (app/observatory/observer.go:76-79).
	xrayObservatoryDefaultInterval = 10 * time.Second
	// healthWarmupMaxWindow caps the warm-up wait for arbitrarily large
	// explicit [render].observatory_interval values (which pass through
	// verbatim with no ceiling): stays 12x below darwin's 1h
	// selfwatchdog.Threshold without coupling internal/core to
	// internal/selfwatchdog, bounds one-shot `assay activate` wait time, and
	// leaves every adaptive pool up to 1400 nodes (280s + 20s = 300s) uncapped.
	// When capped, Round 1 (immediate at startup, 5s per probe) and its
	// health fetch fit inside the 5m window; Round 2 and its health fetch
	// only fit while probeInterval is at most 280s, and with at most 8s of
	// the 10s fetch budget: the first attempt that can see Round 2 starts one
	// 2s poll tick after Round 2 completes, plus the rest of the health timeout
	// of a failed attempt still in flight.
	healthWarmupMaxWindow = 5 * time.Minute
)

// Warm-up timing parameters derived from xray-core v26.11.9
// app/observatory/observer.go and Manager's healthTimeout. Vars, not consts,
// so hermetic tests override the cadence and run in milliseconds (the same
// seam pattern as crashBackoffStart/crashBackoffCap in manager.go).
var (
	// xrayObservatoryProbeTimeout mirrors http.Client.Timeout and
	// TLSHandshakeTimeout in xray-core v26.11.9 app/observatory/observer.go:164,172.
	// With enableConcurrency: true (unconditionally emitted by internal/render),
	// one concurrent observatory probe round completes within this bound.
	xrayObservatoryProbeTimeout = 5 * time.Second
	// healthWarmupHealthMargin appends one Manager.Healthy fetch budget after
	// the second observatory probe round completes.
	healthWarmupHealthMargin = healthTimeout
	// healthWarmupPollEvery is the pause between consecutive health probes
	// while waiting for the observatory to mark at least one outbound alive.
	healthWarmupPollEvery = 2 * time.Second
)

// EffectiveObservatoryInterval extracts the observatory probeInterval in effect
// from an activated xray config JSON (the single source of truth actually
// loaded by the restarted core).
//
// Parsing uses time.ParseDuration — the exact parser xray-core v26.11.9 uses
// in infra/conf/cfgcommon/duration/duration.go:26. When "observatory" is
// present with an omitted probeInterval field (unmarshaling to Go's zero
// string — xray itself rejects an explicit "" at config load) or "0s",
// xray-core applies its built-in 10s default (app/observatory/observer.go:76-79),
// so (10s, true) is returned. When "observatory" is absent (e.g. an empty-pool
// bootstrap config) or the payload/duration is invalid, (0, false) is returned
// without panicking.
func EffectiveObservatoryInterval(liveConfig []byte) (time.Duration, bool) {
	var doc struct {
		Observatory *struct {
			ProbeInterval string `json:"probeInterval"`
		} `json:"observatory"`
	}
	if err := json.Unmarshal(liveConfig, &doc); err != nil || doc.Observatory == nil {
		return 0, false
	}
	// Empty string here represents an omitted probeInterval field in JSON
	// (an explicit "" is rejected by xray -test via time.ParseDuration).
	if doc.Observatory.ProbeInterval == "" {
		return xrayObservatoryDefaultInterval, true
	}
	d, err := time.ParseDuration(doc.Observatory.ProbeInterval)
	if err != nil || d < 0 {
		return 0, false
	}
	if d == 0 {
		return xrayObservatoryDefaultInterval, true
	}
	return d, true
}

// HealthWarmupWindow derives the bounded post-activation warm-up window from
// the effective observatory probeInterval.
//
// In xray-core v26.11.9 (app/observatory/observer.go:64-119, 164, 172 with
// enableConcurrency: true):
//   - Round 1 starts immediately on Observer.Start() and finishes within
//     xrayObservatoryProbeTimeout (5s); the first alive outbound updates
//     Observer.status immediately without waiting for the rest of the round.
//   - If Round 1 finds no alive outbound (e.g. cold-start burst contention on
//     a 140-680 node pool), Observer sleeps one full probeInterval before
//     starting Round 2 (another 5s).
//   - One final healthTimeout (10s) covers the Manager.Healthy check after
//     Round 2 completes.
//
// Total: min(probeInterval + 2*5s + 10s, 5m) — e.g. 80s for probeInterval=60s
// at <=300 nodes, 156s for probeInterval=136s at 680 nodes, uncapped up to
// 1400 adaptive nodes (280s + 20s = 300s), and capped at 5m for arbitrarily
// large explicit intervals (the cap covers Round 1 with its health fetch;
// Round 2 with its fetch only fits while probeInterval is at most 280s, and
// with at most 8s of the 10s fetch budget: the first attempt that can see
// Round 2 starts one 2s poll tick after Round 2 completes, plus the rest of
// the health timeout of a failed attempt still in flight; the wait stays far
// below darwin's 1h self-watchdog threshold). Returns 0 for non-positive
// probeInterval (single-shot health check, no warm-up wait).
func HealthWarmupWindow(probeInterval time.Duration) time.Duration {
	if probeInterval <= 0 {
		return 0
	}
	// Clamp before adding the margin: near-max time.Duration values make the
	// plain sum overflow negative, which WaitHealthy reads as "no warm-up wait".
	margin := 2*xrayObservatoryProbeTimeout + healthWarmupHealthMargin
	return min(probeInterval, healthWarmupMaxWindow-margin) + margin
}

// WaitHealthy polls Manager.Healthy until the core becomes healthy, the
// bounded warm-up window expires, the spawned core child exits, or ctx is
// canceled (stop signal).
//
// Behavior contract:
//   - window <= 0 runs a single Healthy(ctx) call with no warm-up wait or logs.
//   - A core already healthy on attempt 1 returns nil immediately with no
//     warm-up logs.
//   - Otherwise logging is strictly bounded (S7): one line when waiting starts
//     and one line when waiting ends (passed, child exited, interrupted by
//     stop, or window exhausted).
//   - Canceling ctx interrupts both in-flight probes and inter-poll sleeps
//     promptly and returns ctx.Err() (callers treat stop interruption as
//     neither pass nor strike).
func (m *Manager) WaitHealthy(ctx context.Context, window time.Duration) error {
	if window <= 0 {
		return m.Healthy(ctx)
	}
	childDone, gen := m.ownedChildDone()
	start := time.Now()
	deadline := start.Add(window)

	err := m.attemptHealth(ctx, deadline)
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if channelClosed(childDone) {
		return m.wrapChildExitErr(gen, err)
	}
	if time.Until(deadline) <= 0 {
		return err
	}

	_, _ = fmt.Fprintf(m.log, "core: health warm-up waiting up to %s for core readiness (%v)\n",
		window.Round(time.Millisecond), err)
	return m.pollWarmup(ctx, childDone, gen, start, deadline, err)
}

func (m *Manager) pollWarmup(
	ctx context.Context, childDone <-chan struct{}, gen int, start, deadline time.Time, lastErr error,
) error {
	attempts := 1
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			m.logWarmupExhausted(start, attempts, lastErr)
			return lastErr
		}
		sleep := min(healthWarmupPollEvery, remaining)
		if stopErr := m.waitWarmupTick(ctx, childDone, gen, start, sleep, lastErr); stopErr != nil {
			return stopErr
		}
		if time.Until(deadline) <= 0 {
			m.logWarmupExhausted(start, attempts, lastErr)
			return lastErr
		}
		attempts++
		err := m.attemptHealth(ctx, deadline)
		if err == nil {
			_, _ = fmt.Fprintf(m.log, "core: health warm-up passed after %s (%d attempts)\n",
				time.Since(start).Round(time.Millisecond), attempts)
			return nil
		}
		if ctx.Err() != nil {
			m.logWarmupInterrupted(start)
			return ctx.Err()
		}
		if channelClosed(childDone) {
			return m.abortWarmupChildExit(gen, start, lastErr)
		}
		if !isDeadlineArtifact(err) {
			lastErr = err
		}
	}
}

func isDeadlineArtifact(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded)
}

func (m *Manager) waitWarmupTick(
	ctx context.Context, childDone <-chan struct{}, gen int, start time.Time, sleep time.Duration, lastErr error,
) error {
	timer := time.NewTimer(sleep)
	select {
	case <-ctx.Done():
		stopTimer(timer)
		m.logWarmupInterrupted(start)
		return ctx.Err()
	case <-childDone:
		stopTimer(timer)
		return m.abortWarmupChildExit(gen, start, lastErr)
	case <-timer.C:
		return nil
	}
}

func (m *Manager) logWarmupInterrupted(start time.Time) {
	_, _ = fmt.Fprintf(m.log, "core: health warm-up interrupted after %s (stop requested; no strike recorded)\n",
		time.Since(start).Round(time.Millisecond))
}

func (m *Manager) logWarmupExhausted(start time.Time, attempts int, lastErr error) {
	_, _ = fmt.Fprintf(m.log, "core: health warm-up exhausted after %s (%d attempts): %v\n",
		time.Since(start).Round(time.Millisecond), attempts, lastErr)
}

func (m *Manager) abortWarmupChildExit(gen int, start time.Time, lastErr error) error {
	exitErr := m.wrapChildExitErr(gen, lastErr)
	_, _ = fmt.Fprintf(m.log, "core: health warm-up aborted after %s — core process exited (%v)\n",
		time.Since(start).Round(time.Millisecond), exitErr)
	return exitErr
}

// healthAttemptFn is attemptHealth's probe seam: production always runs the
// real Manager.Healthy; tests may substitute a deterministic probe to pin the
// poll-site error-retention contract without depending on the socket-deadline
// race inside Healthy. It is an unsynchronized package global: only
// non-parallel tests may override it.
var healthAttemptFn = (*Manager).Healthy

func (m *Manager) attemptHealth(ctx context.Context, deadline time.Time) error {
	attemptCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	return healthAttemptFn(m, attemptCtx)
}

func (m *Manager) ownedChildDone() (<-chan struct{}, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.adoptedPID != 0 || m.cmd == nil {
		return nil, 0
	}
	return m.waitDone(), m.generation
}

func (m *Manager) wrapChildExitErr(gen int, lastErr error) error {
	m.mu.Lock()
	var waitErr error
	if m.generation == gen {
		waitErr = m.waitErr
	}
	m.mu.Unlock()
	if waitErr != nil {
		return fmt.Errorf("core: process exited during health warm-up: %w", waitErr)
	}
	return fmt.Errorf("core: process exited during health warm-up (last health error: %w)", lastErr)
}

func channelClosed(ch <-chan struct{}) bool {
	if ch == nil {
		return false
	}
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func stopTimer(t *time.Timer) {
	if !t.Stop() {
		select {
		case <-t.C:
		default:
		}
	}
}
