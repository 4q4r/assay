package checker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"assay/internal/config"
	"assay/internal/model"
	"assay/internal/render"
)

// SocksInstance is one live temp SOCKS5 endpoint (production: a temp xray;
// tests: an in-process server).
type SocksInstance interface {
	Addr() string
	Close() error
}

// BatchSocksInstance extends SocksInstance for multi-node batches.
// A batch instance exposes multiple addresses (one per node in the batch).
type BatchSocksInstance interface {
	SocksInstance
	Addrs() []string
}

// InstanceFactory spawns one instance per node (production: a temp xray with
// the node's rendered outbound).
type InstanceFactory func(ctx context.Context, n *model.Node) (SocksInstance, error)

// BatchInstanceFactory spawns ONE instance for a batch of nodes (production:
// one temp xray with N outbounds for N nodes).
type BatchInstanceFactory func(ctx context.Context, nodes []*model.Node) (BatchSocksInstance, error)

// Temp-instance geometry: boot gets 10s; a killed child's inherited pipes
// get 5s to release Wait (activate.go M-3 landmine).
const (
	instanceBootBound  = 10 * time.Second
	instanceKillDelay  = 5 * time.Second
	tempOutboundTag    = "check-out"
	instanceLogBuffers = 8 * 1024
)

// instanceReapBound bounds the temp-instance Close reap wait (termination-
// audit P1, production value = instanceKillDelay). A var, not a const: the
// test seam (the internal/core adoptedStopPoll precedent) — the bounded-
// reap proof runs in milliseconds, not on the production deadline.
// WaitDelay bounds only the pipe-drain legs of exec.Wait, never the death
// wait itself; a D-state child (hung FUSE/NFS I/O) accepted the kill but
// never reaps, and one such instance used to wedge the whole wave
// teardown.
var instanceReapBound = instanceKillDelay

// removeInstanceDir is the cleanup seam for failed-boot ownership tests.
var removeInstanceDir = os.RemoveAll

// instanceReapWaitBounded waits for the instance's reaper close signal at
// most bound long and returns the loud unreapable-truth error on expiry
// (the internal/core reapWaitBounded twin — the checker package does not
// import core, and one small definition per package keeps the import
// graph flat).
func instanceReapWaitBounded(reaped func() <-chan struct{}, pid int, bound time.Duration) error {
	timer := time.NewTimer(bound)
	defer timer.Stop()
	select {
	case <-reaped():
		return nil
	case <-timer.C:
		return fmt.Errorf("checker: temp instance pid %d not reaped within %s after the kill "+
			"(unreapable — likely D-state/zombie): it was NOT confirmed stopped, the temp config dir "+
			"is left in place; escalate manually: kill -KILL %d",
			pid, bound, pid)
	}
}

// Temp-instance PRODUCTION scan band: 18xxx is clear of the live client's
// 10808/10809 inbounds and fox-proxy 9999, and the watch daemon boots its
// own temp instances there on every hourly wave — the daemon and the live
// instances KEEP this band. It is a variable pair solely so the process's
// owner can re-pin it (SetPortBand): TEST SUITES pin a disjoint fixture
// band (a full -race suite run overlapped by a live daemon wave used to
// flake boot/ports/env-strip tests, each side's bind-test-close window
// losing against the other's churn), and the CLI wires the
// [probe].instance_port_band config seam — the cross-process fix: the live
// daemon's waves and a locally-run CLI batch sharing one band contended for
// the same ports ("no free port in [18500,18999]" × 704 in one journal
// window). The production default is unchanged; production callers never
// reassign it to anything but their configured band.
var (
	instancePortMin = 18500
	instancePortMax = 18999
)

// instancePorts is the process-wide reservation ledger over the band above
// (ports.go): every temp instance takes its port(s) here before it boots
// and gives them back when it closes.
var instancePorts = newPortAllocator(instancePortMin, instancePortMax)

// ErrPortBandExhausted marks a scan band with NO bindable port left for a
// temp instance — every port refused to bind or is claimed within the
// batch. The engine names it in a dedicated loud line (instead of letting
// the halving ladder grind generic boot failures) and the operator
// diagnoses on it; the sentinel is checked with errors.Is, never string
// matching.
var ErrPortBandExhausted = errors.New("instance port band exhausted")

// SetPortBand re-pins the temp-instance port scan band. The caller owns the
// process's band and pins it ONCE before any temp instance spawns:
//   - production CLI wiring: the parsed [probe].instance_port_band config
//     seam (the cross-process fix — see the band vars above);
//   - test suites: the disjoint fixture band in TestMain (suite temp
//     instances must boot OUTSIDE the band the live daemon churns).
//
// Invalid bands fail loud — a silent fall-back to the previous band would
// resurrect exactly the contention this seam removes.
func SetPortBand(minPort, maxPort int) error {
	if minPort < 1 || maxPort > 65535 || minPort > maxPort {
		return fmt.Errorf("checker: invalid instance port band [%d,%d] — need 1 <= min <= max <= 65535", minPort, maxPort)
	}
	instancePortMin = minPort
	instancePortMax = maxPort
	instancePorts.setBand(minPort, maxPort)
	return nil
}

// NewXrayFactory returns the production InstanceFactory: each node gets a
// temporary single-node xray instance (managed binary) — a socks inbound on a
// free 127.0.0.1 18xxx port plus the node's outbound built by the SAME
// render.BuildOutbound the live renderer uses, carrying the SAME hardening
// knobs (one builder, no drift): tcp_max_seg is emitted mandatorily and the
// TLS fingerprint is applied — hardening IS uniform across live and temp.
// Nothing here ever touches the live client, its config, or geo-base.
//
// Exported for the per-node self-report (W11 origin): the classification
// pass piggybacks on ONE such instance per node (the CLI wires this factory
// into geo.Input.Factory).
func NewXrayFactory(xrayBin, workDir string, knobs render.Config) InstanceFactory {
	return func(ctx context.Context, n *model.Node) (SocksInstance, error) {
		// Zero knobs normalize to the config defaults — a caller passing a
		// bare render.Config must never get an unhardened temp instance.
		// Local copy: the factory runs concurrently and knobs is shared.
		cfg := knobs
		if cfg.TCPMaxSeg == 0 {
			cfg.TCPMaxSeg = config.DefaultTCPMaxSeg
		}
		if cfg.TLSFingerprint == "" {
			cfg.TLSFingerprint = config.DefaultTLSFingerprint
		}
		outbound, _, err := render.BuildOutbound(n, tempOutboundTag, cfg)
		if err != nil {
			return nil, fmt.Errorf("render outbound for temp instance: %w", err)
		}
		return StartTempXray(ctx, xrayBin, workDir, outbound)
	}
}

type xrayInstance struct {
	cmd       *exec.Cmd
	port      int
	reserved  []int // the band ports this instance owns (released on Close)
	dir       string
	waitOnce  sync.Once
	done      chan struct{} // closed by the wait goroutine after Wait returns
	waitErr   error         // valid after <-done (channel close = happens-before)
	closeOnce sync.Once
	closeErr  error
}

func (x *xrayInstance) Addr() string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(x.port)) }

// batchXrayInstance holds a single xray process with multiple inbound ports.
type batchXrayInstance struct {
	cmd       *exec.Cmd
	ports     []int
	dir       string
	waitOnce  sync.Once
	done      chan struct{}
	waitErr   error
	closeOnce sync.Once
	closeErr  error
}

// Addr returns the first port for backward compatibility with SocksInstance.
// Use Addrs() for all ports in a batch.
func (b *batchXrayInstance) Addr() string {
	if len(b.ports) == 0 {
		return "127.0.0.1:0"
	}
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(b.ports[0]))
}

// Addrs returns all socks inbound addresses in the batch.
func (b *batchXrayInstance) Addrs() []string {
	addrs := make([]string, len(b.ports))
	for i, p := range b.ports {
		addrs[i] = net.JoinHostPort("127.0.0.1", strconv.Itoa(p))
	}
	return addrs
}

// Close kills the instance by its EXACT captured PID (never name-based — the
// owner runs live processes), reaps it (bounded — termination-audit P1: on
// a reap that the kill cannot complete the error names the pid and the
// exact escalation, and the temp config dir is left in place rather than
// claiming a clean close), releases its band ports to the ledger, and
// removes the temp config dir.
// Idempotent: a second Close is a no-op (the first already waited for the
// reap and cleaned the dir).
func (x *xrayInstance) Close() error {
	x.closeOnce.Do(func() {
		pid := 0
		if x.cmd != nil && x.cmd.Process != nil {
			pid = x.cmd.Process.Pid
			_ = x.cmd.Process.Kill()
		}
		err := instanceReapWaitBounded(x.waitDone, pid, instanceReapBound)
		// The ports go back whatever the reap did: an unreapable child that
		// still binds them simply fails the next reservation's bind test.
		instancePorts.release(x.reserved)
		if err != nil {
			x.closeErr = err
			return
		}
		x.closeErr = removeInstanceDir(x.dir)
	})
	return x.closeErr
}

// waitDone reaps the child exactly once and closes done when Wait returns.
// The completion signal is a channel CLOSE, so it stays observable by every
// waiter forever: readiness and Close each wait on it independently, and
// neither can drain a one-shot value out from under the other (the C1
// landmine — a buffered single-value channel consumed by readiness left
// Close blocked forever and leaked the temp dir).
func (x *xrayInstance) waitDone() <-chan struct{} {
	x.waitOnce.Do(func() {
		x.done = make(chan struct{})
		go func() {
			if x.cmd != nil {
				x.waitErr = x.cmd.Wait()
			}
			close(x.done)
		}()
	})
	return x.done
}

// bootMu serializes the boot window — port handout THROUGH the instance's
// own socks accept — per process. Before the reservation ledger (ports.go)
// the port scan bind-tested and closed a port long before xray bound it, so
// two concurrent factories could scan the same port: the loser's readiness
// poll would then succeed VIA THE WINNER'S socket and its checks would ride
// the winner's tunnel — silently wrong measurements (reviewer-reproduced: a
// dead-outbound node scoring 200 OK). The ledger now makes that collision
// impossible by construction (a reserved port is never handed out twice);
// the mutex stays as the second belt and keeps the boot order serialized as
// it has always been. Reservations are taken BEFORE the mutex, so a batch
// that waits for ports never blocks another instance's boot.
var bootMu sync.Mutex

// StartTempXray spawns one temporary xray instance: a socks inbound on a free
// 127.0.0.1 18xxx port plus the GIVEN outbound (production callers pass a
// render.BuildOutbound product). The child is killed by its exact captured
// PID on Close; the config dir dies with it. The boot mutex is held from the
// port scan until the instance's OWN socks listener accepts (awaitReadiness)
// — see bootMu.
//
//nolint:ireturn // SocksInstance is the seam: engine and tests stay implementation-agnostic
func StartTempXray(ctx context.Context, xrayBin, workDir string, outbound map[string]any) (SocksInstance, error) {
	// Single outbound: use the original xrayInstance path for backward compatibility with tests.
	if xrayBin == "" {
		return nil, errors.New("xray binary path is empty (core.xray_bin)")
	}
	// The port is reserved before anything else: the instance owns it until
	// its Close, and a shortage waits for the in-process holders.
	reserved, _, err := instancePorts.reserve(ctx, 1)
	if err != nil {
		return nil, err
	}
	port := reserved[0]
	keep := false
	defer func() {
		if !keep {
			instancePorts.release(reserved)
		}
	}()
	bootMu.Lock()
	defer bootMu.Unlock()
	if err := os.MkdirAll(workDir, 0o750); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(workDir, "check-")
	if err != nil {
		return nil, err
	}
	// The unlock battery's STUN channel (RFC 5389 Binding through the socks
	// UDP path) rides hysteria2 instances: enable the socks UDP relay only
	// for the protocols that carry UDP (hysteria protocol name = v2 in core
	// 26.3.27); every other transport keeps the lean udp:false inbound.
	cfg := map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{map[string]any{
			"tag": "socks-in", "listen": "127.0.0.1", "port": port,
			"protocol": "socks", "settings": map[string]any{"udp": socksUDPEnabled(outbound)},
		}},
		"outbounds": []any{outbound},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	//nolint:gosec // the binary comes from the owner's config.toml — the config file IS the trust root
	cmd := exec.CommandContext(ctx, xrayBin, "run", "-c", cfgPath)
	configureTempSpawn(cmd) // parent-death containment belt (P2-2; unix PDEATHSIG)
	cmd.Env = dropProxyEnv(os.Environ())
	cmd.WaitDelay = instanceKillDelay
	stdout := &limitedWriter{max: instanceLogBuffers}
	stderr := &limitedWriter{max: instanceLogBuffers}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	inst := &xrayInstance{cmd: cmd, port: port, reserved: reserved, dir: dir}
	if err := startTempChild(cmd); err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("start %s: %w", xrayBin, err)
	}
	keep = true // Close owns the reservation, including readiness failures.
	if err := inst.awaitReadiness(ctx, stdout, stderr); err != nil {
		_ = inst.Close()
		return nil, err
	}
	return inst, nil
}

// StartTempXrayBatch spawns ONE temporary xray instance with MULTIPLE outbounds,
// each reachable via a dedicated socks inbound on a unique port. Routing rules
// connect inbound tag "socks-in-N" to outbound tag "probe-out-N" for perfect
// per-node isolation within a single process. Returns a BatchSocksInstance
// exposing all N addresses.
//
// The batch reserves one band port per outbound BEFORE it boots, all or
// nothing (ports.go): a batch that lacks ports waits for the live instances
// of this process to release theirs, and fails — wrapping
// ErrPortBandExhausted — only when waiting cannot help. The reservation is
// released on Close and on every failure path. The caller sizes its batches
// to the band (probe.effectiveBatchSize); this function never shrinks one.
//
//nolint:ireturn // SocksInstance is the seam: engine and tests stay implementation-agnostic
func StartTempXrayBatch(
	ctx context.Context,
	xrayBin, workDir string,
	outbounds []map[string]any,
) (BatchSocksInstance, error) {
	if xrayBin == "" {
		return nil, errors.New("xray binary path is empty (core.xray_bin)")
	}
	if len(outbounds) == 0 {
		return nil, errors.New("StartTempXrayBatch: at least one outbound required")
	}
	// One reservation per outbound, distinct by construction (the ledger
	// never hands a reserved port out twice — the old bind-probe-and-close
	// scan once rendered two inbounds on ONE port and every multi-outbound
	// batch died at startup).
	ports, _, err := instancePorts.reserve(ctx, len(outbounds))
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			instancePorts.release(ports)
		}
	}()
	bootMu.Lock()
	defer bootMu.Unlock()
	if err := os.MkdirAll(workDir, 0o750); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(workDir, "check-batch-")
	if err != nil {
		return nil, err
	}

	// Build inbounds: one socks inbound per outbound
	inbounds := make([]any, len(outbounds))
	for i, port := range ports {
		inbounds[i] = map[string]any{
			"tag":      fmt.Sprintf("socks-in-%d", i),
			"listen":   "127.0.0.1",
			"port":     port,
			"protocol": "socks",
			"settings": map[string]any{"udp": false},
		}
	}

	// Build outbounds with probe tags
	taggedOutbounds := make([]any, len(outbounds))
	for i, ob := range outbounds {
		// Copy and set the tag
		taggedOB := maps.Clone(ob)
		taggedOB["tag"] = fmt.Sprintf("probe-out-%d", i)
		taggedOutbounds[i] = taggedOB
	}

	// Build routing rules: inboundTag -> outboundTag
	routingRules := make([]any, len(outbounds))
	for i := range outbounds {
		routingRules[i] = map[string]any{
			"type":        "field",
			"inboundTag":  []any{fmt.Sprintf("socks-in-%d", i)},
			"outboundTag": fmt.Sprintf("probe-out-%d", i),
		}
	}

	cfg := map[string]any{
		"log":       map[string]any{"loglevel": "warning"},
		"inbounds":  inbounds,
		"outbounds": taggedOutbounds,
		"routing": map[string]any{
			"rules": routingRules,
		},
	}
	// Allocation audit M6/F9: encode straight into the file instead of
	// materializing the whole config as one intermediate slice (a 1000-
	// outbound big-batch config is ~0.7-1MB per boot; the halving ladder
	// multiplies boots on failure). Encoder's bytes are Marshal's plus the
	// trailing newline it appends — the core's JSON parser accepts both.
	cfgPath := filepath.Join(dir, "config.json")
	f, err := os.OpenFile(cfgPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	enc := json.NewEncoder(f)
	encErr := enc.Encode(cfg)
	closeErr := f.Close()
	if encErr != nil {
		_ = os.RemoveAll(dir)
		return nil, encErr
	}
	if closeErr != nil {
		_ = os.RemoveAll(dir)
		return nil, closeErr
	}
	//nolint:gosec // the binary comes from the owner's config.toml — the config file IS the trust root
	cmd := exec.CommandContext(ctx, xrayBin, "run", "-c", cfgPath)
	// The child must not inherit a proxy environment (L5 hygiene), and Wait
	// must never block forever on inherited pipes (M-3 landmine).
	configureTempSpawn(cmd) // parent-death containment belt (P2-2; unix PDEATHSIG)
	cmd.Env = dropProxyEnv(os.Environ())
	cmd.WaitDelay = instanceKillDelay
	stdout := &limitedWriter{max: instanceLogBuffers}
	stderr := &limitedWriter{max: instanceLogBuffers}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	inst := &batchXrayInstance{cmd: cmd, ports: ports, dir: dir}
	if err := startTempChild(cmd); err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("start %s: %w", xrayBin, err)
	}
	keep = true // Close owns the reservation, including readiness failures.
	// Wait for ALL inbounds to be ready
	if err := inst.awaitReadiness(ctx, stdout, stderr); err != nil {
		_ = inst.Close()
		return nil, err
	}
	return inst, nil
}

// notReadyAddrs names the batch ports that never accepted inside the boot
// bound — the loud deadline error attributes the missing inbounds.
func notReadyAddrs(ports []int, ready []bool) []string {
	var out []string
	for i, r := range ready {
		if !r {
			out = append(out, net.JoinHostPort("127.0.0.1", strconv.Itoa(ports[i])))
		}
	}
	return out
}

// bootDeathIfGone converts a dial success into the loud boot-death error
// when the child has already exited: a foreign binder on the scan band can
// accept the readiness dial for a child that is gone (the false-ready class
// the reproduced boot-death flake exposed — the accepting socket belonged to
// another process's real xray). nil = the child still lives.
//
// waitErrFn is a deferred accessor BY CONTRACT: the child's wait result is
// readable only after <-waitDone has fired (write waitErr → close(done) →
// receive → read is the happens-before chain). Reading the field eagerly as
// a plain argument would evaluate it BEFORE the receive — unordered with the
// wait goroutine's write — a data race the darwin/arm64 build compiled into
// a real one (the linux/windows compilers sank the branch-unused load past
// the sync point, so the same source raced only on darwin CI).
func bootDeathIfGone(waitDone <-chan struct{}, waitErrFn func() error, stdout, stderr *limitedWriter) error {
	select {
	case <-waitDone:
		return fmt.Errorf("xray exited during startup: %w%s", waitErrFn(), bootTail(stdout, stderr))
	default:
		return nil
	}
}

// awaitReadiness polls the socks inbound until it accepts (xray binds the
// listener only after the config parses) or the boot bound expires, failing
// fast when the child exits with its captured output tails.
func (x *xrayInstance) awaitReadiness(ctx context.Context, stdout, stderr *limitedWriter) error {
	deadline := time.After(instanceBootBound)
	tick := time.NewTicker(150 * time.Millisecond)
	defer tick.Stop()
	dialer := &net.Dialer{Timeout: 400 * time.Millisecond}
	for {
		select {
		case <-x.waitDone(): // child died during boot; waitErr is set (done closed after Wait)
			return fmt.Errorf("xray exited during startup: %w%s", x.waitErr, bootTail(stdout, stderr))
		case <-ctx.Done():
			return fmt.Errorf("instance boot canceled: %w", ctx.Err())
		case <-deadline:
			return fmt.Errorf("xray socks inbound %s not ready within %s%s",
				x.Addr(), instanceBootBound, bootTail(stdout, stderr))
		case <-tick.C:
			conn, err := dialer.DialContext(ctx, "tcp", x.Addr())
			if err == nil {
				_ = conn.Close()
				// A successful dial is readiness only if OUR child still
				// lives (bootDeathIfGone — the false-ready class). The
				// wait-result accessor is deferred: bootDeathIfGone reads
				// it only after the done receive.
				if derr := bootDeathIfGone(x.waitDone(), func() error { return x.waitErr }, stdout, stderr); derr != nil {
					return derr
				}
				return nil
			}
		}
	}
}

// batchXrayInstance methods

// Close kills the batch instance by its EXACT captured PID, reaps it
// (bounded — termination-audit P1, same contract as xrayInstance.Close),
// releases its band ports to the ledger, and removes the temp config dir.
// Idempotent.
func (b *batchXrayInstance) Close() error {
	b.closeOnce.Do(func() {
		pid := 0
		if b.cmd != nil && b.cmd.Process != nil {
			pid = b.cmd.Process.Pid
			_ = b.cmd.Process.Kill()
		}
		err := instanceReapWaitBounded(b.waitDone, pid, instanceReapBound)
		// Released whatever the reap did (xrayInstance.Close explains why).
		instancePorts.release(b.ports)
		if err != nil {
			b.closeErr = err
			return
		}
		b.closeErr = removeInstanceDir(b.dir)
	})
	return b.closeErr
}

// waitDone reaps the child exactly once and closes done when Wait returns.
func (b *batchXrayInstance) waitDone() <-chan struct{} {
	b.waitOnce.Do(func() {
		b.done = make(chan struct{})
		go func() {
			if b.cmd != nil {
				b.waitErr = b.cmd.Wait()
			}
			close(b.done)
		}()
	})
	return b.done
}

// awaitReadiness polls ALL socks inbounds until they all accept.
func (b *batchXrayInstance) awaitReadiness(ctx context.Context, stdout, stderr *limitedWriter) error {
	deadline := time.After(instanceBootBound)
	tick := time.NewTicker(150 * time.Millisecond)
	defer tick.Stop()
	dialer := &net.Dialer{Timeout: 400 * time.Millisecond}

	// Track readiness per port
	ready := make([]bool, len(b.ports))
	readyCount := 0

	for {
		select {
		case <-b.waitDone():
			return fmt.Errorf("xray exited during startup: %w%s", b.waitErr, bootTail(stdout, stderr))
		case <-ctx.Done():
			return fmt.Errorf("instance boot canceled: %w", ctx.Err())
		case <-deadline:
			return fmt.Errorf("xray socks inbounds %v not ready within %s%s",
				notReadyAddrs(b.ports, ready), instanceBootBound, bootTail(stdout, stderr))
		case <-tick.C:
			// Check all non-ready ports
			for i := range b.ports {
				if ready[i] {
					continue
				}
				addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(b.ports[i]))
				conn, err := dialer.DialContext(ctx, "tcp", addr)
				if err == nil {
					_ = conn.Close()
					ready[i] = true
					readyCount++
					if readyCount == len(b.ports) {
						// Same child-attribution rule as the single path
						// (bootDeathIfGone — the false-ready class). The
						// wait-result accessor is deferred for the same
						// happens-before reason.
						if derr := bootDeathIfGone(b.waitDone(), func() error { return b.waitErr }, stdout, stderr); derr != nil {
							return derr
						}
						return nil // All ready
					}
				}
			}
		}
	}
}

// socksUDPEnabled reports whether the temp instance's socks inbound needs
// the UDP relay: only hysteria outbounds carry UDP traffic (the unlock
// battery's RFC 5389 STUN channel rides the socks UDP path); every other
// transport keeps the lean udp:false inbound. The core's protocol name for
// hysteria2 IS "hysteria" (v2 = protocol "hysteria", verified against
// 26.3.27).
func socksUDPEnabled(outbound map[string]any) bool {
	proto, _ := outbound["protocol"].(string)
	return proto == "hysteria"
}

// dropProxyEnv strips ambient proxy variables from a child environment
// (L5: nothing in the check path may silently route through the live client).
func dropProxyEnv(env []string) []string {
	out := env[:0]
	for _, e := range env {
		upper := strings.ToUpper(e)
		if strings.HasPrefix(upper, "HTTP_PROXY=") || strings.HasPrefix(upper, "HTTPS_PROXY=") ||
			strings.HasPrefix(upper, "ALL_PROXY=") {
			continue
		}
		out = append(out, e)
	}
	return out
}

func tailStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return "..." + s[len(s)-n:]
}

// bootTail renders the captured child streams for a boot-failure message: one
// labeled tail per non-empty stream, so an empty stream never leaves a
// dangling label. xray 26.11.9 reports startup errors on stdout (stderr stays
// empty), which is why both streams are captured and shown separately.
func bootTail(stdout, stderr *limitedWriter) string {
	var b strings.Builder
	if s := stdout.String(); s != "" {
		b.WriteString("\nstdout: ")
		b.WriteString(tailStr(s, 400))
	}
	if s := stderr.String(); s != "" {
		b.WriteString("\nstderr: ")
		b.WriteString(tailStr(s, 400))
	}
	return b.String()
}

// limitedWriter keeps at most max bytes of one child output stream (diagnostics
// only); it reports full writes so the child never sees short-write errors.
// The mutex is load-bearing: os/exec streams stdout/stderr from its own goroutine
// while awaitReadiness snapshots the buffer for error messages (a data race
// the C2 stress test caught under -race).
type limitedWriter struct {
	mu  sync.Mutex
	buf strings.Builder
	max int
}

func (w *limitedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	written := len(p) // contract: report the whole input even when only the cap is stored
	if w.buf.Len() < w.max {
		rem := w.max - w.buf.Len()
		if len(p) > rem {
			p = p[:rem]
		}
		w.buf.Write(p)
	}
	return written, nil
}

// String snapshots the buffered tail safely against the exec copy goroutine.
func (w *limitedWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}
