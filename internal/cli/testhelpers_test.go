package cli

// Portable shared test helpers for the cli package. S4 extracted these from
// build-tagged suite files (activate_own_internal_test.go is `//go:build
// unix`, install_cmd_internal_test.go is `//go:build linux`) so the
// darwin/windows CI legs compile and run the portable suites that consume
// them (maintain, watch, install_winsvc, install_launchd, ...). Everything
// here is OS-portable: loopback TCP, temp dirs, and os.Args[0] re-exec —
// no unix syscalls, no shell-script fixtures, no file-mode pins.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"assay/internal/config"
	"assay/internal/core"
	"assay/internal/install"
	"assay/internal/platform"
	"assay/internal/testproc"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Hermetic fake-core helper for the cli-level own-activation tests — the
// test process re-executes ITSELF (os.Args[0]) as the "xray binary" under
// the ASSAY_CLI_COREFAKE env var (the internal/core manager test pattern).
// No real xray, no downloads, no network beyond loopback binds.
//
// Behavior is discriminated the way the real binary sees it:
//   - argv containing "-test" plays the `xray run -test` gate
//     (validate-and-exit; exit 1 only when the config carries the gate-fail
//     marker);
//   - anything else plays the long-lived `xray run` child: bind the config's
//     FIRST inbound port and serve a socks5 loop that refuses every CONNECT
//     (the dead-outbound health-failure class). Deliberately ALWAYS-dead at
//     the cli level: a live forward would carry the manager's health fetch
//     (defaultHealthURL) out to the real internet — the refusal keeps the
//     post-activation health deterministic and hermetic, and T2's own suite
//     already covers the healthy-leg machinery with a loopback server.
const (
	cliFakeModeEnv      = "ASSAY_CLI_COREFAKE"
	cliFakeModeServe    = "serve"
	cliFakeModeServeAll = "serve_all" // binds EVERY inbound port (for multi-inbound probe batch tests)
	cliFakeModeArgvLog  = "argv_log"  // appends argv to the log file and exits 0 (fake core for every OS)
	cliFakeGateFail     = "CLI_COREFAKE_GATE_FAIL"
	cliFakeProbeGateEnv = "ASSAY_CLI_COREFAKE_PROBE_GATE"
	// cliFakeVersionEnv overrides the fake's `version` banner (the status
	// core block reads the same banner contract xrayupdate.CurrentVersion
	// parses).
	cliFakeVersionEnv = "ASSAY_CLI_COREFAKE_VERSION"

	// cliArgvLogPathEnv names the file the argv_log helper process appends
	// its arguments to (the manual-apply re-exec test reads it back).
	cliArgvLogPathEnv = "ASSAY_CLI_ARGVLOG_PATH"

	testMainReexecEnv   = "ASSAY_CLI_TESTMAIN_REEXEC"
	testMainSentinelEnv = "ASSAY_CLI_TESTMAIN_SENTINEL"
)

var (
	// testMainOrigHome and testMainTempHome record the pre-redirect and
	// per-process temp home set up by TestMain so TestTestMainIsolatesHomeAndXDG
	// can pin the safety-net contract.
	testMainOrigHome string
	testMainTempHome string

	// prodLinuxHolderScheduler captures the production linuxHolderScheduler
	// closure before TestMain replaces it with an inert default so dedicated
	// wiring tests (TestLinuxHolderSchedulerResolvesThroughTheProbe) can opt
	// back into the real composition explicitly.
	prodLinuxHolderScheduler = linuxHolderScheduler
)

// currentTestName walks the call stack to name the running Test* function for
// loud seam-guard failures (production seam signatures do not carry *testing.T).
func currentTestName() string {
	var pcs [32]uintptr
	n := runtime.Callers(2, pcs[:])
	frames := runtime.CallersFrames(pcs[:n])
	for {
		fr, more := frames.Next()
		base := fr.Function
		if idx := strings.LastIndex(base, "/"); idx >= 0 {
			base = base[idx+1:]
		}
		if dot := strings.Index(base, "."); dot >= 0 {
			fn := base[dot+1:]
			if strings.HasPrefix(fn, "Test") {
				return fn
			}
		}
		if !more {
			break
		}
	}
	return "<unknown test>"
}

// unStubbedInstallExecutor is the TestMain default for installExecutor: it
// never spawns systemctl and panics loud on any Systemctl call, naming the
// seam and the calling test.
type unStubbedInstallExecutor struct{}

func (unStubbedInstallExecutor) Systemctl(args ...string) error {
	panic(fmt.Sprintf("un-stubbed seam installExecutor.Systemctl(%v) called by %s: stub installExecutor or pass opts.exec",
		args, currentTestName()))
}

// unStubbedScheduler is the TestMain default for linuxSchedulerProbe,
// launchdSchedulerFactory, and winsvcSchedulerFactory: it performs zero host
// side effects and panics loud on unexpected lifecycle calls, naming the seam
// and the calling test. When inertStatus is true (launchd and winsvc defaults),
// Status returns an inert not-registered answer so read-only status tests
// (including external package cli_test) never probe launchctl or Windows SCM.
type unStubbedScheduler struct {
	seam        string
	name        string
	inertStatus bool
}

func (s unStubbedScheduler) Name() string { return s.name }

func (s unStubbedScheduler) Available() (bool, string) {
	panic(fmt.Sprintf("un-stubbed seam %s.Available() called by %s: stub the seam in the test",
		s.seam, currentTestName()))
}

func (s unStubbedScheduler) Install(install.SchedulerInstallSpec) (install.Result, error) {
	panic(fmt.Sprintf("un-stubbed seam %s.Install() called by %s: stub the seam in the test",
		s.seam, currentTestName()))
}

func (s unStubbedScheduler) Uninstall(install.SchedulerUninstallSpec) (install.UninstallResult, error) {
	panic(fmt.Sprintf("un-stubbed seam %s.Uninstall() called by %s: stub the seam in the test",
		s.seam, currentTestName()))
}

func (s unStubbedScheduler) Status() (install.SchedulerStatus, error) {
	if s.inertStatus {
		return install.SchedulerStatus{
			Active: false,
			Note:   "not registered (test stub: " + s.seam + ")",
		}, nil
	}
	panic(fmt.Sprintf("un-stubbed seam %s.Status() called by %s: stub the seam in the test",
		s.seam, currentTestName()))
}

func (s unStubbedScheduler) HeldRegistration() (bool, string) { return false, "" }

// defaultSchedulerSeams replaces every host-manager seam in internal/cli with
// an inert fake so no test in package cli or package cli_test can reach real
// /proc scans, crontab, sv, rc-*, s6-*, launchctl, Windows SCM, or systemctl.
func defaultSchedulerSeams() {
	installExecutor = func() install.Executor { return unStubbedInstallExecutor{} }
	linuxSchedulerProbe = func(string) (install.Scheduler, string, string) {
		return unStubbedScheduler{
			seam: "linuxSchedulerProbe",
			name: install.SchedulerSystemd,
		}, "", ""
	}
	linuxHolderScheduler = func(string) scheduler { return nil }
	launchdSchedulerFactory = func() scheduler {
		return unStubbedScheduler{
			seam:        "launchdSchedulerFactory",
			name:        "launchd",
			inertStatus: true,
		}
	}
	winsvcSchedulerFactory = func() scheduler {
		return unStubbedScheduler{
			seam:        "winsvcSchedulerFactory",
			name:        "windows-service",
			inertStatus: true,
		}
	}
}

// TestMain doubles as the fake-core entrypoint and as a package-level safety
// net shared by package cli and package cli_test: when the test binary is
// re-executed with ASSAY_CLI_COREFAKE=serve or serve_all, it plays xray and NEVER runs the
// tests (inheriting the already-redirected env); otherwise it (1) redirects
// HOME/USERPROFILE to a per-process temp dir and clears
// XDG_DATA_HOME/XDG_CONFIG_HOME/LOCALAPPDATA so env-resolved paths never hit
// the developer's real home, and (2) defaults installExecutor,
// linuxSchedulerProbe, linuxHolderScheduler, launchdSchedulerFactory, and
// winsvcSchedulerFactory to inert fakes that never touch host service managers
// or registries. XDG_RUNTIME_DIR is left alone for systemd session tests, and
// ensureCoreBinary is stubbed per test via stubInstallBootstrap(t).
func TestMain(m *testing.M) {
	switch os.Getenv(cliFakeModeEnv) {
	case cliFakeModeArgvLog:
		runCliFakeArgvLog()
		return // exits 0 after appending argv; never runs the tests
	case cliFakeModeServe:
		runCliFakeCore(false)
		return // killed by the manager's exact-PID Stop; never runs the tests
	case cliFakeModeServeAll:
		runCliFakeCore(true)
		return
	}
	os.Exit(runTestMain(m))
}

// runCliFakeArgvLog is the fake core for the manual-apply re-exec test. The
// test re-executes THIS binary (os.Executable) through the hotapply client,
// which works on every OS — a POSIX shell script is not executable on
// Windows. The child appends its arguments to the log file named by
// cliArgvLogPathEnv and exits 0.
func runCliFakeArgvLog() {
	path := os.Getenv(cliArgvLogPathEnv)
	if path == "" {
		os.Exit(2)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		os.Exit(2)
	}
	_, _ = fmt.Fprintf(f, "%s\n", strings.Join(os.Args[1:], " "))
	_ = f.Close()
	os.Exit(0)
}

func runTestMain(m *testing.M) int {
	testMainOrigHome, _ = os.UserHomeDir()
	tmpHome, err := os.MkdirTemp("", "assay-cli-testhome-")
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "cli TestMain: create temp home: %v\n", err)
		return 1
	}
	defer func() { _ = os.RemoveAll(tmpHome) }()

	testMainTempHome = tmpHome
	for _, kv := range [][2]string{
		{"HOME", tmpHome},
		{"USERPROFILE", tmpHome},
	} {
		if serr := os.Setenv(kv[0], kv[1]); serr != nil {
			_, _ = fmt.Fprintf(os.Stderr, "cli TestMain: set %s: %v\n", kv[0], serr)
			return 1
		}
	}
	for _, key := range []string{"XDG_DATA_HOME", "XDG_CONFIG_HOME", "LOCALAPPDATA"} {
		if uerr := os.Unsetenv(key); uerr != nil {
			_, _ = fmt.Fprintf(os.Stderr, "cli TestMain: unset %s: %v\n", key, uerr)
			return 1
		}
	}
	defaultSchedulerSeams()
	return m.Run()
}

// TestTestMainIsolatesHomeAndXDG pins the package-level safety net: without
// any per-test override, HOME/USERPROFILE point at the temp home, XDG/LOCALAPPDATA
// are cleared, and default-resolved paths (UserHomeDir, ExpandHome,
// statusInstallDirs, DefaultDataDir) all land inside the per-process temp home.
// The re-exec subtest exports sentinel values for all five variables so every
// redirect and unset is exercised on every OS regardless of the caller's shell.
func TestTestMainIsolatesHomeAndXDG(t *testing.T) {
	require.NotEmpty(t, testMainTempHome, "TestMain must create a per-process temp home")
	if testMainOrigHome != "" {
		assert.NotEqual(t, testMainOrigHome, testMainTempHome, "temp home must differ from the caller's real home")
	}
	if sentinel := os.Getenv(testMainSentinelEnv); sentinel != "" {
		assert.NotEqual(t, sentinel, testMainTempHome, "temp home must differ from the sentinel home")
	}

	home, err := os.UserHomeDir()
	require.NoError(t, err)
	assert.Equal(t, testMainTempHome, home, "os.UserHomeDir must resolve to the TestMain temp home")
	assert.Equal(t, testMainTempHome, os.Getenv("HOME"), "HOME must be redirected to the TestMain temp home")
	assert.Equal(t, testMainTempHome, os.Getenv("USERPROFILE"), "USERPROFILE must be redirected to the TestMain temp home")
	assert.Empty(t, os.Getenv("XDG_DATA_HOME"), "XDG_DATA_HOME must be cleared so fallbacks stay under the temp home")
	assert.Empty(t, os.Getenv("XDG_CONFIG_HOME"), "XDG_CONFIG_HOME must be cleared so fallbacks stay under the temp home")
	assert.Empty(t, os.Getenv("LOCALAPPDATA"), "LOCALAPPDATA must be cleared so windows fallbacks stay under the temp home")

	withinTempHome := func(p string) bool {
		rel, rerr := filepath.Rel(testMainTempHome, p)
		return rerr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
	}

	expanded := config.ExpandHome("~/.config/systemd/user")
	assert.True(t, withinTempHome(expanded), "ExpandHome(~/.config/systemd/user) = %q must land inside %q", expanded, testMainTempHome)

	binDir, unitDir := statusInstallDirs(newStatusCommand(new(string)))
	assert.True(t, withinTempHome(binDir), "default status binDir = %q must land inside %q", binDir, testMainTempHome)
	assert.True(t, withinTempHome(unitDir), "default status unitDir = %q must land inside %q", unitDir, testMainTempHome)

	dataDir, ok := platform.DefaultDataDir(runtime.GOOS, home)
	require.True(t, ok)
	assert.True(t, withinTempHome(dataDir), "default dataDir = %q must land inside %q", dataDir, testMainTempHome)

	t.Run("re-exec isolates sentinel env vars", func(t *testing.T) {
		if os.Getenv(testMainReexecEnv) == "1" {
			return
		}
		exe, exeErr := os.Executable()
		require.NoError(t, exeErr)

		sentinelRoot := t.TempDir()
		sentinelHome := filepath.Join(sentinelRoot, "home")
		drop := []string{
			"HOME", "USERPROFILE", "XDG_DATA_HOME", "XDG_CONFIG_HOME",
			"LOCALAPPDATA", cliFakeModeEnv, testMainReexecEnv, testMainSentinelEnv,
		}
		childEnv := make([]string, 0, len(os.Environ())+7)
		for _, kv := range os.Environ() {
			k, _, _ := strings.Cut(kv, "=")
			skip := false
			for _, d := range drop {
				if strings.EqualFold(k, d) {
					skip = true
					break
				}
			}
			if !skip {
				childEnv = append(childEnv, kv)
			}
		}
		childEnv = append(childEnv,
			"HOME="+sentinelHome,
			"USERPROFILE="+filepath.Join(sentinelRoot, "profile"),
			"XDG_DATA_HOME="+filepath.Join(sentinelRoot, "xdg-data"),
			"XDG_CONFIG_HOME="+filepath.Join(sentinelRoot, "xdg-config"),
			"LOCALAPPDATA="+filepath.Join(sentinelRoot, "localappdata"),
			testMainReexecEnv+"=1",
			testMainSentinelEnv+"="+sentinelHome,
		)

		cmd := exec.CommandContext(t.Context(), exe, "-test.run=^TestTestMainIsolatesHomeAndXDG$")
		cmd.Env = childEnv
		out, runErr := cmd.CombinedOutput()
		require.NoError(t, runErr, "TestMain re-exec failed:\n%s", out)
	})
}

func assertPanicsWithSubstrings(t *testing.T, fn func(), subs ...string) {
	t.Helper()
	var recovered any
	func() {
		defer func() { recovered = recover() }()
		fn()
	}()
	require.NotNil(t, recovered, "expected unexpected seam call to panic loud")
	msg := fmt.Sprint(recovered)
	for _, sub := range subs {
		assert.Contains(t, msg, sub)
	}
}

// TestTestMainDefaultsSchedulerSeams pins all five TestMain seam defaults:
// every host-manager seam is replaced before m.Run() with an inert fake that
// performs zero host side effects and panics loud (naming the seam and test)
// on unexpected lifecycle invocations. Concrete-type guards run BEFORE any
// method call so a reverted default fails without spawning any host binary.
func TestTestMainDefaultsSchedulerSeams(t *testing.T) {
	const thisTest = "TestTestMainDefaultsSchedulerSeams"

	ex := installExecutor()
	_, isStubExec := ex.(unStubbedInstallExecutor)
	require.True(t, isStubExec, "TestMain must replace production installExecutor")
	assertPanicsWithSubstrings(t, func() {
		_ = ex.Systemctl("--user", "daemon-reload")
	}, "installExecutor", thisTest)

	sched, holder, loc := linuxSchedulerProbe(t.TempDir())
	_, isStubProbe := sched.(unStubbedScheduler)
	require.True(t, isStubProbe, "TestMain must replace production linuxSchedulerProbe")
	assert.Equal(t, install.SchedulerSystemd, sched.Name())
	assert.Empty(t, holder)
	assert.Empty(t, loc)
	assertPanicsWithSubstrings(t, func() { _, _ = sched.Available() }, "linuxSchedulerProbe", thisTest)
	assertPanicsWithSubstrings(t, func() { _, _ = sched.Install(install.SchedulerInstallSpec{}) }, "linuxSchedulerProbe", thisTest)
	assertPanicsWithSubstrings(t, func() { _, _ = sched.Uninstall(install.SchedulerUninstallSpec{}) }, "linuxSchedulerProbe", thisTest)
	assertPanicsWithSubstrings(t, func() { _, _ = sched.Status() }, "linuxSchedulerProbe", thisTest)

	origProbe := linuxSchedulerProbe
	linuxSchedulerProbe = func(string) (install.Scheduler, string, string) {
		t.Fatal("default linuxHolderScheduler must be inert and must not invoke linuxSchedulerProbe")
		return nil, "", ""
	}
	t.Cleanup(func() { linuxSchedulerProbe = origProbe })
	assert.Nil(t, linuxHolderScheduler(t.TempDir()), "TestMain must default linuxHolderScheduler to inert nil")

	for _, tc := range []struct {
		seam    string
		factory func() scheduler
	}{
		{"launchdSchedulerFactory", launchdSchedulerFactory},
		{"winsvcSchedulerFactory", winsvcSchedulerFactory},
	} {
		s := tc.factory()
		_, ok := s.(unStubbedScheduler)
		require.True(t, ok, "TestMain must replace production %s", tc.seam)
		assertPanicsWithSubstrings(t, func() { _, _ = s.Available() }, tc.seam, thisTest)
		assertPanicsWithSubstrings(t, func() { _, _ = s.Install(install.SchedulerInstallSpec{}) }, tc.seam, thisTest)
		assertPanicsWithSubstrings(t, func() { _, _ = s.Uninstall(install.SchedulerUninstallSpec{}) }, tc.seam, thisTest)
		st, err := s.Status()
		require.NoError(t, err)
		assert.False(t, st.Active)
		held, where := s.HeldRegistration()
		assert.False(t, held)
		assert.Empty(t, where)
	}
}

// runCliFakeCore walks argv exactly like the real core sees it: `version`
// prints the banner (no -c, no ports — the internal/core fake's contract),
// `-test` somewhere in argv = the gate; otherwise the long-lived serve
// child.
func runCliFakeCore(bindAll bool) {
	for _, a := range os.Args {
		if a == "version" {
			ver := os.Getenv(cliFakeVersionEnv)
			if ver == "" {
				ver = "26.9.9"
			}
			_, _ = fmt.Fprintf(os.Stdout, "Xray %s (CLIFAKE, Penetrates Everything.) Custom Build\n", ver)
			os.Exit(0)
		}
	}
	cfgPath := ""
	for i, a := range os.Args {
		if a == "-c" && i+1 < len(os.Args) {
			cfgPath = os.Args[i+1]
		}
	}
	if cfgPath == "" {
		os.Exit(2)
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		os.Exit(2)
	}
	for _, a := range os.Args {
		if a == "-test" {
			if strings.Contains(string(raw), cliFakeGateFail) {
				_, _ = fmt.Fprintln(os.Stderr, "CLIFAKE: gate refused — "+cliFakeGateFail)
				os.Exit(1)
			}
			os.Exit(0)
		}
	}
	cliFakeServe(raw, bindAll)
}

// cliFakeServe binds the config's inbound port(s) (first inbound only when
// bindAll is false; every inbound when bindAll is true — a bind collision dies
// exit 1 like a real xray) and serves a socks5 loop until killed. Every
// CONNECT is refused with reply 0x05 (connection refused) — the always-dead
// outbound class described above.
func cliFakeServe(raw []byte, bindAll bool) {
	// Parent-death containment (termination-audit P2-2): see the checker
	// fake's identical belt — a hard-killed parent must not leave a serve
	// child holding the test band.
	testproc.WatchParent()
	if err := cliFakeAwaitProbeRelease(); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "CLIFAKE: probe boot barrier: %v\n", err)
		os.Exit(2)
	}
	var cfg struct {
		Inbounds []struct {
			Port int `json:"port"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil || len(cfg.Inbounds) == 0 {
		os.Exit(2)
	}
	inbounds := cfg.Inbounds[:1]
	if bindAll {
		inbounds = cfg.Inbounds
	}
	listeners := make([]net.Listener, 0, len(inbounds))
	for _, ib := range inbounds {
		ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp",
			net.JoinHostPort("127.0.0.1", strconv.Itoa(ib.Port)))
		if err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "CLIFAKE: bind inbound %d: %v\n", ib.Port, err)
			for _, open := range listeners {
				_ = open.Close()
			}
			os.Exit(1)
		}
		listeners = append(listeners, ln)
		if bindAll {
			_, _ = fmt.Fprintf(os.Stderr, "CLIFAKE: listening on inbound %d\n", ib.Port)
		}
	}
	for _, ln := range listeners {
		go func(l net.Listener) {
			for {
				conn, err := l.Accept()
				if err != nil {
					return
				}
				go func() { _ = cliFakeSocksConn(conn) }()
			}
		}(ln)
	}
	select {}
}

// cliFakeAwaitProbeRelease is a test-only cross-process barrier. It runs
// before binding so no per-node probe timeout starts while the parent proves
// that all four available ports are reserved and another worker is waiting.
func cliFakeAwaitProbeRelease() error {
	addr := os.Getenv(cliFakeProbeGateEnv)
	if addr == "" {
		return nil
	}
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).Dial("tcp", addr)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	var ack [1]byte
	if _, err := io.ReadFull(conn, ack[:]); err != nil {
		return err
	}
	if ack[0] != 1 {
		return fmt.Errorf("unexpected release byte %d", ack[0])
	}
	return nil
}

// cliFakeSocksConn handles one socks5 client: greeting (no auth), then a
// refusal for every CONNECT (dead outbound).
func cliFakeSocksConn(conn net.Conn) error {
	defer func() { _ = conn.Close() }()
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil {
		return err
	}
	if head[0] != 0x05 {
		return fmt.Errorf("bad greeting version %#x", head[0])
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return err
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil {
		return err
	}
	if req[1] != 0x01 { // only CONNECT is expected; skip addr for others
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return nil
	}
	// Drain the CONNECT address per ATYP, then refuse (reply 0x05).
	switch req[3] {
	case 0x01:
		if _, err := io.ReadFull(conn, make([]byte, 6)); err != nil {
			return err
		}
	case 0x04:
		if _, err := io.ReadFull(conn, make([]byte, 18)); err != nil {
			return err
		}
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			return err
		}
		if _, err := io.ReadFull(conn, make([]byte, int(l[0])+2)); err != nil {
			return err
		}
	}
	_, err := conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	return err
}

// cliFakeBinary puts the test process into fake-core mode (inherited by
// every re-exec child) and returns the binary path to configure as the
// core binary.
func cliFakeBinary(t *testing.T) string {
	t.Helper()
	t.Setenv(cliFakeModeEnv, cliFakeModeServe)
	return os.Args[0]
}

// cliFakeBinaryAll puts the test process into multi-inbound fake-core mode so
// every inbound port of a temp probe batch is really bound (a bind collision
// exits 1, just like real xray).
func cliFakeBinaryAll(t *testing.T) string {
	t.Helper()
	t.Setenv(cliFakeModeEnv, cliFakeModeServeAll)
	return os.Args[0]
}

// Core test port allocation — every package's fixed TEST ports are mutually
// disjoint: production temp instances churn 18xxx (the live watch daemon's
// band), THIS package allocates 21800-21999 (21800 + 2n), internal/core's
// fake cores own 22900-22999 (download/AutoUpdate fixtures 22900-2292x,
// manager fake cores 22940-22980), the checker suite owns 28500-28799, the
// probe boot smoke owns 29500-29799 (split from the checker band: two
// concurrent test binaries must not share a boot band — the smoke's real
// xray bind answered a checker death-test's readiness dial), and kernel
// ephemerals sit above that.
//
// Flake-protocol refinement (T6 fix round; T7 fix round 1 completed the
// separation): internal/core's fixed test ports ORIGINALLY sat inside this
// band (the nine AutoUpdate ports at 21900-21914, and — found by the T7
// review — the manager fake cores at 21810-21896), so `go test`'s parallel
// package execution let long-lived fake cores collide with
// concurrently-running cli fixtures drawn by this allocator. All core-suite
// ports now live in the disjoint 22900-22999 band; the earlier flake
// attributions for cli-package port failures to intra-cli cross-process
// contention (instance.go freeInstancePort) are valid ONLY for failures
// where the failing port user was inside the parallel band itself — which,
// with the allocation above, no other package's fixed ports are.
var cliCoreTestPortSeq atomic.Int32

func nextCoreTestPort() int {
	return 21800 + int(cliCoreTestPortSeq.Add(1))*2
}

// syncBuffer is a mutex-guarded log sink: the manager's spawn/reaper
// goroutines (child stdio forwarding) write concurrently with the test's
// assertions.
type syncBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// ownFixture is the own-activation scenario: a temp data dir, the fake core
// binary as [core].xray_bin, a POISONED legacy [activate].xray_bin (proving
// every gate/fleet resolves CoreXrayBin — the S1 single-knob contract), and
// the test-band ports. The out sink is the mutex-guarded buffer: the T5
// transient-spawn tests drop a manager whose child keeps streaming stdio
// into it after the stage returned.
type ownFixture struct {
	cfg *config.Config
	p   paths
	log *syncBuffer
	out *syncBuffer
	cmd *cobra.Command
}

func newOwnFixture(t *testing.T) *ownFixture {
	t.Helper()
	dir := t.TempDir()
	port := nextCoreTestPort()
	cfg := &config.Config{
		DataDir: dir,
		// Backups land in the FIXED <data>/backups (S4: the backup-dir knob
		// is retired — the C1/D8 rollback glob reads exactly this dir).
		Core: config.CoreConfig{
			// AutoUpdate: true mirrors the LOADED-config default (Load
			// pre-seeds it before decode); a hand-built zero value would
			// read as the explicit-off master switch.
			AutoUpdate: true,
			XrayBin:    cliFakeBinary(t),
			SocksPort:  port,
			HTTPPort:   port + 1,
			Loglevel:   "warning",
		},
	}
	log := &syncBuffer{}
	out := &syncBuffer{}
	cmd := &cobra.Command{}
	cmd.SetOut(out)
	return &ownFixture{cfg: cfg, p: newPaths(cfg), log: log, out: out, cmd: cmd}
}

// ownLiveBytes writes one generation of the live core config (the fake
// binds the first inbound port = the fixture's socks port).
func ownLiveBytes(port int, gen string) []byte {
	return []byte(fmt.Sprintf(
		`{"marker":%q,"inbounds":[{"tag":"in","listen":"127.0.0.1","port":%d,"protocol":"socks"}]}`,
		gen, port))
}

// writeOwnLive writes the live.json generation to disk.
func (f *ownFixture) writeOwnLive(t *testing.T, gen string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(ownLivePath(f.p)), 0o750))
	require.NoError(t, os.WriteFile(ownLivePath(f.p), ownLiveBytes(f.cfg.Core.SocksPort, gen), 0o600))
}

// writeOwnCandidate writes one generation of the activation candidate (the
// artifact the render leg produces for a non-empty selection).
func (f *ownFixture) writeOwnCandidate(t *testing.T, gen string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(ownCandidatePath(f.p)), 0o750))
	require.NoError(t, os.WriteFile(ownCandidatePath(f.p), ownLiveBytes(f.cfg.Core.SocksPort, gen), 0o600))
}

// ownManager creates the manager over the fixture's data dir with the
// shared log sink (the daemon-style long-lived holder the wave wiring
// injects; a one-shot stage would create its own transient one).
func (f *ownFixture) ownManager(t *testing.T) *core.Manager {
	t.Helper()
	mgr, err := core.NewManager(f.cfg.Core, f.p.dataDir, f.log)
	require.NoError(t, err)
	return mgr
}

// coreServing polls whether something accepts on the fixture's socks port.
func coreServing(port int) bool {
	conn, err := (&net.Dialer{Timeout: 200 * time.Millisecond}).
		Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// fakeCtl records systemctl invocations — the CLI-level seam twin of the
// install package's fake executor. Tests never execute systemd.
type fakeCtl struct {
	calls [][]string
}

func (f *fakeCtl) Systemctl(args ...string) error {
	f.calls = append(f.calls, args)
	return nil
}

func writeWaveConfig(t *testing.T, dir string, refresh, speedtest time.Duration) string {
	t.Helper()
	// Hermetic session probe (install/uninstall check for a user session).
	run := filepath.Join(dir, "run")
	require.NoError(t, os.MkdirAll(filepath.Join(run, "systemd"), 0o755))
	t.Setenv("XDG_RUNTIME_DIR", run)
	cfgPath := filepath.Join(dir, "config.toml")
	refreshSpan := (config.Duration{Duration: refresh}).String()
	speedSpan := (config.Duration{Duration: speedtest}).String()
	body := fmt.Sprintf(`
data_dir = %q

[maintain]
refresh_interval = %q
speedtest_interval = %q
`, filepath.Join(dir, "data"), refreshSpan, speedSpan)
	require.NoError(t, os.WriteFile(cfgPath, []byte(body), 0o600))
	return cfgPath
}

// mustLoad loads a config or fails the test — the suites' shared loader.
func mustLoad(t *testing.T, path string) *config.Config {
	t.Helper()
	cfg, err := config.Load(path)
	require.NoError(t, err)
	return cfg
}

// stubInstallBootstrap no-ops the D4 install core bootstrap (the
// ensureCoreBinary seam) for the duration of one test, restoring the real
// wiring through t.Cleanup. Every install-driving test in this package
// MUST stub it (install_linux's stubCoreBootstrap is the counting variant
// of the same seam): the bootstrap with an empty [core].xray_bin resolves
// the REAL user-local spot and, when neither it nor a system xray exists
// (a fresh CI runner), downloads the release from the REAL GitHub API and
// installs it there with no cleanup — the stray orphan CI 44418066006
// carried (the install_launchd tests fire the same darwin-branch bootstrap
// on every OS via the faked darwinHost seam). The download machinery's own
// coverage lives in internal/core with seam-injected fixture servers; the
// CLI-level tests pin orchestration, not downloads.
func stubInstallBootstrap(t *testing.T) {
	t.Helper()
	orig := ensureCoreBinary
	ensureCoreBinary = func(context.Context, config.CoreConfig, string, io.Writer) error { return nil }
	t.Cleanup(func() { ensureCoreBinary = orig })
}

// newTestRoot builds a fresh root command (each call gets its own flag
// state).
func newTestRoot() *cobra.Command { return New() }
