//go:build unix

package core

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"assay/internal/config"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func overrideWarmupPoll(t *testing.T, poll time.Duration) {
	t.Helper()
	orig := healthWarmupPollEvery
	healthWarmupPollEvery = poll
	t.Cleanup(func() { healthWarmupPollEvery = orig })
}

func overrideHealthAttempt(t *testing.T, fn func(*Manager, context.Context) error) {
	t.Helper()
	orig := healthAttemptFn
	healthAttemptFn = fn
	t.Cleanup(func() { healthAttemptFn = orig })
}

func writeWarmupLiveFixture(t *testing.T, dataDir string, port, warmupEOFs, exitAfter int, comment string) {
	t.Helper()
	p := filepath.Join(dataDir, "rendered", "live.json")
	require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o750))
	body := fmt.Sprintf(
		`{"comment":%q,"fake_warmup_eof_count":%d,"fake_exit_after_count":%d,"inbounds":[{"tag":"socks-in","listen":"127.0.0.1","port":%d,"protocol":"socks"}]}`,
		comment, warmupEOFs, exitAfter, port,
	)
	require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
}

func TestWaitHealthyWarmsUpWithinWindow(t *testing.T) {
	overrideWarmupPoll(t, 15*time.Millisecond)
	dataDir := t.TempDir()
	const port = 22990
	// First 3 CONNECTs return SOCKS5 0x00 + immediate EOF (reproducing xray's
	// block blackhole during observatory warm-up); the 4th succeeds.
	writeWarmupLiveFixture(t, dataDir, port, 3, 0, "warmup-ok")

	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer site.Close()

	log := &syncBuffer{}
	m := newTestManager(t, config.CoreConfig{SocksPort: port, RollbackStrikes: 3}, dataDir, log)
	m.healthURL = site.URL
	require.NoError(t, m.EnsureRunning(context.Background()))

	err := m.WaitHealthy(context.Background(), 2*time.Second)
	require.NoError(t, err, "a core that warms up inside the window must count as healthy")
	assert.False(t, m.RecordHealth(err), "healthy warm-up must not roll back")

	h, herr := ReadHealthState(dataDir)
	require.NoError(t, herr)
	require.NotNil(t, h)
	assert.Equal(t, 0, h.Strikes, "no strike may be recorded after a healthy warm-up")
	assert.True(t, h.LastHealthy)

	// Bounded logging (S7): one line when wait starts, one when it ends.
	logs := log.String()
	assert.Equal(t, 1, strings.Count(logs, "core: health warm-up waiting"), "exactly one wait-start line")
	assert.Equal(t, 1, strings.Count(logs, "core: health warm-up passed"), "exactly one wait-end line")
}

func TestWaitHealthyNeverHealthyRecordsOneStrikeAndKRollsBack(t *testing.T) {
	overrideWarmupPoll(t, 15*time.Millisecond)
	dataDir := t.TempDir()
	const port = 22992
	writeWarmupLiveFixture(t, dataDir, port, 0, 0, fakeBlackholeMarker)
	bakPath := writeBackupFixture(t, dataDir, port, "20261202-120000", "healthy-backup")

	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer site.Close()

	log := &syncBuffer{}
	m := newTestManager(t, config.CoreConfig{SocksPort: port, RollbackStrikes: 3}, dataDir, log)
	m.healthURL = site.URL
	require.NoError(t, m.EnsureRunning(context.Background()))

	// The window length is not under test: allow a slow loopback dial and
	// SOCKS handshake under -race; the blackholed outbound fails fast on EOF.
	for strike := 1; strike <= 3; strike++ {
		err := m.WaitHealthy(context.Background(), time.Second)
		require.Error(t, err, "strike %d: blackholed catch-all must still fail after window", strike)
		// Closing a socket with unread request bytes can surface as FIN
		// ("unexpected EOF") or RST ("connection reset by peer") depending on
		// kernel timing. A final socket deadline must not replace the leg-2 error.
		assert.Contains(t, err.Error(), "outbound fetch: no HTTP response")
		rolled := m.RecordHealth(err)
		if strike < 3 {
			assert.False(t, rolled, "strike %d must not roll back before K=3", strike)
			h, herr := ReadHealthState(dataDir)
			require.NoError(t, herr)
			assert.Equal(t, strike, h.Strikes, "each exhausted window must count as exactly one strike")
		} else {
			require.True(t, rolled, "strike 3 must trigger rollback exactly once")
		}
	}

	// Backup restored, core restarted on healthy backup, strike counter reset.
	restored, err := os.ReadFile(filepath.Join(dataDir, "rendered", "live.json"))
	require.NoError(t, err)
	backup, err := os.ReadFile(bakPath)
	require.NoError(t, err)
	assert.Equal(t, string(backup), string(restored))
	require.NoError(t, m.Healthy(context.Background()), "restored backup must serve healthy")

	h, herr := ReadHealthState(dataDir)
	require.NoError(t, herr)
	assert.Equal(t, 0, h.Strikes, "strike counter must reset after rollback")

	logs := log.String()
	assert.Equal(t, 3, strings.Count(logs, "core: health warm-up waiting"), "one wait-start line per failed activation")
	assert.Equal(t, 3, strings.Count(logs, "core: health warm-up exhausted"), "one wait-end line per failed activation")
	assert.Equal(t, 1, strings.Count(logs, "core: ROLLBACK"), "rollback must happen exactly once")
}

// TestWaitHealthyRetainsSubstantiveFailureAcrossProbeDeadline pins the
// poll-site retention contract through the real WaitHealthy -> pollWarmup ->
// attemptHealth path with a deterministic probe seam: attempt 1 fails with
// the substantive leg-2 error, every retry fails with the socket-deadline
// artifact Healthy produces when the kernel fires the conn deadline before
// the attempt context flips (os.ErrDeadlineExceeded with no
// context.DeadlineExceeded attached). The returned and recorded error must
// stay the substantive first failure. This test must stay non-parallel: it
// overrides the package-global healthAttemptFn seam.
func TestWaitHealthyRetainsSubstantiveFailureAcrossProbeDeadline(t *testing.T) {
	overrideWarmupPoll(t, 15*time.Millisecond)
	dataDir := t.TempDir()

	substantive := fmt.Errorf("core: health leg 2 — outbound fetch: no HTTP response: %w", io.EOF)
	artifact := fmt.Errorf("core: health leg 2 — outbound fetch: no HTTP response: %w", os.ErrDeadlineExceeded)

	attempts := 0
	overrideHealthAttempt(t, func(*Manager, context.Context) error {
		attempts++
		if attempts == 1 {
			return substantive
		}
		return artifact
	})

	log := &syncBuffer{}
	m := newTestManager(t, config.CoreConfig{SocksPort: 22926, RollbackStrikes: 3}, dataDir, log)

	err := m.WaitHealthy(context.Background(), 300*time.Millisecond)

	require.Error(t, err)
	assert.GreaterOrEqual(t, attempts, 2, "the deadline artifact must be offered at least once")
	require.ErrorIs(t, err, io.EOF, "the returned error must stay the first substantive failure")
	require.NotErrorIs(t, err, os.ErrDeadlineExceeded,
		"a later socket-deadline artifact must not replace the substantive failure")
	assert.False(t, isDeadlineArtifact(err), "the retained error is not a deadline artifact")

	assert.False(t, m.RecordHealth(err), "the first strike must not roll back")
	h, herr := ReadHealthState(dataDir)
	require.NoError(t, herr)
	require.NotNil(t, h)
	assert.Equal(t, 1, h.Strikes, "the exhausted window must count as exactly one strike")
	assert.Equal(t, err.Error(), h.LastError, "the strike must record the retained error")

	logs := log.String()
	assert.Equal(t, 1, strings.Count(logs, "core: health warm-up waiting"))
	assert.Equal(t, 1, strings.Count(logs, "core: health warm-up exhausted"))
}

func TestWaitHealthyCanceledPromptlyByContext(t *testing.T) {
	// Keep the inter-poll sleep far above the promptness bound (5s vs <500ms)
	// so removing `case <-ctx.Done():` in waitWarmupTick deterministically fails.
	overrideWarmupPoll(t, 5*time.Second)
	dataDir := t.TempDir()
	const port = 22994
	writeWarmupLiveFixture(t, dataDir, port, 0, 0, fakeBlackholeMarker)

	log := &syncBuffer{}
	m := newTestManager(t, config.CoreConfig{SocksPort: port, RollbackStrikes: 3}, dataDir, log)
	require.NoError(t, m.EnsureRunning(context.Background()))

	ctx, cancel := context.WithCancel(context.Background())
	canceledAt := make(chan time.Time, 1)
	go func() {
		// Wait until attempt 1 has failed and WaitHealthy has entered the 5s
		// inter-poll sleep before canceling ctx.
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if strings.Contains(log.String(), "core: health warm-up waiting") {
				canceledAt <- time.Now()
				cancel()
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		canceledAt <- time.Now()
		cancel()
	}()

	err := m.WaitHealthy(ctx, 30*time.Second)
	afterCancel := time.Since(<-canceledAt)

	require.ErrorIs(t, err, context.Canceled)
	assert.Less(t, afterCancel, 500*time.Millisecond,
		"stop cancellation must wake waitWarmupTick promptly instead of waiting out the 5s poll sleep")

	logs := log.String()
	assert.Equal(t, 1, strings.Count(logs, "core: health warm-up waiting"))
	assert.Equal(t, 1, strings.Count(logs, "core: health warm-up interrupted"))
}

func TestWaitHealthyExitsFastWhenBrokenCoreDies(t *testing.T) {
	t.Run("exits during attempt 1 and rolls back at K=3", func(t *testing.T) {
		overrideWarmupPoll(t, 200*time.Millisecond)
		dataDir := t.TempDir()
		const port = 22996
		// Binds SOCKS5 (passes awaitBoot), serves 1 EOF, then exits immediately.
		writeWarmupLiveFixture(t, dataDir, port, 0, 1, "exits-at-once")
		bakPath := writeBackupFixture(t, dataDir, port, "20261202-120100", "healthy-backup-after-crash")

		site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
		defer site.Close()

		log := &syncBuffer{}
		m := newTestManager(t, config.CoreConfig{SocksPort: port, RollbackStrikes: 3}, dataDir, log)
		m.healthURL = site.URL

		for strike := 1; strike <= 3; strike++ {
			require.NoError(t, m.Restart(context.Background()))
			start := time.Now()
			err := m.WaitHealthy(context.Background(), 30*time.Second)
			elapsed := time.Since(start)

			require.Error(t, err, "strike %d: a core that exits during warm-up must fail the check", strike)
			assert.Less(t, elapsed, time.Second, "strike %d: a dead child must abort warm-up immediately", strike)

			rolled := m.RecordHealth(err)
			if strike < 3 {
				assert.False(t, rolled, "strike %d must not roll back before K=3", strike)
				h, herr := ReadHealthState(dataDir)
				require.NoError(t, herr)
				assert.Equal(t, strike, h.Strikes, "broken core exit must record exactly one strike")
			} else {
				require.True(t, rolled, "strike 3 of a crashing core must trigger D8 rollback")
			}
		}

		restored, err := os.ReadFile(filepath.Join(dataDir, "rendered", "live.json"))
		require.NoError(t, err)
		backup, err := os.ReadFile(bakPath)
		require.NoError(t, err)
		assert.Equal(t, string(backup), string(restored), "rollback must restore the healthy backup")
		require.NoError(t, m.Healthy(context.Background()), "restored backup must serve healthy after rollback")

		h, herr := ReadHealthState(dataDir)
		require.NoError(t, herr)
		assert.Equal(t, 0, h.Strikes, "strike counter must reset after rollback")
	})

	t.Run("dies during inter-poll sleep wakes waitWarmupTick promptly", func(t *testing.T) {
		// Pin `case <-childDone:` inside waitWarmupTick: the child survives
		// attempt 1 so WaitHealthy enters the 5s inter-poll sleep, then the
		// child dies; WaitHealthy must abort well below the 5s sleep.
		overrideWarmupPoll(t, 5*time.Second)
		dataDir := t.TempDir()
		const port = 22922
		writeWarmupLiveFixture(t, dataDir, port, 0, 0, fakeBlackholeMarker)

		log := &syncBuffer{}
		m := newTestManager(t, config.CoreConfig{SocksPort: port, RollbackStrikes: 3}, dataDir, log)
		require.NoError(t, m.EnsureRunning(context.Background()))

		m.mu.Lock()
		proc := m.cmd.Process
		m.mu.Unlock()
		require.NotNil(t, proc)

		killedAt := make(chan time.Time, 1)
		go func() {
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				if strings.Contains(log.String(), "core: health warm-up waiting") {
					killedAt <- time.Now()
					_ = proc.Kill()
					return
				}
				time.Sleep(5 * time.Millisecond)
			}
			killedAt <- time.Now()
			_ = proc.Kill()
		}()

		err := m.WaitHealthy(context.Background(), 30*time.Second)
		afterKill := time.Since(<-killedAt)

		require.Error(t, err, "child exit during inter-poll sleep must fail the check")
		assert.Less(t, afterKill, time.Second,
			"child exit must wake waitWarmupTick promptly instead of waiting out the 5s poll sleep")
		assert.Equal(t, 1, strings.Count(log.String(), "core: health warm-up waiting"))
		assert.Equal(t, 1, strings.Count(log.String(), "core: health warm-up aborted"))

		assert.False(t, m.RecordHealth(err))
		h, herr := ReadHealthState(dataDir)
		require.NoError(t, herr)
		require.NotNil(t, h)
		assert.Equal(t, 1, h.Strikes, "aborted warm-up on child death must record one strike")
	})
}

func TestWaitHealthyZeroWindowAndAlreadyHealthyLogNoWait(t *testing.T) {
	overrideWarmupPoll(t, 15*time.Millisecond)

	t.Run("zero window is single-shot", func(t *testing.T) {
		dataDir := t.TempDir()
		const port = 22998
		writeWarmupLiveFixture(t, dataDir, port, 0, 0, fakeBlackholeMarker)

		log := &syncBuffer{}
		m := newTestManager(t, config.CoreConfig{SocksPort: port, RollbackStrikes: 3}, dataDir, log)
		require.NoError(t, m.EnsureRunning(context.Background()))

		err := m.WaitHealthy(context.Background(), 0)
		require.Error(t, err)
		assert.NotContains(t, log.String(), "core: health warm-up")
	})

	t.Run("already healthy returns immediately with no wait log", func(t *testing.T) {
		dataDir := t.TempDir()
		const port = 22920
		writeWarmupLiveFixture(t, dataDir, port, 0, 0, "immediately-healthy")

		site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
		defer site.Close()

		log := &syncBuffer{}
		m := newTestManager(t, config.CoreConfig{SocksPort: port, RollbackStrikes: 3}, dataDir, log)
		m.healthURL = site.URL
		require.NoError(t, m.EnsureRunning(context.Background()))

		err := m.WaitHealthy(context.Background(), 10*time.Second)
		require.NoError(t, err)
		assert.NotContains(t, log.String(), "core: health warm-up")
	})
}

// TestHealthyAndWaitHealthyCanceledMidStall pins that canceling ctx interrupts
// an in-flight leg-2 probe (after DialContext succeeded) well below
// healthTimeout (10s) and surfaces context.Canceled so stop interruption
// records zero D8 strikes.
func TestHealthyAndWaitHealthyCanceledMidStall(t *testing.T) {
	waitForStallAndCancel := func(log *syncBuffer, wantCount int, cancel context.CancelFunc) <-chan time.Time {
		canceledAt := make(chan time.Time, 1)
		go func() {
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				if strings.Count(log.String(), fakeStallEnteredLine) >= wantCount {
					canceledAt <- time.Now()
					cancel()
					return
				}
				time.Sleep(5 * time.Millisecond)
			}
			canceledAt <- time.Now()
			cancel()
		}()
		return canceledAt
	}

	dataDir := t.TempDir()
	const port = 22924
	writeWarmupLiveFixture(t, dataDir, port, 0, 0, fakeStallMarker)

	log := &syncBuffer{}
	m := newTestManager(t, config.CoreConfig{SocksPort: port, RollbackStrikes: 3}, dataDir, log)
	require.NoError(t, m.EnsureRunning(context.Background()))

	t.Run("Healthy interrupts stalled leg 2 promptly", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		canceledAt := waitForStallAndCancel(log, 1, cancel)

		err := m.Healthy(ctx)
		afterCancel := time.Since(<-canceledAt)

		require.ErrorIs(t, err, context.Canceled)
		assert.Less(t, afterCancel, time.Second,
			"Healthy must abort a stalled leg-2 probe immediately on ctx cancel instead of waiting healthTimeout (10s)")
	})

	t.Run("WaitHealthy interrupts stalled attempt 1 promptly with no strike", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		canceledAt := waitForStallAndCancel(log, 2, cancel)

		err := m.WaitHealthy(ctx, 30*time.Second)
		afterCancel := time.Since(<-canceledAt)

		require.ErrorIs(t, err, context.Canceled)
		assert.Less(t, afterCancel, time.Second,
			"WaitHealthy must abort an in-flight stalled probe immediately on ctx cancel")

		h, herr := ReadHealthState(dataDir)
		require.NoError(t, herr)
		require.NotNil(t, h)
		assert.Equal(t, 0, h.Strikes, "stop interruption must leave zero D8 strikes recorded")
	})
}
