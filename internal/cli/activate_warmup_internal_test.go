package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"assay/internal/config"
	"assay/internal/model"
	"assay/internal/render"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func renderPoolFixture(t *testing.T, nodeCount int, observatoryInterval string) []byte {
	t.Helper()
	sel := &model.Selection{}
	byKey := make(map[string]*model.Node, nodeCount)
	for i := range nodeCount {
		cc := fmt.Sprintf("c%02d", i%40)
		city := fmt.Sprintf("City%d", i%17)
		n := model.NewNode("s", "vless", fmt.Sprintf("u-%d", i), fmt.Sprintf("n%d.example.com", i), 443,
			map[string]string{
				"type":     "xhttp",
				"security": "reality",
				"sni":      "donor.example",
				"pbk":      "Q0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0M",
				"sid":      "b1",
				"host":     "cdn.example",
				"path":     "/p",
				"mode":     "packet-up",
			})
		byKey[n.Key] = n
		sel.Nodes = append(sel.Nodes, model.SelectedNode{
			Tag: model.PoolTag(cc, i/40+1), Key: n.Key, Country: cc, City: city,
		})
	}
	coreCfg := config.CoreConfig{SocksPort: 10810, HTTPPort: 10811, APIPort: 15491}
	raw, _, err := render.RenderOwnConfig(sel, coreCfg, nil, byKey, nil, render.Config{
		ObservatoryInterval: observatoryInterval,
	})
	require.NoError(t, err)
	return raw
}

func TestPostActivateWarmupWindowFollowsRenderedObservatory(t *testing.T) {
	t.Parallel()

	t.Run("explicit observatory_interval", func(t *testing.T) {
		t.Parallel()
		raw := renderPoolFixture(t, 10, "45s")
		assert.Equal(t, 65*time.Second, postActivateWarmupWindow(raw),
			"45s probeInterval + 2*5s probe rounds + 10s healthTimeout = 65s")
	})

	t.Run("adaptive 140-node pool uses 60s floor", func(t *testing.T) {
		t.Parallel()
		raw := renderPoolFixture(t, 140, "")
		assert.Equal(t, 80*time.Second, postActivateWarmupWindow(raw),
			"adaptive 60s + 2*5s + 10s = 80s for 140-node wave")
	})

	t.Run("adaptive 680-node pool scales with pool size", func(t *testing.T) {
		t.Parallel()
		raw := renderPoolFixture(t, 680, "")
		assert.Equal(t, 156*time.Second, postActivateWarmupWindow(raw),
			"adaptive ceil(680*200ms)=136s + 2*5s + 10s = 156s for 680-node wave")
	})

	t.Run("absurd explicit 1h interval is capped at 5m", func(t *testing.T) {
		t.Parallel()
		raw := renderPoolFixture(t, 10, "1h")
		assert.Equal(t, 5*time.Minute, postActivateWarmupWindow(raw),
			"explicit 1h must be capped at 5m so warm-up stays far below darwin 1h selfwatchdog")
	})

	t.Run("no observatory block produces zero window", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, time.Duration(0), postActivateWarmupWindow([]byte(`{"inbounds":[{"port":10810}]}`)))
	})
}

type fakePostActivateChecker struct {
	waitFn       func(ctx context.Context, window time.Duration) error
	lastWindow   time.Duration
	recordCalls  int
	lastRecorded error
	strikes      int
	strikeK      int
	rollbacks    int
}

func (f *fakePostActivateChecker) WaitHealthy(ctx context.Context, window time.Duration) error {
	f.lastWindow = window
	if f.waitFn != nil {
		return f.waitFn(ctx, window)
	}
	return nil
}

func (f *fakePostActivateChecker) RecordHealth(err error) bool {
	f.recordCalls++
	f.lastRecorded = err
	if err == nil {
		f.strikes = 0
		return false
	}
	f.strikes++
	if f.strikeK > 0 && f.strikes >= f.strikeK {
		f.strikes = 0
		f.rollbacks++
		return true
	}
	return false
}

func TestRunPostActivateHealthWarmedUpRecordsHealthyNoStrike(t *testing.T) {
	t.Parallel()

	cand := renderPoolFixture(t, 680, "")
	checker := &fakePostActivateChecker{
		strikeK: 3,
		waitFn: func(_ context.Context, _ time.Duration) error {
			return nil
		},
	}
	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)

	runPostActivateHealth(cmd, &out, checker, cand, nil)

	assert.Equal(t, 156*time.Second, checker.lastWindow)
	assert.Equal(t, 1, checker.recordCalls)
	require.NoError(t, checker.lastRecorded)
	assert.Equal(t, 0, checker.strikes)
	assert.Equal(t, 0, checker.rollbacks)
	assert.NotContains(t, out.String(), "FAILED")
	assert.NotContains(t, out.String(), "ROLLED BACK")
}

// TestRunPostActivateHealthPropagatesFailuresAndRollbackVerdict pins the CLI
// wiring and output (observatory window forwarded to WaitHealthy, each failed
// wait forwarded once to RecordHealth, WARNING printed on failure, and the
// rollback verdict chip printed when RecordHealth returns rolled=true).
// End-to-end K-strike rollback against a real Manager and fake core binary is
// pinned in internal/core (TestWaitHealthyNeverHealthyRecordsOneStrikeAndKRollsBack
// and TestWaitHealthyExitsFastWhenBrokenCoreDies).
func TestRunPostActivateHealthPropagatesFailuresAndRollbackVerdict(t *testing.T) {
	t.Parallel()

	cand := renderPoolFixture(t, 140, "")
	eofErr := errors.New("core: health leg 2 — outbound fetch: no HTTP response: unexpected EOF")
	checker := &fakePostActivateChecker{
		strikeK: 3,
		waitFn: func(_ context.Context, _ time.Duration) error {
			return eofErr
		},
	}

	for i := 1; i <= 3; i++ {
		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		runPostActivateHealth(cmd, &out, checker, cand, nil)

		assert.Equal(t, 80*time.Second, checker.lastWindow)
		assert.Equal(t, i, checker.recordCalls)
		assert.Contains(t, out.String(), "WARNING: the post-activation health check FAILED:")
		if i < 3 {
			assert.Equal(t, i, checker.strikes)
			assert.Equal(t, 0, checker.rollbacks)
			assert.NotContains(t, out.String(), "ROLLED BACK")
		} else {
			assert.Equal(t, 0, checker.strikes, "strike counter resets after rollback")
			assert.Equal(t, 1, checker.rollbacks, "rollback triggers exactly once at strike K")
			assert.Contains(t, out.String(), "activation ROLLED BACK")
		}
	}
}

func TestRunPostActivateHealthStopSignalInterruptsPromptlyWithoutStrike(t *testing.T) {
	t.Parallel()

	t.Run("stop closed mid-wait", func(t *testing.T) {
		t.Parallel()
		cand := renderPoolFixture(t, 140, "")
		stop := make(chan struct{})
		checker := &fakePostActivateChecker{
			strikeK: 3,
			waitFn: func(ctx context.Context, _ time.Duration) error {
				<-ctx.Done()
				return ctx.Err()
			},
		}
		go func() {
			time.Sleep(30 * time.Millisecond)
			close(stop)
		}()

		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		start := time.Now()
		runPostActivateHealth(cmd, &out, checker, cand, stop)
		elapsed := time.Since(start)

		assert.Less(t, elapsed, time.Second, "stop signal must interrupt the warm-up wait promptly")
		assert.Equal(t, 0, checker.recordCalls, "stop interruption must not record a D8 strike")
		assert.Equal(t, 0, checker.rollbacks)
		assert.Contains(t, out.String(), "interrupted by stop signal")
		assert.NotContains(t, out.String(), "FAILED")
	})

	t.Run("stop already closed before wait starts", func(t *testing.T) {
		t.Parallel()
		cand := renderPoolFixture(t, 140, "")
		stop := make(chan struct{})
		close(stop)
		checker := &fakePostActivateChecker{
			strikeK: 3,
			waitFn: func(ctx context.Context, _ time.Duration) error {
				require.ErrorIs(t, ctx.Err(), context.Canceled, "ctx must already be canceled synchronously")
				return ctx.Err()
			},
		}

		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		runPostActivateHealth(cmd, &out, checker, cand, stop)

		assert.Equal(t, 0, checker.recordCalls, "already-closed stop must not record a strike")
	})
}
