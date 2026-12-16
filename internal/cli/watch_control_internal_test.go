package cli

import (
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"assay/internal/config"
	"assay/internal/plugins"
	"assay/internal/probe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type noRefusalGuard struct{}

func (noRefusalGuard) ControlRefusal(time.Time) (probe.ControlRefusal, bool) {
	return probe.ControlRefusal{}, false
}

// TestRunWatchStartsAndStopsControlSampler pins the daemon lifecycle wiring:
// the control sampler starts with the daemon (before the READY handshake) and
// its stop runs on graceful shutdown.
func TestRunWatchStartsAndStopsControlSampler(t *testing.T) {
	dir := t.TempDir()
	sigs := make(chan os.Signal, 1)
	watchdogStarted := make(chan struct{})
	sdStarted := make(chan struct{})
	controlStarted := make(chan struct{})
	controlStopped := make(chan struct{})
	var stopOnce sync.Once
	var (
		eventsMu sync.Mutex
		events   []string
	)
	record := func(e string) {
		eventsMu.Lock()
		defer eventsMu.Unlock()
		events = append(events, e)
	}
	dep := watchDeps{
		startWatchdog: func(string, io.Writer) (*plugins.Registry, io.Closer, error) {
			close(watchdogStarted)
			return plugins.NewRegistry(), fakeCloser{}, nil
		},
		signals: sigs,
		now:     time.Now,
		after: func(time.Duration) (<-chan time.Time, func()) {
			return make(chan time.Time), func() {}
		},
		sdNotify: func(io.Writer) func() {
			record("ready")
			close(sdStarted)
			return func() {}
		},
		startControl: func(*config.Config, io.Writer) (probe.ControlDialGuard, func()) {
			record("control-start")
			close(controlStarted)
			return noRefusalGuard{}, func() {
				record("control-stop")
				stopOnce.Do(func() { close(controlStopped) })
			}
		},
	}
	out := &syncWriter{}
	corePort := nextCoreTestPort()
	cfg := &config.Config{
		DataDir: dir,
		Plugins: config.PluginsConfig{Dir: filepath.Join(dir, "plugins")},
		Core: config.CoreConfig{
			XrayBin:   cliFakeBinary(t),
			SocksPort: corePort,
			HTTPPort:  corePort + 1,
			Loglevel:  "warning",
		},
	}
	done := make(chan error, 1)
	go func() { done <- runWatch(out, cfg, dep) }()
	<-watchdogStarted
	select {
	case <-controlStarted:
	case <-time.After(15 * time.Second):
		t.Fatalf("control sampler never started: %s", out.String())
	}
	select {
	case <-sdStarted:
	case <-time.After(15 * time.Second):
		t.Fatalf("daemon never reached READY: %s", out.String())
	}
	sigs <- os.Interrupt
	select {
	case err := <-done:
		require.NoError(t, err, "graceful shutdown exits nil")
	case <-time.After(2 * time.Second):
		t.Fatal("daemon did not shut down on signal")
	}
	select {
	case <-controlStopped:
	default:
		t.Fatal("graceful shutdown must stop the control sampler")
	}
	eventsMu.Lock()
	gotEvents := append([]string(nil), events...)
	eventsMu.Unlock()
	require.Equal(t, []string{"control-start", "ready", "control-stop"}, gotEvents,
		"sampler starts with the daemon before READY and stops last on graceful shutdown")
}

// TestStartControlSamplerDisabledReturnsNilGuard pins the disable path: an
// explicitly empty tcp_control list yields a nil guard (guard disabled) and
// an inert stop that is safe to call repeatedly.
func TestStartControlSamplerDisabledReturnsNilGuard(t *testing.T) {
	cfg := &config.Config{Probe: config.ProbeConfig{TCPControl: []string{}}}
	guard, stop := startControlSamplerForWatch(cfg, io.Discard)
	assert.Nil(t, guard, "tcp_control = [] disables the control guard")
	require.NotNil(t, stop)
	stop()
	stop()
}

// TestDefaultWatchDepsWireStartControl pins that the production watch deps
// carry the sampler starter.
func TestDefaultWatchDepsWireStartControl(t *testing.T) {
	deps := defaultWatchDeps()
	assert.NotNil(t, deps.startControl, "production watch deps wire the control sampler")
	assert.NotNil(t, newServiceWatchDeps(make(chan struct{}), make(chan struct{})).startControl)
}
