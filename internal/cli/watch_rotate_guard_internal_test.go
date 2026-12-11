package cli

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"assay/internal/config"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestWatchRejectsEnabledBeforeWiring pins the Task 2 pre-wiring guard: an
// enabled [rotate] section must abort watch startup loudly, naming
// rotate.enabled, until the supervisor lands in task 12. The guard is the
// first statement of runWatch, so no dependency is touched; this file is
// removed together with the guard.
func TestWatchRejectsEnabledBeforeWiring(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	body := "data_dir = \"d\"\n\n[rotate]\nenabled = true\nhttp_port = 18080\n"
	require.NoError(t, os.WriteFile(path, []byte(body), 0o644))
	cfg, err := config.Load(path)
	require.NoError(t, err)

	err = runWatch(io.Discard, cfg, watchDeps{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "rotate.enabled")
}
