package stream

import (
	"errors"
	"os"
	"path/filepath"

	"assay/internal/store"
)

// unpersistedMarkerName is the crash-safe marker a streaming cycle leaves
// when it changed the running core without persisting live.json. It is
// derived from LivePath (no new config key) and lives beside live.json in
// the rendered dir, so the activation stage can find it from the same path
// the wave already uses.
const unpersistedMarkerName = "streaming-core-unpersisted"

// UnpersistedMarkerPath returns the marker path for a session's LivePath.
func UnpersistedMarkerPath(livePath string) string {
	return filepath.Join(filepath.Dir(livePath), unpersistedMarkerName)
}

// CoreUnpersisted reports whether a previous streaming cycle changed the
// running core without persisting the authoritative files.
func CoreUnpersisted(livePath string) bool {
	_, err := os.Stat(UnpersistedMarkerPath(livePath))
	return err == nil
}

// ClearUnpersistedMarker removes the marker after a successful reconcile.
// A missing marker is not an error. The caller owns the loud line.
func ClearUnpersistedMarker(livePath string) error {
	err := os.Remove(UnpersistedMarkerPath(livePath))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// markCoreUnpersisted writes the marker before the first mutating core verb,
// so a crash or a persistence failure mid-cycle leaves the next activation
// reconciling the core instead of trusting a byte-equal live.json. The write
// is the store's atomic temp+fsync+rename write.
func markCoreUnpersisted(livePath string) error {
	return store.WriteFileAtomic(UnpersistedMarkerPath(livePath), func(f *os.File) error {
		_, err := f.WriteString("streaming changed the running core; live.json is not authoritative\n")
		return err
	})
}
