package rotate

import "path/filepath"

// StateDir returns the rotation state directory under the assay data dir.
func StateDir(dataDir string) string { return filepath.Join(dataDir, "rotate") }

// SlotSecretFile returns the fixed slot-secret path.
func SlotSecretFile(dataDir string) string { return filepath.Join(StateDir(dataDir), "slot-secret") }

// ControlSocketPath returns the fixed control socket path.
func ControlSocketPath(dataDir string) string {
	return filepath.Join(StateDir(dataDir), "control.sock")
}

// ControlTokenPath returns the fixed control token path.
func ControlTokenPath(dataDir string) string {
	return filepath.Join(StateDir(dataDir), "control.token")
}
