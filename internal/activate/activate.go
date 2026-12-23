// Package activate implements the activation step: xray run -test gate
// (L10 — a bad config must never reach the live path), date-stamped backup,
// and an atomic replace. The post-replace restart belongs to the caller's
// lifecycle layer (the core manager, since the self-held-core pivot) — this
// package never executes anything but the xray -test child.
package activate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"assay/internal/store"
)

// Input bundles the activation dependencies.
type Input struct {
	RenderedPath string
	TargetPath   string
	XrayBin      string
	AssetDir     string // XRAY_LOCATION_ASSET for -test (geosite/geoip resolution)
	BackupDir    string // when Backup is set, date-stamped copies land here
	Backup       bool
	// TestTimeout bounds the `xray run -test` child ([activate].test_timeout).
	// >0 = context.WithTimeout; 0 = NO deadline (current behavior).
	// The config layer resolves nil → DefaultTestTimeout.
	TestTimeout time.Duration
	// BackupKeep caps backup retention after a successful new backup write
	// ([activate].backup_keep): only the N newest .bak-<ts> files remain.
	// 0 = unlimited. Deletion failures are loud and abort BEFORE the live
	// target is replaced.
	BackupKeep int
	// BackupBase overrides the backup basename. Empty = filepath.Base of the
	// target (the legacy foreign-target naming). The own-core activate
	// stamps config.json.bak-<ts> regardless of the live artifact's name
	// (the C1 cross-task contract: the core manager's D8 rollback restores
	// the newest <data>/backups/config.json.bak-<ts>).
	BackupBase string
	// ProvenanceRenderedPath is the candidate provenance file rendered beside
	// the candidate config. When the provenance pair is set and this file
	// exists, it is promoted to ProvenanceTargetPath after the config replace.
	ProvenanceRenderedPath string
	// ProvenanceTargetPath is the live provenance file describing the live
	// config. It is backed up/restored only as part of activation provenance.
	ProvenanceTargetPath string
	// ProvenanceBackupBase is the basename prefix for provenance backups
	// (e.g. config-selection.json). The backup stamp is shared with the
	// config backup when both are written.
	ProvenanceBackupBase string
}

// Result reports what happened.
type Result struct {
	TestPassed          bool
	Replaced            bool
	BackupPath          string
	ProvenancePersisted bool
}

// TestGate runs ONLY the -test gate (L10): the hot-apply path gates its
// candidate through the same `xray run -test` child without the
// backup/replace half of Run (the 2026-11-13 hot-apply plan T4 extraction).
func TestGate(in Input) error {
	if err := xrayTest(in); err != nil {
		return fmt.Errorf("-test gate failed; live config untouched: %w", err)
	}
	return nil
}

// Run executes -test → (optional) backup → retention → atomic replace.
func Run(in Input) (Result, error) {
	res := Result{}

	// 1. -test gate on the rendered file (never the live one).
	if err := TestGate(in); err != nil {
		return res, err
	}
	res.TestPassed = true

	provenancePairSet := in.ProvenanceRenderedPath != "" && in.ProvenanceTargetPath != "" && in.ProvenanceBackupBase != ""
	stamp := time.Now().UTC().Format("20060102-150405")

	// 2. Date-stamped backup of the CURRENT target.
	if in.Backup {
		base := in.BackupBase
		if base == "" {
			base = filepath.Base(in.TargetPath)
		}
		bp, err := backupTargetWithStamp(in.TargetPath, in.BackupDir, base, stamp)
		if err != nil {
			return res, fmt.Errorf("backup before replace: %w", err)
		}
		res.BackupPath = bp
		if err := store.KeepNewestBackups(in.BackupDir, base, in.BackupKeep); err != nil {
			return res, fmt.Errorf("backup retention (backup_keep=%d): %w", in.BackupKeep, err)
		}

		// Backup live provenance with the same stamp when the target exists.
		// A missing provenance target is normal on first activation / pre-F5
		// upgrades; do not fail the activation.
		if provenancePairSet {
			if _, statErr := os.Stat(in.ProvenanceTargetPath); statErr == nil {
				if _, err := backupTargetWithStamp(in.ProvenanceTargetPath, in.BackupDir, in.ProvenanceBackupBase, stamp); err != nil {
					return res, fmt.Errorf("provenance backup before replace: %w", err)
				}
				if err := store.KeepNewestBackups(in.BackupDir, in.ProvenanceBackupBase, in.BackupKeep); err != nil {
					return res, fmt.Errorf("provenance backup retention (backup_keep=%d): %w", in.BackupKeep, err)
				}
			} else if !os.IsNotExist(statErr) {
				return res, fmt.Errorf("provenance backup before replace: stat %s: %w", in.ProvenanceTargetPath, statErr)
			}
		}
	}

	// 3. Atomic replace: write to a temp file in the target directory, copy
	// the original mode, fsync, rename over the target.
	if err := atomicReplace(in.RenderedPath, in.TargetPath); err != nil {
		return res, fmt.Errorf("atomic replace: %w", err)
	}
	res.Replaced = true

	// Promote candidate provenance after the config was replaced. Config is
	// already live, so promotion failure must not fail activation; the caller
	// logs a warning when provenance was intended but not persisted.
	if provenancePairSet {
		_, err := os.Stat(in.ProvenanceRenderedPath)
		switch {
		case err == nil:
			if err := atomicReplace(in.ProvenanceRenderedPath, in.ProvenanceTargetPath); err != nil {
				return res, nil
			}
			res.ProvenancePersisted = true
		case os.IsNotExist(err):
			// Missing rendered provenance => no promotion and no removal of
			// existing live provenance.
		default:
			return res, nil
		}
	}
	return res, nil
}

func xrayTest(in Input) error {
	ctx := context.Background()
	if in.TestTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, in.TestTimeout)
		defer cancel()
	}
	//nolint:gosec // the binary and config path come from the owner's config.toml — the config file IS the trust root
	cmd := exec.CommandContext(ctx, in.XrayBin, "run", "-test", "-c", in.RenderedPath)
	if in.TestTimeout > 0 {
		// A killed gate binary can leave its stdio pipes held open by
		// grandchildren; without a WaitDelay, Wait would block past the
		// deadline until they close. The WaitDelay equals the deadline, so
		// the gate can never exceed 2× the configured budget.
		//
		// Scope note (M-3): WaitDelay releases the PARENT, it does not kill
		// grandchildren — there is no Setpgid/process-group kill, so an
		// orphan holding the pipes can outlive the gate. That is acceptable
		// here BY DESIGN: `xray run -test` is a single-process validate-and-
		// exit invocation that spawns no descendants of its own, so the
		// scenario needs an abnormal child to begin with; the worst case is
		// a short-lived orphan that cannot affect the gate's verdict.
		cmd.WaitDelay = in.TestTimeout
	}
	if in.AssetDir != "" {
		cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+in.AssetDir)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	cmd.Stdout = &stderr
	if err := runGate(cmd); err != nil {
		// M-2 discrimination, three classes keyed on whether the child
		// actually STARTED (round-7 closure: the W7 evidence-based predicate
		// still let one narrow shape through — a non-ExitError start failure
		// with no path evidence, e.g. fork/exec EAGAIN, coinciding with an
		// elapsed deadline fell through to the timeout branch):
		//   - start failed — the child NEVER started (cmd.Process == nil):
		//     exec.LookPath failure, fork/exec error (missing/non-executable
		//     binary, EAGAIN, ...), or a deadline that expired before the
		//     spawn attempt. Reported REGARDLESS of deadline state: nothing
		//     that never existed can time out. The underlying error and the
		//     binary path always reach the operator.
		//   - own exit — an *exec.ExitError with Exited() == true is a real
		//     config failure even when the deadline fired in the same
		//     instant; report the exit status, never the "timed out" label.
		//   - timed out — a process that DID start and was then killed by
		//     the deadline (a wait error under an elapsed clock with no own
		//     exit).
		var exitErr *exec.ExitError
		ownExit := errors.As(err, &exitErr) && exitErr.Exited()
		switch {
		case cmd.Process == nil:
			return fmt.Errorf("xray run -test -c %s: start failed (binary %s): %w\n%s",
				in.RenderedPath, in.XrayBin, err, stderr.String())
		case ownExit:
			// fall through to the generic branch below — the real exit
			// status is the message.
		case in.TestTimeout > 0 && ctx.Err() != nil:
			return fmt.Errorf("xray run -test -c %s: timed out after %s\n%s", in.RenderedPath, in.TestTimeout, stderr.String())
		}
		return fmt.Errorf("xray run -test -c %s: %w\n%s", in.RenderedPath, err, stderr.String())
	}
	return nil
}

// runGate is the process seam for the -test gate: production executes
// cmd.Run(); tests inject a synthetic start error to pin the classifier
// deterministically (no process, genuinely expired deadline).
var runGate = func(cmd *exec.Cmd) error { return cmd.Run() }

func backupTarget(target, backupDir, base string) (string, error) {
	return backupTargetWithStamp(target, backupDir, base, time.Now().UTC().Format("20060102-150405"))
}

func backupTargetWithStamp(target, backupDir, base, stamp string) (string, error) {
	if err := os.MkdirAll(backupDir, 0o750); err != nil {
		return "", err
	}
	dst := filepath.Join(backupDir, base+".bak-"+stamp)
	data, err := os.ReadFile(target)
	if err != nil {
		return "", err
	}
	return dst, os.WriteFile(dst, data, 0o600) //nolint:gosec // backup path derived from owner config
}

// atomicReplace copies the rendered file into the target's directory under a
// temp name (same filesystem → rename is atomic), preserves the original
// mode, and renames over the target. Paths come from the owner's config.
// The FIRST activation (no existing target to stat) defaults to 0600 — the
// config carries pool node credentials (T4-M-1 hardening), matching the
// render leg's deliberate 0600 write mode.
func atomicReplace(src, dst string) error {
	dir := filepath.Dir(dst)
	mode := os.FileMode(0o600)
	if st, err := os.Stat(dst); err == nil {
		mode = st.Mode().Perm()
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(dst)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, dst)
}
