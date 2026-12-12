package rotate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// Persistence contract (§6.5.6): one small operational artifact, never a
// configuration source.
const (
	stateFileVersion  = 1
	stateFileName     = "return-state.json"
	stateFlushDelay   = time.Second
	stateFileMode     = 0o600
	stateDirMode      = 0o700
	stateTempPattern  = "return-state-*.tmp"
	stateDefaultScope = "pool"
)

// stateNode is one persisted cooling deadline. Only fixed/extract deadlines
// are written; probe and chain progress stay in memory.
type stateNode struct {
	Key    string    `json:"key"`
	DueAt  time.Time `json:"due_at"`
	Policy string    `json:"policy"`
}

// stateGate is one persisted provider-level gate keyed by (scope, gate).
type stateGate struct {
	Scope string    `json:"scope"`
	Gate  string    `json:"gate"`
	DueAt time.Time `json:"due_at"`
}

// stateDisk is the on-disk shape documented in §6.5.6.
type stateDisk struct {
	Version int         `json:"version"`
	SavedAt time.Time   `json:"saved_at"`
	Nodes   []stateNode `json:"nodes,omitempty"`
	Gates   []stateGate `json:"gates,omitempty"`
}

// Load reads and validates the state file. A missing file is an empty state;
// a corrupt file is an error the caller logs loudly before starting empty.
//
//nolint:revive // Load is the documented persistence entry point; the disk shape stays package-private.
func Load(path string) (stateDisk, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return stateDisk{Version: stateFileVersion}, nil
	}
	if err != nil {
		return stateDisk{}, fmt.Errorf("rotate: read state file %s: %w", path, err)
	}
	var disk stateDisk
	if err := json.Unmarshal(raw, &disk); err != nil {
		return stateDisk{}, fmt.Errorf("rotate: parse state file %s: %w", path, err)
	}
	if disk.Version != stateFileVersion {
		return stateDisk{}, fmt.Errorf(
			"rotate: state file %s has unsupported version %d (want %d)",
			path, disk.Version, stateFileVersion)
	}
	return disk, nil
}

// StateFile owns the debounced atomic writer. The snapshot callback builds
// the current disk shape from the engine under its mutex.
type StateFile struct {
	path     string
	clock    Clock
	snapshot func(now time.Time) stateDisk
	dirty    chan struct{}
}

func newStateFile(path string, clock Clock, snapshot func(time.Time) stateDisk) *StateFile {
	return &StateFile{
		path:     path,
		clock:    clock,
		snapshot: snapshot,
		dirty:    make(chan struct{}, 1),
	}
}

// markDirty coalesces write requests; the flusher writes at most once per
// debounce window.
func (f *StateFile) markDirty() {
	if f == nil {
		return
	}
	select {
	case f.dirty <- struct{}{}:
	default:
	}
}

// run debounces writes and flushes once when the context ends.
func (f *StateFile) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			_ = f.Flush(f.clock.Now())
			return
		case <-f.dirty:
		}
		timer := f.clock.NewTimer(stateFlushDelay)
		select {
		case <-timer.C():
			timer.Stop()
			_ = f.Flush(f.clock.Now())
		case <-ctx.Done():
			timer.Stop()
			_ = f.Flush(f.clock.Now())
			return
		}
	}
}

// Flush writes the current snapshot atomically: a 0600 temp file in the same
// directory, fsync, then rename. A failed write leaves no partial file.
func (f *StateFile) Flush(now time.Time) error {
	if f == nil {
		return nil
	}
	disk := f.snapshot(now)
	disk.Version = stateFileVersion
	disk.SavedAt = now
	raw, err := json.Marshal(disk)
	if err != nil {
		return fmt.Errorf("rotate: encode state file %s: %w", f.path, err)
	}
	dir := filepath.Dir(f.path)
	if err := os.MkdirAll(dir, stateDirMode); err != nil {
		return fmt.Errorf("rotate: create state dir %s: %w", dir, err)
	}
	temp, err := os.CreateTemp(dir, stateTempPattern)
	if err != nil {
		return fmt.Errorf("rotate: create temp state file in %s: %w", dir, err)
	}
	tempName := temp.Name()
	cleanup := func() {
		_ = temp.Close()
		_ = os.Remove(tempName)
	}
	if err := temp.Chmod(stateFileMode); err != nil {
		cleanup()
		return fmt.Errorf("rotate: chmod temp state file %s: %w", tempName, err)
	}
	if _, err := temp.Write(raw); err != nil {
		cleanup()
		return fmt.Errorf("rotate: write temp state file %s: %w", tempName, err)
	}
	if err := temp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("rotate: sync temp state file %s: %w", tempName, err)
	}
	if err := temp.Close(); err != nil {
		_ = os.Remove(tempName)
		return fmt.Errorf("rotate: close temp state file %s: %w", tempName, err)
	}
	if err := os.Rename(tempName, f.path); err != nil {
		_ = os.Remove(tempName)
		return fmt.Errorf("rotate: rename state file %s: %w", f.path, err)
	}
	return nil
}

// markDirtyLocked requests a debounced write. The caller holds e.mu.
func (e *Engine) markDirtyLocked() {
	if e.stateFile != nil {
		e.stateFile.markDirty()
	}
}

// buildStateDisk snapshots the persisted deadlines and gates. The state file
// never carries policy or configuration, only the §6.5.6 shapes; output is
// sorted so a rewrite is byte-stable for equal state.
func (e *Engine) buildStateDisk(now time.Time) stateDisk {
	e.mu.Lock()
	defer e.mu.Unlock()
	disk := stateDisk{Version: stateFileVersion, SavedAt: now}
	snapshot := e.snapshot.Load()
	for i := range e.states {
		state := &e.states[i]
		if state.status != nodeCooling || state.plan.Policy == nil ||
			!persistsDeadline(state.plan.Policy) || state.plan.Due.IsZero() {
			continue
		}
		if snapshot == nil || i >= len(snapshot.Candidates) {
			continue
		}
		disk.Nodes = append(disk.Nodes, stateNode{
			Key:    snapshot.Candidates[i].Key,
			DueAt:  state.plan.Due.UTC(),
			Policy: state.plan.Policy.Name,
		})
	}
	for gate, due := range e.gates {
		disk.Gates = append(disk.Gates, stateGate{
			Scope: gate.Scope, Gate: gate.Gate, DueAt: due.UTC(),
		})
	}
	sort.Slice(disk.Nodes, func(i, j int) bool { return disk.Nodes[i].Key < disk.Nodes[j].Key })
	sort.Slice(disk.Gates, func(i, j int) bool {
		if disk.Gates[i].Scope != disk.Gates[j].Scope {
			return disk.Gates[i].Scope < disk.Gates[j].Scope
		}
		return disk.Gates[i].Gate < disk.Gates[j].Gate
	})
	return disk
}
