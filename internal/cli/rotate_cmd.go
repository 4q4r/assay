package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"assay/internal/config"
	"assay/internal/rotate"
	"assay/internal/ui"

	"github.com/spf13/cobra"
)

// Control client bounds: a CLI call can never hang on a wedged daemon and can
// never buffer an unbounded reply.
const (
	rotateDialTimeout   = 2 * time.Second
	rotateCallTimeout   = 4 * time.Second
	rotateReplyLimit    = 1 << 20
	rotateControlRotate = "rotate"
	rotateControlStatus = "status"
)

// newRotateCommand is the §12.2 control surface: `now` and live `status`
// speak to the daemon over the loopback Unix socket; `status` without --live,
// `policies` and the `ca` helpers work offline from config alone.
func newRotateCommand(cfgPath *string) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rotate",
		Short: "Rotation control surface: rotate now, live status, compiled policies, interception CA",
		Args:  rotateNoArgs,
		// Runnable parent: Cobra only validates Args on a runnable command,
		// so this RunE is what turns an unknown subcommand into a usage
		// error; a bare `rotate` still prints help and succeeds.
		RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	// Cobra resolves FlagErrorFunc up the parent chain: a flag parse error
	// anywhere in the rotate subtree is a usage failure (exit 2).
	cmd.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return usageWrap(err) })
	cmd.AddCommand(
		newRotateNowCommand(cfgPath),
		newRotateStatusCommand(cfgPath),
		newRotatePoliciesCommand(cfgPath),
		newRotateCACommand(cfgPath),
	)
	return cmd
}

// usageError classifies a usage/config failure (exit code 2) apart from a
// runtime failure (exit 1). RotateExitCode is the mapping the process entry
// point uses; it is exported so tests can pin the contract without os.Exit.
type usageError struct{ err error }

func (e *usageError) Error() string { return e.err.Error() }

func (e *usageError) Unwrap() error { return e.err }

// usageWrap classifies one usage/config failure (exit code 2) apart from a
// runtime failure (exit 1).
func usageWrap(err error) error {
	return &usageError{err: err}
}

// RotateExitCode maps a rotate command error to the documented exit code:
// 0 success, 1 runtime failure, 2 usage/config error.
func RotateExitCode(err error) int {
	if err == nil {
		return 0
	}
	if _, ok := errors.AsType[*usageError](err); ok {
		return 2
	}
	return 1
}

// rotateNoArgs classifies a positional-argument failure in the rotate subtree
// as a usage error (exit 2) instead of a runtime one (exit 1).
func rotateNoArgs(cmd *cobra.Command, args []string) error {
	if err := cobra.NoArgs(cmd, args); err != nil {
		return usageWrap(err)
	}
	return nil
}

// newRotateNowCommand asks the daemon to bump the rotation epoch and prints
// the immediate accounting. It never waits for a session to move.
func newRotateNowCommand(cfgPath *string) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "now",
		Short: "Mark every session for rotation at its next boundary (returns immediately)",
		Args:  rotateNoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			res, err := resolveCommand(*cfgPath)
			if err != nil {
				return usageWrap(err)
			}
			color, err := commandColor(cmd, cmd.OutOrStdout())
			if err != nil {
				return usageWrap(err)
			}
			var reply struct {
				Marked  int    `json:"marked"`
				Skipped int    `json:"skipped"`
				Epoch   uint64 `json:"epoch"`
			}
			if err := controlCall(res.Config, rotateControlRotate, &reply); err != nil {
				return err
			}
			outln(cmd.OutOrStdout(), ui.Chip("rotate:", fmt.Sprintf(
				"marked %d, skipped %d, epoch %d", reply.Marked, reply.Skipped, reply.Epoch), color))
			return nil
		},
	}
	attachColorFlags(cmd)
	return cmd
}

// newRotateStatusCommand prints the rotation status: offline from config +
// return-state.json by default, or the live object with --live.
func newRotateStatusCommand(cfgPath *string) *cobra.Command {
	var (
		live    bool
		jsonOut bool
	)
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Rotation status: offline state summary, or the live daemon object with --live",
		Args:  rotateNoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			res, err := resolveCommand(*cfgPath)
			if err != nil {
				return usageWrap(err)
			}
			if !live {
				color, colorErr := commandColor(cmd, cmd.OutOrStdout())
				if colorErr != nil {
					return usageWrap(colorErr)
				}
				return runRotateStatusOffline(cmd.OutOrStdout(), res, jsonOut, color)
			}
			raw := json.RawMessage{}
			if err := controlCall(res.Config, rotateControlStatus, &raw); err != nil {
				return err
			}
			if jsonOut {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), strings.TrimSpace(string(raw)))
				return nil
			}
			color, err := commandColor(cmd, cmd.OutOrStdout())
			if err != nil {
				return usageWrap(err)
			}
			return printLiveStatus(cmd.OutOrStdout(), raw, color)
		},
	}
	cmd.Flags().BoolVar(&live, "live", false,
		"read the status from the running daemon over the control socket (default: offline)")
	cmd.Flags().BoolVar(&jsonOut, "json", false,
		"emit one machine-readable JSON document (offline and live alike)")
	attachColorFlags(cmd)
	return cmd
}

// offlineStatus is the documented offline JSON shape: the persisted state
// file contents plus the paths, never live process data.
type offlineStatus struct {
	Mode      string `json:"mode"`
	Daemon    bool   `json:"daemon"`
	StateFile string `json:"state_file"`
	State     any    `json:"state"`
}

// runRotateStatusOffline reads config + return-state.json. It never opens the
// control socket: the command works with the daemon down.
func runRotateStatusOffline(w io.Writer, res *config.Resolved, jsonOut, color bool) error {
	statePath := config.ExpandHome(res.Config.Rotate.StateFile)
	disk, err := rotate.Load(statePath)
	if err != nil {
		return err
	}
	if jsonOut {
		payload := offlineStatus{Mode: "offline", Daemon: false, StateFile: statePath, State: disk}
		raw, marshalErr := json.Marshal(payload)
		if marshalErr != nil {
			return marshalErr
		}
		_, _ = fmt.Fprintln(w, string(raw))
		return nil
	}
	outln(w, ui.Header("🔄 rotation status (offline — daemon not running)", color))
	_, _ = fmt.Fprintln(w, ui.Chip("state:", statePath, color))
	if len(disk.Nodes) == 0 && len(disk.Gates) == 0 {
		outln(w, "no persisted cooling deadlines")
		return nil
	}
	for _, node := range disk.Nodes {
		_, _ = fmt.Fprintf(w, "%s cooling until %s (%s)\n",
			node.Key, node.DueAt.Format(time.RFC3339), node.Policy)
	}
	for _, gate := range disk.Gates {
		_, _ = fmt.Fprintf(w, "%s/%s gate until %s\n",
			gate.Scope, gate.Gate, gate.DueAt.Format(time.RFC3339))
	}
	return nil
}

// liveStatus is the human-render subset of the control status object.
type liveStatus struct {
	Readiness string `json:"readiness"`
	Listener  struct {
		Enabled bool   `json:"enabled"`
		Bind    string `json:"bind"`
		Port    int    `json:"port"`
	} `json:"listener"`
	Pool struct {
		Available int `json:"available"`
		InUse     int `json:"in_use"`
		Cooling   int `json:"cooling"`
		Removed   int `json:"removed"`
	} `json:"pool"`
	Sessions struct {
		Active int `json:"active"`
		Opaque int `json:"opaque"`
	} `json:"sessions"`
	Slots         []rotate.LiveSlot `json:"slots"`
	RotationEpoch uint64            `json:"rotation_epoch"`
}

// printLiveStatus renders the live object for a terminal; --json prints the
// raw object instead.
func printLiveStatus(w io.Writer, raw json.RawMessage, color bool) error {
	var status liveStatus
	if err := json.Unmarshal(raw, &status); err != nil {
		return fmt.Errorf("control status reply malformed: %w", err)
	}
	outln(w, ui.Header("🔄 rotation status (live)", color))
	_, _ = fmt.Fprintln(w, ui.Chip("readiness:", status.Readiness, color))
	_, _ = fmt.Fprintln(w, ui.Chip("listener:", fmt.Sprintf("enabled=%t bind=%s port=%d",
		status.Listener.Enabled, status.Listener.Bind, status.Listener.Port), color))
	_, _ = fmt.Fprintln(w, ui.Chip("pool:", fmt.Sprintf(
		"available=%d in_use=%d cooling=%d removed=%d",
		status.Pool.Available, status.Pool.InUse, status.Pool.Cooling, status.Pool.Removed), color))
	_, _ = fmt.Fprintln(w, ui.Chip("sessions:", fmt.Sprintf(
		"active=%d opaque=%d", status.Sessions.Active, status.Sessions.Opaque), color))
	_, _ = fmt.Fprintln(w, ui.Chip("epoch:", strconv.FormatUint(status.RotationEpoch, 10), color))
	for _, slot := range status.Slots {
		_, _ = fmt.Fprintf(w, "slot %d -> %s\n", slot.Index, slot.Tag)
	}
	return nil
}

// policyRow is one line of `rotate policies`.
type policyRow struct {
	Name       string
	Kind       string
	Referenced []string
}

// newRotatePoliciesCommand lists the compiled return policies and their
// references from the same config/compiler path the daemon uses, without
// starting a listener.
func newRotatePoliciesCommand(cfgPath *string) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "policies",
		Short: "List compiled return policies, kinds and the pool/trigger references",
		Args:  rotateNoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			res, err := resolveCommand(*cfgPath)
			if err != nil {
				return usageWrap(err)
			}
			rows, err := compilePolicies(res.Config)
			if err != nil {
				return usageWrap(err)
			}
			out := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(out, "%-24s %-10s %s\n", "policy", "kind", "referenced by")
			for _, row := range rows {
				references := strings.Join(row.Referenced, ",")
				if references == "" {
					references = "-"
				}
				_, _ = fmt.Fprintf(out, "%-24s %-10s %s\n", row.Name, row.Kind, references)
			}
			return nil
		},
	}
	return cmd
}

// compilePolicies validates the policy set through BuildPlan and returns the
// config-level names, kinds and references.
func compilePolicies(cfg *config.Config) ([]policyRow, error) {
	triggerReturns := make(map[string]string)
	for _, trigger := range cfg.Rotate.Triggers {
		if trigger.Return != "" {
			triggerReturns[trigger.Name] = trigger.Return
		}
	}
	if _, err := rotate.BuildPlan(
		cfg.Rotate.ReturnPolicies, cfg.Rotate.Pool.Return, triggerReturns, policyRandom{},
	); err != nil {
		return nil, err
	}
	rows := make([]policyRow, 0, len(cfg.Rotate.ReturnPolicies))
	for _, policy := range cfg.Rotate.ReturnPolicies {
		row := policyRow{Name: policy.Name, Kind: policy.Kind}
		if cfg.Rotate.Pool.Return == policy.Name {
			row.Referenced = append(row.Referenced, "pool")
		}
		for _, trigger := range cfg.Rotate.Triggers {
			if trigger.Return == policy.Name {
				row.Referenced = append(row.Referenced, "trigger:"+trigger.Name)
			}
		}
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Name < rows[j].Name })
	return rows, nil
}

// policyRandom is a deterministic Random for the compile-only path: the
// planner consumes jitter lazily at plan time, never during compilation.
type policyRandom struct{}

func (policyRandom) Float64() float64 { return 0.5 }

// newRotateCACommand exposes Task 8's interception CA: the certificate path
// and the safe export (fingerprint + trust instructions, never the key).
func newRotateCACommand(cfgPath *string) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ca",
		Short: "Interception CA helpers: certificate path and safe export",
		Args:  rotateNoArgs,
		// Runnable parent for the same reason as `rotate`: unknown `ca`
		// subcommands are usage errors; bare `ca` prints help.
		RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	cmd.AddCommand(
		newRotateCAPathCommand(cfgPath),
		newRotateCAExportCommand(cfgPath),
	)
	return cmd
}

// rotateCADir derives the CA directory from the same state-file location the
// daemon uses (the CA and return-state.json share one data directory).
func rotateCADir(cfg *config.Config) string {
	return filepath.Dir(config.ExpandHome(cfg.Rotate.StateFile))
}

// newRotateCAPathCommand prints the CA certificate path.
func newRotateCAPathCommand(cfgPath *string) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "path",
		Short: "Print the interception CA certificate path",
		Args:  rotateNoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			res, err := resolveCommand(*cfgPath)
			if err != nil {
				return usageWrap(err)
			}
			ca, err := rotate.LoadOrCreateCA(rotateCADir(res.Config))
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), ca.CertPath())
			return nil
		},
	}
	return cmd
}

// newRotateCAExportCommand prints the safe export: path, SHA-256 fingerprint
// and per-platform trust instructions.
func newRotateCAExportCommand(cfgPath *string) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "export",
		Short: "Print the CA path, SHA-256 fingerprint and trust instructions (never the key)",
		Args:  rotateNoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			res, err := resolveCommand(*cfgPath)
			if err != nil {
				return usageWrap(err)
			}
			ca, err := rotate.LoadOrCreateCA(rotateCADir(res.Config))
			if err != nil {
				return err
			}
			_, _ = fmt.Fprint(cmd.OutOrStdout(), ca.Export().String())
			return nil
		},
	}
	return cmd
}

// controlCall performs one control round trip: read the token, connect the
// Unix socket, send the verb, decode the reply. Errors never include the token.
func controlCall(cfg *config.Config, verb string, out any) error {
	socket := config.ExpandHome(cfg.Rotate.Control.Socket)
	tokenPath := config.ExpandHome(cfg.Rotate.Control.TokenFile)
	rawToken, err := os.ReadFile(tokenPath)
	if err != nil {
		return fmt.Errorf("daemon not running: control token %s is unavailable: %w", tokenPath, err)
	}
	dialer := &net.Dialer{Timeout: rotateDialTimeout}
	conn, err := dialer.DialContext(context.Background(), "unix", socket)
	if err != nil {
		return fmt.Errorf("daemon not running: %w", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(rotateCallTimeout))
	request, err := json.Marshal(map[string]string{
		"token": strings.TrimSpace(string(rawToken)),
		"verb":  verb,
	})
	if err != nil {
		return fmt.Errorf("control request encode failed: %w", err)
	}
	if _, err := conn.Write(append(request, '\n')); err != nil {
		return fmt.Errorf("control request failed: %w", err)
	}
	line, err := bufio.NewReader(io.LimitReader(conn, rotateReplyLimit)).ReadBytes('\n')
	if err != nil {
		return fmt.Errorf("control reply failed: %w", err)
	}
	var failure struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(line, &failure); err == nil && failure.Error != "" {
		return fmt.Errorf("control: %s", failure.Error)
	}
	if err := json.Unmarshal(line, out); err != nil {
		return fmt.Errorf("control reply malformed: %w", err)
	}
	return nil
}
