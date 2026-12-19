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
	rotateControlStatus = "status"
)

// newRotateCommand is the §12.2 control surface: `now` and live `status`
// speak to the daemon over the loopback Unix socket; `status` without --live
// and `policies` work offline from config alone.
func newRotateCommand(cfgPath *string) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rotate",
		Short: "Rotation control surface: rotate now, live status, compiled policies",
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
		newRotateStatusCommand(cfgPath),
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

// runRotateStatusOffline reads config + return-state.json. It never opens the
// control socket: the command works with the daemon down.
func runRotateStatusOffline(w io.Writer, res *config.Resolved, jsonOut, color bool) error {
	socket := rotate.ControlSocketPath(res.Config.DataDir)
	token := rotate.ControlTokenPath(res.Config.DataDir)
	if jsonOut {
		payload := map[string]any{"mode": "offline", "daemon": false, "socket": socket, "token": token}
		raw, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintln(w, string(raw))
		return nil
	}
	outln(w, ui.Header("🔄 rotation status (offline — daemon not running)", color))
	_, _ = fmt.Fprintln(w, ui.Chip("socket:", socket, color))
	_, _ = fmt.Fprintln(w, ui.Chip("token:", token, color))
	return nil
}

// liveStatus is the human-render subset of the control status object.
type liveStatus struct {
	Readiness string `json:"readiness"`
	Listener  string `json:"listener"`
	StartedAt string `json:"started_at"`
	Slots     []struct {
		Index       int    `json:"index"`
		Tag         string `json:"tag"`
		Country     string `json:"country"`
		City        string `json:"city"`
		Pinned      bool   `json:"pinned"`
		Hits        uint64 `json:"hits"`
		Failures    uint64 `json:"failures"`
		Repins      uint64 `json:"repins"`
		LastFailure string `json:"last_failure"`
	} `json:"slots"`
	Counters struct {
		Hits            uint64 `json:"hits"`
		Retries         uint64 `json:"retries"`
		HitsFailed      uint64 `json:"hits_failed"`
		PinsApplied     uint64 `json:"pins_applied"`
		PinFailures     uint64 `json:"pin_failures"`
		PoolEmpty       uint64 `json:"pool_empty"`
		UDPAssociations uint64 `json:"udp_associations"`
	} `json:"counters"`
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
	_, _ = fmt.Fprintln(w, ui.Chip("listener:", status.Listener, color))
	_, _ = fmt.Fprintln(w, ui.Chip("hits:", strconv.FormatUint(status.Counters.Hits, 10), color))
	for _, slot := range status.Slots {
		_, _ = fmt.Fprintf(w, "slot %d -> %s pinned=%t hits=%d failures=%d repins=%d\n",
			slot.Index, slot.Tag, slot.Pinned, slot.Hits, slot.Failures, slot.Repins)
	}
	return nil
}

// newRotatePoliciesCommand lists the compiled return policies and their
// references from the same config/compiler path the daemon uses, without
// starting a listener.
func controlCall(cfg *config.Config, verb string, out any) error {
	socket := rotate.ControlSocketPath(cfg.DataDir)
	tokenPath := rotate.ControlTokenPath(cfg.DataDir)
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
