// Outbound verbs for the streaming-activation coordinator (design §4.1):
// the running core's HandlerService presence truth and its add/remove
// mutations. Like the routing verbs in client.go, every call execs the
// RESOLVED core binary's own `api` CLI through the Runner seam — the gRPC
// dialect never leaks into assay.
package hotapply

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
)

// OutboundEntry is one item of the core's ListOutbounds response
// (app/proxyman/command/command.proto: ListOutboundsResponse{outbounds:
// OutboundStatus{tag, ...}}). proto3 zero values may be omitted by the
// marshaler — missing keys parse as "".
type OutboundEntry struct {
	Tag string `json:"tag"`
}

// ListOutbounds queries the running core's outbound handlers (`api lso`).
// It is the coordinator's presence truth: `ado` is not idempotent, so every
// apply cycle re-reads this before adding anything.
func (c *Client) ListOutbounds(ctx context.Context) ([]OutboundEntry, error) {
	argv := []string{c.bin, "api", "lso", "--server", c.server}
	stdout, err := c.runner.Run(ctx, argv, nil)
	if err != nil {
		return nil, fmt.Errorf("exec %s api lso: %w", c.bin, err)
	}
	var resp struct {
		Outbounds []OutboundEntry `json:"outbounds"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(stdout), &resp); err != nil {
		return nil, fmt.Errorf("parse lso output from %s: %w (raw: %.400s)", c.bin, err, stdout)
	}
	return resp.Outbounds, nil
}

// AddOutbounds adds every outbound in payloadPath (`api ado`). The core
// starts each handler immediately; an existing tag is a HARD error, so the
// caller must have verified absence through ListOutbounds this cycle.
func (c *Client) AddOutbounds(ctx context.Context, payloadPath string) error {
	argv := []string{c.bin, "api", "ado", "--server", c.server, payloadPath}
	if _, err := c.runner.Run(ctx, argv, nil); err != nil {
		return fmt.Errorf("exec %s api ado: %w", c.bin, err)
	}
	return nil
}

// RemoveOutbounds removes every given tag (`api rmo`). An empty tag list is
// a no-op and never execs the core CLI; removing an absent tag is harmless
// (the core deletes without an existence check).
func (c *Client) RemoveOutbounds(ctx context.Context, tags []string) error {
	if len(tags) == 0 {
		return nil
	}
	argv := make([]string, 0, 5+len(tags))
	argv = append(argv, c.bin, "api", "rmo", "--server", c.server)
	argv = append(argv, tags...)
	if _, err := c.runner.Run(ctx, argv, nil); err != nil {
		return fmt.Errorf("exec %s api rmo: %w", c.bin, err)
	}
	return nil
}

// WriteOutboundPayloadAt writes the `ado` payload {"outbounds": [...]} as a
// 0600 JSON file inside dir (empty dir = the system temp dir). Streaming
// passes the probe work dir (the approved scratch root), never a new one.
// The returned cleanup removes the file and is safe to call more than once.
func WriteOutboundPayloadAt(dir string, outbounds []map[string]any) (string, func(), error) {
	raw, err := json.Marshal(map[string]any{"outbounds": outbounds})
	if err != nil {
		return "", func() {}, fmt.Errorf("marshal outbound payload: %w", err)
	}
	return writePayloadAt(dir, "assay-outbounds-*.json", raw)
}

// writePayloadAt creates the 0600 temp payload inside dir, writes raw and
// closes it. Any failure cleans up its own partial file.
func writePayloadAt(dir, pattern string, raw []byte) (string, func(), error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", func() {}, fmt.Errorf("create payload temp file: %w", err)
	}
	path := f.Name()
	cleanup := func() { _ = os.Remove(path) }
	if err = f.Chmod(0o600); err != nil {
		cleanup()
		return "", func() {}, fmt.Errorf("chmod payload temp file: %w", err)
	}
	if _, err = f.Write(raw); err != nil {
		cleanup()
		return "", func() {}, fmt.Errorf("write payload temp file: %w", err)
	}
	if err = f.Close(); err != nil {
		cleanup()
		return "", func() {}, fmt.Errorf("close payload temp file: %w", err)
	}
	return path, cleanup, nil
}
