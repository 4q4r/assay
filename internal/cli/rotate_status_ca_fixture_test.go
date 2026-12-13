package cli_test

// Task 12 CLI fixtures (design §11.1, §12.2, §10.3): the offline `rotate
// status`, the compiled `policies` listing and the CA helpers all answer from
// config alone — no daemon, no control socket — and the CA export carries the
// fingerprint plus trust instructions but never key material.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRotateStatusPoliciesCA pins the offline leftovers of the rotate CLI in
// one fixture: the persisted cooling/gate deadlines (status), the compiled
// policy table with its references (policies), and the CA path/export pair.
func TestRotateStatusPoliciesCA(t *testing.T) {
	dir := rotateShortDir(t)
	now := time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)

	// rotate.state_file defaults under <data>/rotate; the offline status is a
	// pure read of that file.
	statePath := filepath.Join(dir, "rotate", "return-state.json")
	require.NoError(t, os.MkdirAll(filepath.Dir(statePath), 0o700))
	state, err := json.Marshal(map[string]any{
		"version":  1,
		"saved_at": now,
		"nodes": []any{map[string]any{
			"key":    "3471fd449fa5614b",
			"due_at": now.Add(30 * time.Minute),
			"policy": "cool30",
		}},
		"gates": []any{map[string]any{
			"scope":  "pool",
			"gate":   "openai",
			"due_at": now.Add(time.Hour),
		}},
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(statePath, state, 0o600))

	cfgPath := rotateWriteConfig(t, dir, `
[[rotate.return_policy]]
name = "cool30"
kind = "fixed"
cooldown = "30m"

[[rotate.return_policy]]
name = "fastcool"
kind = "fixed"
cooldown = "5m"

[rotate.pool]
return = "cool30"
`)

	t.Run("status reads the persisted deadlines offline", func(t *testing.T) {
		out, err := runRotate(t, cfgPath, "status")
		require.NoError(t, err, out)
		assert.Contains(t, out, statePath)
		assert.Contains(t, out, "3471fd449fa5614b cooling until ")
		assert.Contains(t, out, "(cool30)")
		assert.Contains(t, out, "pool/openai gate until ")
	})

	t.Run("status --json carries the same state", func(t *testing.T) {
		out, err := runRotate(t, cfgPath, "status", "--json")
		require.NoError(t, err, out)
		assert.Contains(t, out, `"mode":"offline"`)
		assert.Contains(t, out, `"daemon":false`)
		assert.Contains(t, out, `"key":"3471fd449fa5614b"`)
	})

	t.Run("policies lists names kinds and references", func(t *testing.T) {
		out, err := runRotate(t, cfgPath, "policies")
		require.NoError(t, err, out)
		lines := policyLines(out)
		assert.Contains(t, lines["cool30"], "fixed")
		assert.Contains(t, lines["cool30"], "pool")
		assert.Contains(t, lines["fastcool"], "fixed")
		assert.True(t, strings.HasSuffix(strings.TrimSpace(lines["fastcool"]), "-"),
			"an unreferenced policy shows the explicit dash: %q", lines["fastcool"])
	})

	t.Run("ca path then export never leaks the key", func(t *testing.T) {
		out, err := runRotate(t, cfgPath, "ca", "path")
		require.NoError(t, err, out)
		certPath := strings.TrimSpace(out)
		assert.Equal(t, filepath.Join(dir, "rotate", "ca.pem"), certPath)

		export, err := runRotate(t, cfgPath, "ca", "export")
		require.NoError(t, err, export)
		assert.Contains(t, export, certPath)
		assert.Contains(t, export, "SHA-256 fingerprint: ")
		assert.Contains(t, export, "Trust instructions:")
		assert.NotContains(t, export, "PRIVATE KEY")

		keyPath := filepath.Join(dir, "rotate", "ca-key.pem")
		keyRaw, err := os.ReadFile(keyPath)
		require.NoError(t, err, "the CA key exists on disk")
		for line := range strings.SplitSeq(strings.TrimSpace(string(keyRaw)), "\n") {
			line = strings.TrimSpace(line)
			if len(line) < 8 || strings.Contains(line, "-----") {
				continue
			}
			assert.NotContains(t, export, line, "the export must not echo a key line")
		}
	})
}

// policyLines maps each data row of the `rotate policies` table to its raw
// text (the header row and blank lines are dropped).
func policyLines(out string) map[string]string {
	rows := map[string]string{}
	for line := range strings.SplitSeq(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] == "policy" {
			continue
		}
		rows[fields[0]] = line
	}
	return rows
}
