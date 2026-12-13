package rotate

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSlotConnectHeadMatchesLegacyBytes pins that the precomputed slot head is
// byte-identical to the per-request format string the tunnel used before the
// credential tail moved to slot construction (§7.3).
func TestSlotConnectHeadMatchesLegacyBytes(t *testing.T) {
	definition := slotDef{user: "rot-0", pass: "s3cret", balancer: "pool-0"}
	slot := newSlot(0, definition, "node-a", time.Unix(0, 0), 1)
	for _, hostport := range []string{"example.com:443", "127.0.0.1:80", "[::1]:443", "origin.bench:80"} {
		legacy := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n",
			hostport, hostport, base64.StdEncoding.EncodeToString([]byte(definition.user+":"+definition.pass)))
		assert.Equal(t, legacy, string(slot.connectHead(hostport)), "hostport %q", hostport)
	}
	direct := &Slot{User: definition.user, Pass: definition.pass}
	require.Nil(t, direct.connectTail, "a Slot built without newSlot carries no derived tail")
	assert.Equal(t, string(slot.connectHead("example.com:443")),
		string(direct.connectHead("example.com:443")),
		"a slot assembled outside newSlot derives the same bytes")
	require.NotNil(t, slot.connectTail, "newSlot derives the credential tail at acquisition")
	assert.Equal(t, string(proxyAuthTail(definition.user, definition.pass)), string(slot.connectTail),
		"the tail is the credential line the tunnel writes verbatim")
}

// TestSlotSecretStable pins the §5.4 derivation: a 32-byte secret persisted at
// the configured path yields the same 24-character base64url password across
// loads, different indices differ, and the value equals the documented
// HMAC-SHA256(secret, "slot:"+i) truncation.
func TestSlotSecretStable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rotate", "slot.secret")

	first, err := loadOrCreateSlotSecret(path)
	require.NoError(t, err)
	require.Len(t, first, slotSecretBytes, "the secret is 32 random bytes")

	second, err := loadOrCreateSlotSecret(path)
	require.NoError(t, err)
	assert.Equal(t, first, second, "the secret persists across loads (created once)")

	pass0 := deriveSlotPassword(first, 0)
	assert.Equal(t, pass0, deriveSlotPassword(second, 0),
		"the same secret derives the same password across loads")
	assert.Len(t, pass0, slotPasswordLen)
	assert.NotEqual(t, pass0, deriveSlotPassword(first, 1),
		"each slot index has an independent password")

	// Independent pin of the documented formula, not the implementation's own
	// helper: base64url(HMAC-SHA256(secret, "slot:"+i))[:24].
	mac := hmac.New(sha256.New, first)
	_, err = mac.Write([]byte("slot:" + strconv.Itoa(0)))
	require.NoError(t, err)
	want := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))[:slotPasswordLen]
	assert.Equal(t, want, pass0)

	_, err = base64.RawURLEncoding.DecodeString(pass0)
	assert.NoError(t, err, "the password is valid unpadded base64url")
}

// TestSlotSecretPermissions pins the storage posture: the file is 0600 and a
// created parent directory is 0700. POSIX permission bits are not enforced on
// Windows, so that host skips (the CI matrix runs Windows).
func TestSlotSecretPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are not enforced on Windows")
	}

	path := filepath.Join(t.TempDir(), "rotate", "slot.secret")
	_, err := loadOrCreateSlotSecret(path)
	require.NoError(t, err)

	fileInfo, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), fileInfo.Mode().Perm(), "slot.secret is 0600")

	dirInfo, err := os.Stat(filepath.Dir(path))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), dirInfo.Mode().Perm(), "the rotate directory is 0700")
}

// TestSlotSecretPermissionsTightensExisting pins M1: a pre-existing looser
// posture (0644 file inside 0755 directory) is tightened on load instead of
// being trusted forever.
func TestSlotSecretPermissionsTightensExisting(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are not enforced on Windows")
	}

	dir := filepath.Join(t.TempDir(), "rotate-loose")
	require.NoError(t, os.MkdirAll(dir, 0o755))
	path := filepath.Join(dir, "slot.secret")
	require.NoError(t, os.WriteFile(path, make([]byte, slotSecretBytes), 0o644))
	require.NoError(t, os.Chmod(dir, 0o755))
	require.NoError(t, os.Chmod(path, 0o644))

	_, err := loadOrCreateSlotSecret(path)
	require.NoError(t, err)

	fileInfo, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), fileInfo.Mode().Perm(),
		"a pre-existing 0644 file is tightened on load")

	dirInfo, err := os.Stat(dir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), dirInfo.Mode().Perm(),
		"a pre-existing 0755 directory is tightened on load")
}

// TestSlotPoolCapacity pins the slot ceiling semantics: the pool hands out
// exactly Slots distinct indices, a third acquire waits acquire_timeout and
// fails typed, and the constructor defensively rejects invalid sizing
// (max_conns stays a listener concern, validated only at the seam).
func TestSlotPoolCapacity(t *testing.T) {
	core := &engineFakeCore{}
	engine := engineNew(t, core, 2, 40*time.Millisecond)
	engine.Update(engineSelection(
		engineNode("pool-test-01", "engine-key-a", 10),
		engineNode("pool-test-02", "engine-key-b", 20),
	), nil, nil)

	slot0 := engineAcquire(t, engine, "engine-session-0")
	slot1 := engineAcquire(t, engine, "engine-session-1")
	assert.NotEqual(t, slot0.Index, slot1.Index, "two live slots hold distinct indices")
	assert.Equal(t, "rot-0", slot0.User)
	assert.Equal(t, "rot-1", slot1.User)
	assert.Len(t, slot0.Pass, slotPasswordLen)
	assert.NotEqual(t, slot0.Pass, slot1.Pass)

	_, err := engine.Acquire(context.Background(), "engine-session-2")
	require.Error(t, err, "a third slot is beyond capacity")
	require.ErrorIs(t, err, ErrExhausted, "slot exhaustion is typed")

	secretPath := filepath.Join(t.TempDir(), "rotate", "slot.secret")
	_, err = New(EngineConfig{Slots: 0, MaxConns: 4, SecretFile: secretPath},
		EngineDeps{Core: core})
	require.Error(t, err, "zero slots is invalid")

	_, err = New(EngineConfig{Slots: 65, MaxConns: 128, SecretFile: secretPath},
		EngineDeps{Core: core})
	require.Error(t, err, "more than 64 slots is invalid")

	_, err = New(EngineConfig{Slots: 2, MaxConns: 1, SecretFile: secretPath},
		EngineDeps{Core: core})
	require.Error(t, err, "max_conns below slots is invalid (defensive mirror of config)")
}
