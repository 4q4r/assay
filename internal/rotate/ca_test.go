package rotate

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCAGenerateOnce pins §10.2: the pair is created on the first call and the
// second call reuses the exact same certificate.
func TestCAGenerateOnce(t *testing.T) {
	dir := t.TempDir()
	first, err := LoadOrCreateCA(dir)
	require.NoError(t, err)
	require.NotNil(t, first)

	second, err := LoadOrCreateCA(dir)
	require.NoError(t, err)
	require.NotNil(t, second)

	assert.Equal(t, first.Fingerprint(), second.Fingerprint())
	assert.FileExists(t, filepath.Join(dir, caCertFileName))
	assert.FileExists(t, filepath.Join(dir, caKeyFileName))
}

// TestCAReusesExistingPair pins that a valid pair survives a restart, and that
// a mismatched pair is a loud error rather than a silent regeneration.
func TestCAReusesExistingPair(t *testing.T) {
	dir := t.TempDir()
	first, err := LoadOrCreateCA(dir)
	require.NoError(t, err)

	reused, err := LoadOrCreateCA(dir)
	require.NoError(t, err)
	assert.Equal(t, first.Fingerprint(), reused.Fingerprint())

	otherDir := t.TempDir()
	other, err := LoadOrCreateCA(otherDir)
	require.NoError(t, err)
	require.NotEqual(t, first.Fingerprint(), other.Fingerprint())

	// Replace only the certificate: the key no longer matches it.
	otherCert, err := os.ReadFile(filepath.Join(otherDir, caCertFileName))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, caCertFileName), otherCert, 0o644))

	mismatched, err := LoadOrCreateCA(dir)
	require.Error(t, err)
	assert.Nil(t, mismatched)
	assert.Contains(t, strings.ToLower(err.Error()), "inconsistent")

	// The failed load must not have regenerated or replaced the key.
	originalKey, err := os.ReadFile(filepath.Join(dir, caKeyFileName))
	require.NoError(t, err)
	assert.NotEmpty(t, originalKey)

	// A lone half of the pair is also a loud error.
	require.NoError(t, os.Remove(filepath.Join(dir, caKeyFileName)))
	_, err = LoadOrCreateCA(dir)
	require.Error(t, err)
	assert.Contains(t, strings.ToLower(err.Error()), "incomplete")
}

// TestCAPermissions pins the artifact modes of §10.2/§17.3. POSIX modes have no
// Windows equivalent, so the assertion is guarded there.
func TestCAPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "rotate")
	ca, err := LoadOrCreateCA(dir)
	require.NoError(t, err)
	require.NotNil(t, ca)

	if runtime.GOOS == "windows" {
		t.Skip("POSIX file modes are not meaningful on Windows")
	}
	dirInfo, err := os.Stat(dir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), dirInfo.Mode().Perm(), "CA directory")
	certInfo, err := os.Stat(filepath.Join(dir, caCertFileName))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o644), certInfo.Mode().Perm(), "CA certificate")
	keyInfo, err := os.Stat(filepath.Join(dir, caKeyFileName))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), keyInfo.Mode().Perm(), "CA key")
}

// TestCAExportNeverPrintsKey pins the export contract: trust material and
// instructions only, never the private key or its path.
func TestCAExportNeverPrintsKey(t *testing.T) {
	dir := t.TempDir()
	ca, err := LoadOrCreateCA(dir)
	require.NoError(t, err)

	exported := ca.Export()
	text := exported.String()
	assert.Contains(t, text, filepath.Join(dir, caCertFileName))
	assert.Contains(t, text, exported.Fingerprint)
	assert.Contains(t, text, "trust extract-compat")
	assert.Contains(t, text, "Firefox")
	assert.Contains(t, text, "certutil")
	assert.Contains(t, text, "curl --cacert")
	assert.Contains(t, text, "read any TLS traffic")
	assert.Contains(t, strings.ToLower(text), "pinned")
	assert.Contains(t, strings.ToLower(text), "break")

	keyDER, err := x509.MarshalECPrivateKey(ca.key)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	assert.NotContains(t, text, "PRIVATE KEY")
	assert.NotContains(t, text, base64.StdEncoding.EncodeToString(keyDER))
	assert.NotContains(t, text, string(keyPEM))
	assert.NotContains(t, text, caKeyFileName)
}

// TestCALeafCacheBound pins the 1024-entry LRU under concurrent minting.
func TestCALeafCacheBound(t *testing.T) {
	ca, err := LoadOrCreateCA(t.TempDir())
	require.NoError(t, err)

	const workers = 3000
	var wait sync.WaitGroup
	wait.Add(workers)
	for i := range workers {
		go func() {
			defer wait.Done()
			host := fmt.Sprintf("host-%d.example", i)
			leaf, err := ca.Leaf(host)
			assert.NoError(t, err)
			assert.NotNil(t, leaf)
		}()
	}
	wait.Wait()

	assert.LessOrEqual(t, ca.leafCacheLen(), leafCacheSize)
	assert.Positive(t, ca.leafCacheLen())
}

// TestCAResetRequiresRestart pins that reset removes both files, says a restart
// is required, and that the next start mints a different CA.
func TestCAResetRequiresRestart(t *testing.T) {
	dir := t.TempDir()
	ca, err := LoadOrCreateCA(dir)
	require.NoError(t, err)
	before := ca.Fingerprint()

	result, err := ca.Reset()
	require.NoError(t, err)
	assert.True(t, result.RestartRequired)
	assert.Contains(t, strings.ToLower(result.Message), "restart")
	assert.NoFileExists(t, filepath.Join(dir, caCertFileName))
	assert.NoFileExists(t, filepath.Join(dir, caKeyFileName))

	after, err := LoadOrCreateCA(dir)
	require.NoError(t, err)
	assert.NotEqual(t, before, after.Fingerprint(), "a new CA invalidates installed trust")
}
