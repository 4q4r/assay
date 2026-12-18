package rotate

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"time"
)

// Slot credential contract (design §5.4): the passwords are derived, never
// stored per slot, so the rendered config and the proxy's memory agree across
// daemon restarts and one-shot renders.
const (
	slotSecretBytes = 32
	slotPasswordLen = 24
)

// Slot is one rotation slot: the static inbound identity, its balancer, and
// the exit the engine pinned it to for this acquisition. epoch identifies the
// acquisition; Release ignores a Slot that no longer owns its index.
type Slot struct {
	Index       int
	User        string
	Pass        string
	OutboundTag string
	AcquiredAt  time.Time

	epoch uint64
	// connectTail is the fixed remainder of the upstream CONNECT head: the
	// Proxy-Authorization line, whose credentials live for the whole slot, and
	// the blank line ending the head. Deriving it once per acquisition keeps
	// the per-request tunnel handshake from re-encoding the same credentials.
	connectTail []byte
}

// slotConnectPrefix and slotConnectHost are the literal parts of the upstream
// CONNECT head around the two host:port occurrences (§7.3).
const (
	slotConnectPrefix = "CONNECT "
	slotConnectHost   = " HTTP/1.1\r\nHost: "
)

// proxyAuthLine is the credential line inside the tunnel head; only the base64
// value is slot state.
const proxyAuthLine = "\r\nProxy-Authorization: Basic "

// newSlot assembles one acquired slot and derives the fixed part of its tunnel
// head once: the credential pair is constant for the slot's lifetime, so it is
// base64-encoded here instead of on every request.
func newSlot(index int, definition slotDef, tag string, acquiredAt time.Time, epoch uint64) *Slot {
	return &Slot{
		Index:       index,
		User:        definition.user,
		Pass:        definition.pass,
		OutboundTag: tag,
		AcquiredAt:  acquiredAt,
		epoch:       epoch,
		connectTail: proxyAuthTail(definition.user, definition.pass),
	}
}

// proxyAuthTail is the fixed remainder of the tunnel head: the credential line
// and the terminating CRLF.
func proxyAuthTail(user, pass string) []byte {
	encoded := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	tail := make([]byte, 0, len(proxyAuthLine)+len(encoded)+len("\r\n\r\n"))
	tail = append(tail, proxyAuthLine...)
	tail = append(tail, encoded...)
	return append(tail, "\r\n\r\n"...)
}

// connectHead builds the upstream CONNECT head for one target and reuses the
// slot's credential tail verbatim. Only the two host:port occurrences are
// request state, so the head is one exact-size allocation per tunnel.
func (s *Slot) connectHead(hostport string) []byte {
	tail := s.connectTail
	if tail == nil {
		// A Slot assembled outside newSlot (tests) still produces the same
		// bytes; production slots always carry the derived tail.
		tail = proxyAuthTail(s.User, s.Pass)
	}
	head := make([]byte, 0, len(slotConnectPrefix)+2*len(hostport)+len(slotConnectHost)+len(tail))
	head = append(head, slotConnectPrefix...)
	head = append(head, hostport...)
	head = append(head, slotConnectHost...)
	head = append(head, hostport...)
	return append(head, tail...)
}

// slotUser is the rendered inbound account name (render.rotateUser, same
// grammar; the naming contract is pinned by the exact-targeting E2E).
func slotUser(index int) string { return "rot-" + strconv.Itoa(index) }

// slotBalancer is the rendered per-slot balancer tag.
func slotBalancer(prefix string, index int) string { return prefix + strconv.Itoa(index) }

// deriveSlotPassword is base64url(HMAC-SHA256(secret, "slot:"+index))[:24].
func deriveSlotPassword(secret []byte, index int) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte("slot:" + strconv.Itoa(index)))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))[:slotPasswordLen]
}

// DeriveSlotAccounts returns the rendered in-rot inbound account map
// (rot-0..rot-(slots-1) -> derived password) for the given slot-secret path.
// It creates the secret file (0600 inside 0700) on first use if absent, so
// one-shot `assay render` and the live daemon derive identical credentials.
func DeriveSlotAccounts(secretFile string, slots int) (map[string]string, error) {
	if slots < 1 {
		return nil, fmt.Errorf("rotate: slots must be >= 1, got %d", slots)
	}
	secret, err := loadOrCreateSlotSecret(secretFile)
	if err != nil {
		return nil, err
	}
	accounts := make(map[string]string, slots)
	for i := range slots {
		accounts[slotUser(i)] = deriveSlotPassword(secret, i)
	}
	return accounts, nil
}

// loadOrCreateSlotSecret returns the 32-byte slot secret at path, creating it
// (0600 file inside a 0700 directory) on first use and tightening any looser
// pre-existing modes. The rotation engine is a singleton per SecretFile
// (R31): only the daemon constructs it, so no cross-process creation lock is
// taken; two processes sharing one SecretFile are outside the contract.
func loadOrCreateSlotSecret(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	switch {
	case err == nil:
		if tightenErr := tightenSlotSecretModes(filepath.Dir(path), path); tightenErr != nil {
			return nil, tightenErr
		}
		if len(raw) == slotSecretBytes {
			return raw, nil
		}
		return writeSlotSecret(path)
	case errors.Is(err, os.ErrNotExist):
		return writeSlotSecret(path)
	default:
		return nil, fmt.Errorf("rotate: read slot secret %s: %w", path, err)
	}
}

// writeSlotSecret creates the secret with fresh entropy. The write is a plain
// create-once file: no atomic rename dance is needed because the value is
// re-read by the same process that just wrote it.
func writeSlotSecret(path string) ([]byte, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("rotate: create slot secret dir %s: %w", dir, err)
	}
	secret := make([]byte, slotSecretBytes)
	if _, err := rand.Read(secret); err != nil {
		return nil, fmt.Errorf("rotate: generate slot secret: %w", err)
	}
	if err := os.WriteFile(path, secret, 0o600); err != nil {
		return nil, fmt.Errorf("rotate: write slot secret %s: %w", path, err)
	}
	if err := tightenSlotSecretModes(dir, path); err != nil {
		return nil, err
	}
	return secret, nil
}

// tightenSlotSecretModes enforces the 0700 directory / 0600 file posture even
// over a pre-existing looser mode (M1). Permission bits are advisory on
// Windows, so a chmod error there is tolerated instead of failing the daemon.
func tightenSlotSecretModes(dir, path string) error {
	//nolint:gosec // G302 targets files; a directory needs the 0700 execute bit so it is traversable.
	if err := os.Chmod(dir, 0o700); err != nil && runtime.GOOS != "windows" {
		return fmt.Errorf("rotate: tighten slot secret dir %s: %w", dir, err)
	}
	if err := os.Chmod(path, 0o600); err != nil && runtime.GOOS != "windows" {
		return fmt.Errorf("rotate: tighten slot secret %s: %w", path, err)
	}
	return nil
}

// errNoFreeSlot is the internal slot-exhaustion signal; the engine maps it to
// the public ErrExhausted.
var errNoFreeSlot = errors.New("no free slot")

// slotPool is the slot ownership channel from §13.1: a buffered channel
// prefilled with every index. Acquisition is a channel receive, not a lock,
// and a returned index is pushed back exactly once.
type slotPool struct {
	free chan int
}

func newSlotPool(slots int) *slotPool {
	pool := &slotPool{free: make(chan int, slots)}
	for index := range slots {
		pool.free <- index
	}
	return pool
}

// take is the non-blocking receive.
func (p *slotPool) take() (int, bool) {
	select {
	case index := <-p.free:
		return index, true
	default:
		return 0, false
	}
}

// acquire takes a free slot or waits up to timeout for one. The caller's
// context bounds the wait as well. waited reports whether the fast path was
// missed (for rotation_wait_ms_total).
func (p *slotPool) acquire(
	ctx context.Context, clock Clock, timeout time.Duration,
) (int, bool, error) {
	if index, ok := p.take(); ok {
		return index, false, nil
	}
	if timeout <= 0 {
		return 0, true, errNoFreeSlot
	}
	timer := clock.NewTimer(timeout)
	defer timer.Stop()
	select {
	case index := <-p.free:
		return index, true, nil
	case <-timer.C():
		return 0, true, errNoFreeSlot
	case <-ctx.Done():
		return 0, true, ctx.Err()
	}
}

func (p *slotPool) give(index int) { p.free <- index }
