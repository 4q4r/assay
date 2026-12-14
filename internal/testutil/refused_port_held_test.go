//go:build linux || windows

package testutil

import (
	"context"
	"net"
	"os"
	"runtime"
	"strconv"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The two held arms are one mechanism — a bind the kernel answers with a
// refusal and refuses to re-bind — so their shared contract is pinned once here
// rather than duplicated per GOOS. Everything the two arms disagree about
// (the socket call and the exclusivity option) stays in the production files.

// competingBind attempts the second bind the held arm must refuse, and closes
// the listener when the platform lets it through.
func competingBind(addr string) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", addr)
	if err != nil {
		return err
	}
	return ln.Close()
}

// acquireHeld obtains one endpoint without registering its release, for the
// tests that drive release themselves.
func acquireHeld(t *testing.T) (int, func()) {
	t.Helper()
	port, exclusive, release, err := AcquireRefusedEndpoint()
	require.NoErrorf(t, err, "%q arm: obtain a refused loopback endpoint", RefusedArm)
	require.Truef(t, exclusive, "%q arm must report an exclusive hold", RefusedArm)
	require.NotNilf(t, release, "%q arm must expose release for its hold", RefusedArm)
	return port, release
}

// TestAcquireRefusedEndpointHoldsThePort pins the hold contract: a held
// endpoint refuses a connect, refuses every competing bind, and two live holds
// are distinct endpoints.
func TestAcquireRefusedEndpointHoldsThePort(t *testing.T) {
	first, firstRelease := acquireHeld(t)
	t.Cleanup(firstRelease)
	second, secondRelease := acquireHeld(t)
	t.Cleanup(secondRelease)

	require.NotEqualf(t, first, second, "%q arm handed out the same port twice", RefusedArm)
	for _, port := range []int{first, second} {
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		require.Errorf(t, competingBind(addr), "%q arm: held port %d accepted a competing bind", RefusedArm, port)
		refused, reason := DialRefused("127.0.0.1", port)
		assert.Truef(t, refused, "%q arm: held port %d did not refuse a connect (reason %q)", RefusedArm, port, reason)
	}
}

// TestAcquireRefusedEndpointReleaseFreesThePort pins the other half: the port
// the hold blocked becomes bindable again exactly once release runs.
func TestAcquireRefusedEndpointReleaseFreesThePort(t *testing.T) {
	port, release := acquireHeld(t)
	var once sync.Once
	doRelease := func() { once.Do(release) }
	t.Cleanup(doRelease)
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))

	require.Errorf(t, competingBind(addr), "%q arm: held port %d accepted a competing bind", RefusedArm, port)

	doRelease()

	require.NoErrorf(t, competingBind(addr), "%q arm: release must free port %d for a new listener", RefusedArm, port)
}

// countDescriptors reports how many descriptors the process holds; /proc is a
// Linux interface, so the counting test skips elsewhere.
func countDescriptors(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	require.NoError(t, err)
	return len(entries)
}

// TestAcquireRefusedEndpointHoldsOneDescriptorEach pins the resource cost of the
// hold: one descriptor per live acquisition, and release returns the process to
// its baseline count. The count is sampled twice — during the holds and after
// release — because only the after-release sample rejects a release that closes
// the hold but leaks a replacement descriptor.
func TestAcquireRefusedEndpointHoldsOneDescriptorEach(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skipf("descriptor counting reads /proc/self/fd, which %s does not provide", runtime.GOOS)
	}
	before := countDescriptors(t)

	_, firstRelease := acquireHeld(t)
	var firstOnce sync.Once
	releaseFirst := func() { firstOnce.Do(firstRelease) }
	t.Cleanup(releaseFirst)

	_, secondRelease := acquireHeld(t)
	var secondOnce sync.Once
	releaseSecond := func() { secondOnce.Do(secondRelease) }
	t.Cleanup(releaseSecond)

	held := countDescriptors(t)
	releaseSecond()
	releaseFirst()
	released := countDescriptors(t)

	assert.Equalf(t, 2, held-before, "%q arm: two live holds must cost exactly two descriptors", RefusedArm)
	assert.Equalf(t, before, released,
		"%q arm: release must return the descriptor count to the baseline; a release that closes the hold "+
			"and leaks a replacement descriptor shows up only after release", RefusedArm)
}
