package probe

// The PR #103 refusal fixture lives in internal/testutil so the cli probe-stage
// pins can share it: a held bind on linux and windows, a closed documented
// test-band port on platforms where a held bind does not refuse (darwin/XNU).
// These two thin aliases keep this package's call sites and failure messages
// byte-identical. The platform mechanics, the band and the refusal dial are
// documented in that package.

import "assay/internal/testutil"

const refusedArm = testutil.RefusedArm

func acquireRefusedEndpoint() (int, bool, func(), error) {
	return testutil.AcquireRefusedEndpoint()
}
