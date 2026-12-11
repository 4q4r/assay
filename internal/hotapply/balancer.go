package hotapply

import (
	"context"
	"errors"
	"fmt"
)

// OverrideBalancerTarget pins one balancer to one outbound tag through the
// core's own CLI (`xray api bo -b <balancer> <target>`). The pinned core
// (v26.11.9) consults the override BEFORE the balancer strategy and performs
// no membership validation, which is exactly what the rotation engine relies
// on: the target may be a node added by streaming activation after the config
// was rendered.
//
// The argv shape is pinned by TestOverrideBalancerTargetArgv. -r/--remove is
// never passed: the rotation engine always sets a real target, and an unset
// override must keep the rendered block fallback. Empty arguments are rejected
// before exec: an empty target would otherwise ask the core to clear its
// override silently.
func (c *Client) OverrideBalancerTarget(ctx context.Context, balancer, target string) error {
	if balancer == "" || target == "" {
		return errors.New("hotapply: balancer override needs a non-empty balancer and target")
	}
	argv := []string{c.bin, "api", "bo", "--server", c.server, "-b", balancer, target}
	if _, err := c.runner.Run(ctx, argv, nil); err != nil {
		// F1: a context-killed exec surfaces as *exec.ExitError, which is not
		// errors.Is(context.Canceled). Join the caller's context error so the
		// Task 6 adapter can branch on identity; a seam that already joined it
		// (ExecRunner) must not be joined twice.
		if ctxErr := ctx.Err(); ctxErr != nil && !errors.Is(err, ctxErr) {
			err = errors.Join(err, ctxErr)
		}
		return fmt.Errorf("exec %s api bo (balancer %s -> %s): %w", c.bin, balancer, target, err)
	}
	return nil
}
