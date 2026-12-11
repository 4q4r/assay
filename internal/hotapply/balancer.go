package hotapply

import (
	"context"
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
// override must keep the rendered block fallback.
func (c *Client) OverrideBalancerTarget(ctx context.Context, balancer, target string) error {
	argv := []string{c.bin, "api", "bo", "--server", c.server, "-b", balancer, target}
	if _, err := c.runner.Run(ctx, argv, nil); err != nil {
		return fmt.Errorf("exec %s api bo (balancer %s -> %s): %w", c.bin, balancer, target, err)
	}
	return nil
}
