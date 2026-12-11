// Package rotate implements the rotation engine: the slot pool, the derived
// inbound credentials and the per-slot balancer override that pins each
// session to one exact exit.
package rotate

import (
	"context"
	"errors"

	"assay/internal/hotapply"
)

// CoreAPI is the engine's view of the running core (design §18.4). It is
// defined by the consumer: tests supply fakes, internal/cli supplies the
// production adapter.
type CoreAPI interface {
	OverrideBalancerTarget(ctx context.Context, balancer, target string) error
	ListOutbounds(ctx context.Context) ([]string, error)
}

// CoreClient is the existing hotapply client surface the adapter consumes
// (R6/R18): the live client already returns OutboundEntry values, so the
// adapter lives here and no second ListOutbounds method is added to
// internal/hotapply.
type CoreClient interface {
	OverrideBalancerTarget(ctx context.Context, balancer, target string) error
	ListOutbounds(ctx context.Context) ([]hotapply.OutboundEntry, error)
}

// HotapplyCore adapts the exec-based hotapply client to CoreAPI: outbound
// entries become the tag list the live-set intersection consumes.
type HotapplyCore struct {
	Client CoreClient
}

// OverrideBalancerTarget forwards the slot pin to the core's own CLI.
func (a HotapplyCore) OverrideBalancerTarget(ctx context.Context, balancer, target string) error {
	if a.Client == nil {
		return errors.New("rotate: HotapplyCore.Client is nil")
	}
	return a.Client.OverrideBalancerTarget(ctx, balancer, target)
}

// ListOutbounds returns the live outbound tags.
func (a HotapplyCore) ListOutbounds(ctx context.Context) ([]string, error) {
	if a.Client == nil {
		return nil, errors.New("rotate: HotapplyCore.Client is nil")
	}
	entries, err := a.Client.ListOutbounds(ctx)
	if err != nil {
		return nil, err
	}
	tags := make([]string, 0, len(entries))
	for _, entry := range entries {
		tags = append(tags, entry.Tag)
	}
	return tags, nil
}
