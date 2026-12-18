package nftables

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
)

type backend struct {
	driver             *driver
	fingerprint        string
	absent             bool
	closed             bool
	metrics            atomic.Pointer[dataplane.PublicationMetrics]
	cached             *Plan
	generation         uint32
	generationKnown    bool
	manifestHandle     uint64
	pendingFingerprint string
	monitor            *tableMonitor
}

func (*backend) Capabilities() dataplane.Capabilities {
	return dataplane.Capabilities{
		Name: "nftables", AddressFamilies: []string{"IPv4", "IPv6"}, Protocols: []string{"TCP", "UDP", "SCTP"},
		FirstPacketIsolation: false, RequiresLocalPodCIDRs: true,
		Limitations: []string{
			"Requires exclusive local PodCIDRs and all pod traffic to traverse host INPUT/FORWARD netfilter, including bridged/same-node traffic.",
			"Not first-packet identity isolation: packet IP addresses are not authenticated workload attachment identities.",
			"IP reuse can inherit stale known-pod policy or established/related conntrack authorization until reconciliation/conntrack expiry.",
			"Established/related flows are not revoked by policy updates; no conntrack purge or workload identity binding.",
			"Requires Linux inet nftables, conntrack, concatenated sets/maps, verdict maps and one serialized owner per table.",
			"RETURN never overrides another netfilter base chain's DROP; bypass/accelerated paths are unsupported.",
			"One atomic netlink datagram per revision, bounded to 64 MiB estimated encoded size; large revisions require per-socket SO_*BUFFORCE permission.",
		},
	}
}

func (b *backend) Apply(ctx context.Context, state dataplane.State) (result error) {
	ctx, metrics := publicationContext(ctx, modeFull)
	defer func() {
		metrics.Success = result == nil
		b.metrics.Store(metrics)
	}()
	var plan *Plan
	if err := measureStage(ctx, "build", func(context.Context) error {
		var err error
		plan, err = Compile(b.driver.config, state)
		return err
	}); err != nil {
		return err
	}
	metrics.Elements, metrics.Added = plan.Counts().Elements, plan.Counts().Elements
	return b.publish(ctx, plan, false)
}

func (b *backend) FailClosed(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return b.publish(ctx, guardPlan(b.driver.config), true)
}

func (b *backend) publish(ctx context.Context, plan *Plan, guard bool) error {
	d := b.driver
	d.mu.Lock()
	defer d.mu.Unlock()
	if b.closed {
		return ErrClosed
	}
	if err := measureStage(ctx, "seal", func(context.Context) error { return seal(plan, d.config, guard) }); err != nil {
		return err
	}
	if _, budgetErr := atomicBatchBudget(plan); budgetErr != nil {
		return budgetErr
	}
	return b.publishVerified(ctx, plan, guard)
}

func (b *backend) publishVerified(ctx context.Context, plan *Plan, guard bool) error {
	for attempt := 0; ; attempt++ {
		evidence, err := b.verifyPublication(ctx)
		if err != nil {
			if generationConflict(err) && ctx.Err() == nil && (guard || attempt < 2) {
				continue
			}
			return err
		}
		if guard {
			return b.publishFull(ctx, plan, evidence)
		}
		applied, deltaErr := b.tryDelta(ctx, plan, evidence)
		if generationConflict(deltaErr) && ctx.Err() == nil && (guard || attempt < 2) {
			continue
		}
		if applied || deltaErr != nil {
			return deltaErr
		}
		return b.publishFull(ctx, plan, evidence)
	}
}

func (b *backend) publishFull(ctx context.Context, plan *Plan, evidence *publicationEvidence) error {
	d := b.driver
	m, err := readManifest(plan, d.config.Owner)
	if err != nil {
		return err
	}
	b.pendingFingerprint = m.Digest
	b.stopMonitor()
	if publishErr := d.kernel.publish(ctx, plan, !evidence.absent); publishErr != nil {
		b.generationKnown = false
		return publishErr
	}
	b.fingerprint, b.absent = m.Digest, false
	b.pendingFingerprint = ""
	return b.cacheFullPublication(ctx, plan, evidence)
}

func (b *backend) matches(installation dataplane.Installation) bool {
	if b.absent {
		return installation.Ownership == dataplane.InstallationAbsent
	}
	return installation.Ownership == dataplane.InstallationCompatible && installation.Fingerprint == b.fingerprint
}

// Close releases the writer, never enforcement; Cleanup is the only explicit teardown.
func (b *backend) Close() error {
	b.driver.mu.Lock()
	defer b.driver.mu.Unlock()
	b.closed = true
	b.stopMonitor()
	return nil
}
