package nftables

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
	nft "github.com/google/nftables"
	"golang.org/x/sys/unix"
)

var errGenerationChanged = errors.New("nftables generation changed before publication")

const (
	maxDeltaElements     = 131072
	monitorElementBudget = 4096
)

type publicationEvidence struct {
	previous   *Plan
	tracker    generationKernel
	generation uint32
	handle     uint64
	absent     bool
}

func publicationStats(ctx context.Context) *dataplane.PublicationMetrics {
	metrics, _ := ctx.Value(publicationMetricsKey{}).(*dataplane.PublicationMetrics)
	return metrics
}

func (b *backend) verifyPublication(ctx context.Context) (*publicationEvidence, error) {
	evidence, err := b.generationEvidence(ctx)
	if err != nil {
		return nil, err
	}
	if b.cachedEvidenceValid(ctx, evidence) {
		evidence.previous, evidence.handle = b.cached, b.manifestHandle
		return evidence, nil
	}
	return b.inspectPublication(ctx, evidence)
}

func (b *backend) cachedEvidenceValid(ctx context.Context, evidence *publicationEvidence) bool {
	if evidence.tracker == nil || !b.generationKnown || evidence.generation == 0 {
		return false
	}
	if b.monitor == nil {
		return evidence.generation == b.generation
	}
	return b.monitor.cleanSince(ctx, b.generation, evidence.generation)
}

func (b *backend) stopMonitor() {
	if b.monitor != nil {
		b.monitor.close()
		b.monitor = nil
	}
}

func (b *backend) startMonitor(ctx context.Context, table string) {
	b.stopMonitor()
	if factory, ok := b.driver.kernel.(tableMonitorFactory); ok {
		monitor, err := factory.monitor(ctx, table)
		if err != nil {
			slog.Warn("nftables table-scoped monitoring unavailable; retaining generation-wide verification", "error", err)
		} else {
			b.monitor = monitor
		}
	}
}

func (b *backend) generationEvidence(ctx context.Context) (*publicationEvidence, error) {
	evidence := &publicationEvidence{}
	if tracker, ok := b.driver.kernel.(generationKernel); ok {
		generation, err := tracker.generation(ctx)
		switch {
		case errors.Is(err, unix.EOPNOTSUPP):
			slog.Warn("nftables generation tracking unavailable; retaining full ownership verification")
		case err != nil:
			return nil, err
		default:
			evidence.tracker, evidence.generation = tracker, generation
		}
	}
	return evidence, nil
}

func (b *backend) inspectPublication(ctx context.Context, evidence *publicationEvidence) (*publicationEvidence, error) {
	if evidence.tracker != nil {
		b.startMonitor(ctx, tableName(b.driver.config))
		if b.monitor != nil {
			evidence.generation = b.monitor.anchor
		}
	}
	fresh, previous, err := b.driver.inspect(ctx)
	if err != nil {
		return nil, err
	}
	if evidence.tracker != nil {
		current, err := evidence.tracker.generation(ctx)
		if err != nil {
			return nil, err
		}
		if !b.inspectionUnchanged(ctx, evidence.generation, current) {
			return nil, fmt.Errorf("%w: owned table changed during inspection", errGenerationChanged)
		}
		evidence.generation = current
	}
	evidence.absent = fresh.Ownership == dataplane.InstallationAbsent
	if !evidence.absent && !b.matches(fresh) && !b.matchesPending(fresh) {
		return nil, fmt.Errorf("%w: live ownership changed before publication", ErrOwnership)
	}
	evidence.previous = previous
	if b.matchesPending(fresh) {
		// A lost ACK is resolved only by full content verification of this process's exact intent.
		b.fingerprint, b.absent = fresh.Fingerprint, false
		b.pendingFingerprint = ""
	}
	if previous != nil {
		evidence.handle = manifestHandle(previous)
	}
	return evidence, nil
}

func (b *backend) inspectionUnchanged(ctx context.Context, before, after uint32) bool {
	if b.monitor != nil {
		return b.monitor.cleanSince(ctx, before, after)
	}
	return before == after
}

func (b *backend) matchesPending(installation dataplane.Installation) bool {
	return b.pendingFingerprint != "" && installation.Ownership == dataplane.InstallationCompatible &&
		installation.Fingerprint == b.pendingFingerprint
}

func generationConflict(err error) bool {
	return errors.Is(err, errGenerationChanged)
}

func manifestHandle(plan *Plan) uint64 {
	for _, rule := range plan.Rules {
		if rule.Chain.Name == manifestChain {
			return rule.Handle
		}
	}
	return 0
}

func (b *backend) tryDelta(ctx context.Context, next *Plan, evidence *publicationEvidence) (bool, error) {
	// A zero NFNL_BATCH_GENID disables the kernel precondition instead of checking generation zero.
	if evidence.tracker == nil || evidence.previous == nil || evidence.generation == 0 {
		return false, nil
	}
	nextManifest, err := readManifest(next, b.driver.config.Owner)
	if err != nil {
		return false, err
	}
	metrics := publicationStats(ctx)
	previousManifest, err := readManifest(evidence.previous, b.driver.config.Owner)
	if err != nil {
		return false, err
	}
	if nextManifest == previousManifest {
		if metrics != nil {
			metrics.Mode = modeNoop
			metrics.Added, metrics.Removed = 0, 0
		}
		b.cached, b.manifestHandle = evidence.previous, evidence.handle
		b.generation, b.generationKnown = evidence.generation, true
		return true, nil
	}
	// Cold publication and large changes avoid flooding the ownership monitor with full-set echoes.
	if previousManifest.Guard || previousManifest.Version != nextManifest.Version {
		return false, nil
	}
	countChange := next.Counts().Elements - evidence.previous.Counts().Elements
	if countChange > maxDeltaElements || countChange < -maxDeltaElements {
		return false, nil
	}
	var delta *publicationDelta
	if err := measureStage(ctx, "diff", func(context.Context) error {
		var diffErr error
		delta, diffErr = planDelta(evidence.previous, next, evidence.handle)
		return diffErr
	}); err != nil || delta == nil {
		return false, err
	}
	if delta.added+delta.removed > maxDeltaElements {
		return false, nil
	}
	return b.commitDelta(ctx, next, evidence, delta, nextManifest)
}

func (b *backend) commitDelta(ctx context.Context, next *Plan, evidence *publicationEvidence, delta *publicationDelta, nextManifest manifest) (bool, error) {
	metrics := publicationStats(ctx)
	if metrics != nil {
		metrics.Mode = modeDelta
		metrics.Added, metrics.Removed = delta.added, delta.removed
	}
	b.pendingFingerprint = nextManifest.Digest
	reanchor := deltaNotificationCount(delta, evidence.previous) > monitorElementBudget
	if reanchor {
		b.stopMonitor()
	}
	if err := evidence.tracker.publishDelta(ctx, delta, evidence.generation); err != nil {
		if generationConflict(err) {
			b.pendingFingerprint = ""
			return false, err
		}
		if errors.Is(err, ErrBatchBudget) {
			b.pendingFingerprint = ""
			if metrics != nil {
				metrics.Mode, metrics.Added, metrics.Removed = modeFull, next.Counts().Elements, evidence.previous.Counts().Elements
			}
			return false, nil
		}
		b.generationKnown = false
		return false, err
	}
	b.fingerprint, b.absent = nextManifest.Digest, false
	b.pendingFingerprint = ""
	if reanchor {
		return true, b.cacheFullPublication(ctx, next, evidence)
	}
	b.cached, b.manifestHandle = next, evidence.handle
	b.generation, b.generationKnown = evidence.generation+1, true
	return true, nil
}

func deltaNotificationCount(delta *publicationDelta, previous *Plan) int {
	count := delta.added + delta.removed + len(delta.createSets) + len(delta.removeSets) +
		len(delta.createChains) + len(delta.removeChains) + len(delta.rules)
	if len(delta.flushChains) != 0 {
		count += len(previous.Rules)
	}
	return count
}

func (b *backend) cacheFullPublication(ctx context.Context, plan *Plan, evidence *publicationEvidence) error {
	b.generationKnown = false
	b.cached = nil
	err := b.primeFullPublication(ctx, plan, evidence)
	if err != nil && !errors.Is(err, ErrOwnership) {
		slog.Warn("nftables policy committed but fast-path priming failed; full verification retained", "error", err)
		return nil
	}
	return err
}

func (b *backend) primeFullPublication(ctx context.Context, plan *Plan, evidence *publicationEvidence) error {
	if evidence.tracker == nil {
		return nil
	}
	current, err := evidence.tracker.generation(ctx)
	if err != nil {
		return err
	}
	if current != evidence.generation+1 {
		return nil
	}
	rule, err := evidence.tracker.manifestRule(ctx, plan.Table.Name)
	if err != nil {
		return err
	}
	manifest, err := readManifest(&Plan{Rules: []*nft.Rule{rule}}, b.driver.config.Owner)
	if err != nil {
		return err
	}
	expected, err := readManifest(plan, b.driver.config.Owner)
	if err != nil {
		return err
	}
	if manifest != expected {
		return fmt.Errorf("%w: published manifest changed before cache validation", ErrOwnership)
	}
	b.startMonitor(ctx, plan.Table.Name)
	after, err := evidence.tracker.generation(ctx)
	if err != nil {
		return err
	}
	anchored := b.monitor == nil || b.monitor.anchor == current
	if anchored && b.inspectionUnchanged(ctx, current, after) {
		b.cached, b.manifestHandle = plan, rule.Handle
		b.generation, b.generationKnown = after, true
	}
	return nil
}
