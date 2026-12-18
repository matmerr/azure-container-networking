package nftables

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
	nft "github.com/google/nftables"
	"github.com/google/nftables/expr"
)

type driver struct {
	mu     sync.Mutex
	config Config
	kernel kernel
}

// NewDriver validates assertions without reading or changing the network namespace.
func NewDriver(config Config) (dataplane.Lifecycle, error) {
	if err := validateConfig(config); err != nil {
		return nil, err
	}
	config.LocalPodCIDRs = slices.Clone(config.LocalPodCIDRs)
	return &driver{config: config, kernel: nativeKernel{}}, nil
}

func (*driver) Name() string { return "nftables" }

func (d *driver) Inspect(ctx context.Context) (dataplane.Installation, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	installation, _, err := d.inspect(ctx)
	return installation, err
}

func (d *driver) inspect(ctx context.Context) (dataplane.Installation, *Plan, error) {
	result := dataplane.Installation{
		Backend: d.Name(), Ownership: dataplane.InstallationUnverifiable,
		Location: "inet/" + tableName(d.config), Coverage: dataplane.CoverageNone,
	}
	var plan *Plan
	err := measureStage(ctx, "readback", func(ctx context.Context) error {
		var readErr error
		plan, readErr = d.kernel.read(ctx, tableName(d.config))
		return readErr
	})
	if err != nil {
		result.Detail = err.Error()
		if errors.Is(err, ErrOwnership) {
			if contextErr := ctx.Err(); contextErr != nil {
				return result, nil, fmt.Errorf("inspect nftables: %w", contextErr)
			}
			return result, nil, nil
		}
		return result, nil, err
	}
	if plan == nil {
		result.Ownership = dataplane.InstallationAbsent
		return result, nil, nil
	}
	m, err := readManifest(plan, d.config.Owner)
	if err != nil {
		result.Detail = err.Error()
		return result, plan, nil //nolint:nilerr // Inspection classifies foreign/malformed objects without treating them as transport failures.
	}
	result.Version, result.Fingerprint = m.Version, m.Digest
	if !knownManifestVersion(m.Version) {
		result.Ownership = dataplane.InstallationIncompatible
		result.Detail = "owned table has an unknown manifest version"
		return result, plan, nil
	}
	if err := measureStage(ctx, "verify", func(context.Context) error { return verifyContents(plan, m) }); err != nil {
		result.Detail = err.Error()
		return result, plan, nil //nolint:nilerr // Unverifiable objects are read-only evidence, never repair candidates.
	}
	result.CleanupSafe = knownManifestVersion(m.Version)
	if m.Version == legacyManifestVersion || m.Config != configHash(d.config) {
		result.Ownership = dataplane.InstallationIncompatible
		result.Detail = "owned table has incompatible manifest version or local CIDR configuration"
		return result, plan, nil
	}
	if err := verifyContract(d.config, plan); err != nil {
		result.Detail = err.Error()
		result.Ownership = dataplane.InstallationIncompatible
		return result, plan, nil //nolint:nilerr // An owned but incompatible guard is evidence for an explicit migration.
	}
	result.Ownership = dataplane.InstallationCompatible
	result.Coverage = dataplane.CoveragePolicy
	if m.Guard {
		result.Coverage = dataplane.CoverageClosed
	}
	return result, plan, nil
}

func readManifest(plan *Plan, owner string) (manifest, error) {
	var result manifest
	count := 0
	for _, rule := range plan.Rules {
		if rule.Chain.Name != manifestChain {
			continue
		}
		count++
		if err := json.Unmarshal(rule.UserData, &result); err != nil {
			return result, fmt.Errorf("%w: malformed manifest", ErrOwnership)
		}
		if len(rule.Exprs) != 1 {
			return result, fmt.Errorf("%w: malformed manifest rule", ErrOwnership)
		}
		value, ok := rule.Exprs[0].(*expr.Verdict)
		if !ok || value.Kind != expr.VerdictReturn || value.Chain != "" {
			return result, fmt.Errorf("%w: executable manifest", ErrOwnership)
		}
	}
	if count != 1 || result.Magic != "npm3" || result.Owner != owner || result.Version == "" {
		return result, fmt.Errorf("%w: missing, ambiguous or foreign manifest", ErrOwnership)
	}
	return result, nil
}

func verifyContents(plan *Plan, m manifest) error {
	digest, err := fingerprintForVersion(plan, m.Version)
	if err != nil {
		return err
	}
	if digest != m.Digest {
		return fmt.Errorf("%w: table contents differ from durable manifest", ErrOwnership)
	}
	return nil
}

func fingerprintForVersion(plan *Plan, version string) (string, error) {
	if version == manifestVersion || version == binaryManifestVersion {
		return fingerprint(plan)
	}
	return legacyFingerprint(plan)
}

func guardPlan(config Config) *Plan { return buildPlan(config, &policy.Snapshot{}) }

func verifyContract(config Config, installed *Plan) error {
	expected := guardPlan(config)
	for _, chain := range expected.Chains {
		actual := findChain(installed, chain.Name)
		if actual == nil || !sameChain(chain, actual) {
			return fmt.Errorf("%w: incompatible hook/priority/guard chain %s", ErrOwnership, chain.Name)
		}
		if err := sameRules(expected, installed, chain.Name); err != nil {
			return err
		}
	}
	for _, set := range expected.Sets {
		if set.Set.Name != "l4" && set.Set.Name != "l6" {
			continue
		}
		if !hasSet(installed, set) {
			return fmt.Errorf("%w: local CIDR guard changed", ErrOwnership)
		}
	}
	return nil
}

func findChain(plan *Plan, name string) *nft.Chain {
	for _, chain := range plan.Chains {
		if chain.Name == name {
			return chain
		}
	}
	return nil
}

func sameChain(a, b *nft.Chain) bool {
	return chainFingerprint(a) == chainFingerprint(b)
}

func sameRules(a, b *Plan, chain string) error {
	if chain == manifestChain {
		return nil
	}
	left, right := chainRules(a, chain), chainRules(b, chain)
	if !slices.Equal(left, right) {
		return fmt.Errorf("%w: incompatible hook/guard rules in %s", ErrOwnership, chain)
	}
	return nil
}

func chainRules(plan *Plan, chain string) []string {
	var result []string
	for _, rule := range plan.Rules {
		if rule.Chain.Name == chain {
			value, _ := ruleFingerprint(rule)
			result = append(result, value)
		}
	}
	return result
}

func hasSet(plan *Plan, expected PlannedSet) bool {
	for _, actual := range plan.Sets {
		if actual.Set.Name == expected.Set.Name {
			return setFingerprint(actual) == setFingerprint(expected)
		}
	}
	return false
}

func (d *driver) Open(ctx context.Context) (dataplane.Backend, error) {
	return d.open(ctx, false)
}

// OpenHandoff trusts the coordinator's fresh predecessor coverage assertion and lock; it is not standalone-safe.
func (d *driver) OpenHandoff(ctx context.Context, predecessor dataplane.Installation) (dataplane.Backend, error) {
	if predecessor.Ownership != dataplane.InstallationCompatible || predecessor.Backend == "" || predecessor.Location == "" {
		return nil, fmt.Errorf("%w: verified compatible predecessor required", ErrOwnership)
	}
	if predecessor.Coverage != dataplane.CoverageClosed && predecessor.Coverage != dataplane.CoveragePolicy {
		return nil, fmt.Errorf("%w: predecessor must provide verified closed or policy coverage", ErrOwnership)
	}
	return d.open(ctx, true)
}

func (d *driver) open(ctx context.Context, handoff bool) (dataplane.Backend, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	installation, _, err := d.inspect(ctx)
	if err != nil {
		return nil, err
	}
	switch installation.Ownership {
	case dataplane.InstallationCompatible:
		return &backend{driver: d, fingerprint: installation.Fingerprint}, nil
	case dataplane.InstallationAbsent:
		if handoff {
			return &backend{driver: d, absent: true}, nil
		}
		return d.openGuard(ctx)
	case dataplane.InstallationIncompatible, dataplane.InstallationUnverifiable:
		return nil, fmt.Errorf("%w: %s: %s", ErrOwnership, installation.Ownership, installation.Detail)
	default:
		return nil, fmt.Errorf("%w: unknown installation state", ErrOwnership)
	}
}

func (d *driver) openGuard(ctx context.Context) (dataplane.Backend, error) {
	plan := guardPlan(d.config)
	if err := seal(plan, d.config, true); err != nil {
		return nil, err
	}
	if err := d.kernel.publish(ctx, plan, false); err != nil {
		return nil, err
	}
	m, err := readManifest(plan, d.config.Owner)
	if err != nil {
		return nil, err
	}
	return &backend{driver: d, fingerprint: m.Digest}, nil
}

func (d *driver) Cleanup(ctx context.Context, evidence dataplane.Installation) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	fresh, plan, err := d.inspect(ctx)
	if err != nil {
		return err
	}
	if evidence.Backend != d.Name() || evidence.Location != fresh.Location {
		return fmt.Errorf("%w: cleanup evidence has wrong backend/location", ErrOwnership)
	}
	if fresh.Ownership == dataplane.InstallationAbsent {
		return nil
	}
	if !cleanupVerified(evidence, fresh) {
		return fmt.Errorf("%w: cleanup requires unchanged, verified owned objects", ErrOwnership)
	}
	return d.kernel.remove(ctx, plan.Table)
}

func cleanupVerified(evidence, fresh dataplane.Installation) bool {
	owned := fresh.Ownership == dataplane.InstallationCompatible || fresh.Ownership == dataplane.InstallationIncompatible
	// Schema 1 retains the same ownership fingerprint contract, but is cleanup-only after the datatype correction.
	return owned && fresh.CleanupSafe && evidence.CleanupSafe && knownManifestVersion(fresh.Version) &&
		evidence.Version == fresh.Version && evidence.Ownership == fresh.Ownership &&
		evidence.Fingerprint != "" && evidence.Fingerprint == fresh.Fingerprint
}

func knownManifestVersion(version string) bool {
	return version == manifestVersion || version == binaryManifestVersion || version == previousManifestVersion || version == legacyManifestVersion
}
