package nftables

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
	nft "github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
	"k8s.io/apimachinery/pkg/types"
)

func testConfig() Config {
	return Config{Owner: "test", LocalPodCIDRs: []netip.Prefix{
		netip.MustParsePrefix("10.42.0.0/24"), netip.MustParsePrefix("fd42::/64"),
	}, ExclusiveLocalPodCIDRs: true, NetfilterPathGuaranteed: true}
}

func testState() dataplane.State {
	a, b := netip.MustParseAddr("10.42.0.2"), netip.MustParseAddr("fd42::2")
	peer := netip.MustParseAddr("10.43.0.2")
	return dataplane.State{PodCIDRs: testConfig().LocalPodCIDRs, Policy: &policy.Snapshot{
		Pods:      map[types.UID]policy.Pod{"pod": {UID: "pod", IdentityID: 1, ClassID: 1, Addresses: []netip.Addr{a, b}}},
		Addresses: map[netip.Addr]uint32{a: 1, b: 1, peer: 2},
		Classes: map[uint32]policy.Class{1: {
			IngressIsolated: true, EgressIsolated: true,
			Ingress: []policy.Rule{{GroupID: 1, Protocol: 6, FirstPort: 80, LastPort: 90}},
			Egress:  []policy.Rule{{GroupID: 1, Protocol: 6, NamedPortID: 1}, {Protocol: 132, FirstPort: 80, LastPort: 80}},
		}},
		Groups: map[uint32]policy.Group{1: {
			Identities: []uint32{2}, Prefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/32")},
		}},
		NamedPorts: map[policy.NamedPortKey]uint16{{IdentityID: 2, NameID: 1, Protocol: 6}: 8080},
	}}
}

func requirePlan(t *testing.T, state dataplane.State) *Plan {
	t.Helper()
	plan, err := Compile(testConfig(), state)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func TestCompileSharesIdentityMembership(t *testing.T) {
	state := testState()
	for i := 3; i < 203; i++ {
		state.Policy.Addresses[netip.AddrFrom4([4]byte{10, 43, 0, byte(i)})] = 2
	}
	for i := uint32(2); i < 102; i++ {
		state.Policy.Groups[i] = policy.Group{Identities: []uint32{2}}
	}
	plan := requirePlan(t, state)
	memberCount := 0
	for _, set := range plan.Sets {
		if isMembershipSet(set.Set.Name) {
			memberCount += set.elementCount()
		}
	}
	if got := memberCount; got != 101 {
		t.Fatalf("group identity tuples = %d, want 101 (not expanded peer IPs)", got)
	}
	if got := len(plannedSet(t, plan, "id4").Elements); got != 202 {
		t.Fatalf("global IPv4 identities = %d, want 202", got)
	}
	if got := len(plannedSet(t, plan, "named").Elements); got != 1 {
		t.Fatalf("named-port tuples = %d, want one per identity, not peer IP", got)
	}
	if plan.Counts().Rules > 80 {
		t.Fatalf("rule count depends on peer addresses/groups: %+v", plan.Counts())
	}
	before, err := fingerprint(plan)
	if err != nil {
		t.Fatal(err)
	}
	after, err := fingerprint(requirePlan(t, state))
	if err != nil || before != after {
		t.Fatalf("nondeterministic plan: %s %s %v", before, after, err)
	}
}

func plannedSet(t *testing.T, plan *Plan, name string) PlannedSet {
	t.Helper()
	for _, set := range plan.Sets {
		if set.Set.Name == name {
			return set
		}
	}
	t.Fatalf("missing set %s", name)
	return PlannedSet{}
}

func TestContractAndGuardOrdering(t *testing.T) {
	plan := requirePlan(t, testState())
	if err := seal(plan, testConfig(), false); err != nil {
		t.Fatal(err)
	}
	if err := verifyContract(testConfig(), plan); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"e4", "e6", "i4", "i6"} {
		rules := rulesIn(plan, name)
		known, ok := rules[0].Exprs[1].(*expr.Lookup)
		if !ok || !known.Invert {
			t.Fatalf("%s must reject unknown pods before conntrack", name)
		}
		if _, ok := rules[1].Exprs[0].(*expr.Ct); !ok {
			t.Fatalf("%s missing post-guard conntrack", name)
		}
	}
	for _, rule := range rulesIn(plan, "forward") {
		for _, expression := range rule.Exprs {
			if v, ok := expression.(*expr.Verdict); ok && v.Kind == expr.VerdictAccept {
				t.Fatal("forward must not ACCEPT before both local directions")
			}
		}
	}
	for _, set := range plan.Sets {
		for _, element := range set.Elements {
			if element.VerdictData != nil && element.VerdictData.Kind != expr.VerdictGoto {
				t.Fatal("dispatch must tail-call to resume the root after class RETURN")
			}
		}
	}
	findChain(plan, "forward").Priority = nft.ChainPriorityRef(0)
	if err := verifyContract(testConfig(), plan); err == nil {
		t.Fatal("adopted altered hook priority")
	}
}

func rulesIn(plan *Plan, chain string) []*nft.Rule {
	var result []*nft.Rule
	for _, rule := range plan.Rules {
		if rule.Chain.Name == chain {
			result = append(result, rule)
		}
	}
	return result
}

func TestPrefixRangesPreserveExceptAndMaxAddress(t *testing.T) {
	input := []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/25"), netip.MustParsePrefix("192.0.2.128/26"),
		netip.MustParsePrefix("192.0.2.0/26"), netip.MustParsePrefix("192.0.2.224/27"),
	}
	got := ranges(input, 4)
	want := []addressRange{
		{netip.MustParseAddr("192.0.2.0"), netip.MustParseAddr("192.0.2.191")},
		{netip.MustParseAddr("192.0.2.224"), netip.MustParseAddr("192.0.2.255")},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("ranges %v want %v", got, want)
	}
	for _, text := range []string{"0.0.0.0/0", "::/0"} {
		prefix := netip.MustParsePrefix(text)
		r := ranges([]netip.Prefix{prefix}, familyOf(prefix.Addr()))
		if len(r) != 1 || r[0].last.Next().IsValid() {
			t.Fatalf("universal prefix %s = %v", text, r)
		}
	}
}

func TestConstructorAndSnapshotValidation(t *testing.T) {
	configs := map[string]func(*Config){
		"owner":     func(c *Config) { c.Owner = "../foreign" },
		"exclusive": func(c *Config) { c.ExclusiveLocalPodCIDRs = false },
		"path":      func(c *Config) { c.NetfilterPathGuaranteed = false },
		"overlap":   func(c *Config) { c.LocalPodCIDRs = append(c.LocalPodCIDRs, c.LocalPodCIDRs[0]) },
		"unmasked":  func(c *Config) { c.LocalPodCIDRs[0] = netip.MustParsePrefix("10.42.0.1/24") },
		"mapped":    func(c *Config) { c.LocalPodCIDRs[0] = netip.MustParsePrefix("::ffff:10.42.0.0/120") },
		"all":       func(c *Config) { c.LocalPodCIDRs[0] = netip.MustParsePrefix("0.0.0.0/0") },
	}
	for name, mutate := range configs {
		t.Run(name, func(t *testing.T) {
			config := testConfig()
			mutate(&config)
			if _, err := NewDriver(config); err == nil {
				t.Fatal("accepted invalid configuration")
			}
		})
	}
	states := map[string]func(*dataplane.State){
		"nil":             func(s *dataplane.State) { s.Policy = nil },
		"live CIDRs":      func(s *dataplane.State) { s.PodCIDRs = nil },
		"host collision":  func(s *dataplane.State) { s.HostAddresses = []netip.Addr{netip.MustParseAddr("10.42.0.2")} },
		"unknown class":   func(s *dataplane.State) { delete(s.Policy.Classes, 1) },
		"unknown local":   func(s *dataplane.State) { delete(s.Policy.Addresses, netip.MustParseAddr("10.42.0.2")) },
		"universal group": func(s *dataplane.State) { s.Policy.Groups[0] = policy.Group{Identities: []uint32{2}} },
		"protocol":        func(s *dataplane.State) { s.Policy.Classes[1] = policy.Class{Ingress: []policy.Rule{{Protocol: 1}}} },
		"port range": func(s *dataplane.State) {
			s.Policy.Classes[1] = policy.Class{Ingress: []policy.Rule{{Protocol: 6, FirstPort: 90, LastPort: 80}}}
		},
	}
	for name, mutate := range states {
		t.Run(name, func(t *testing.T) {
			state := testState()
			mutate(&state)
			if _, err := Compile(testConfig(), state); err == nil {
				t.Fatal("accepted invalid state")
			}
		})
	}
}

type memoryKernel struct {
	plan   *Plan
	writes int
	fail   bool
}

var errInjectedPublication = errors.New("injected atomic publication failure")

func (k *memoryKernel) read(ctx context.Context, _ string) (*Plan, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("memory read: %w", err)
	}
	return k.plan, nil
}

func (k *memoryKernel) publish(ctx context.Context, plan *Plan, replace bool) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("memory publish: %w", err)
	}
	if k.fail {
		return errInjectedPublication
	}
	if !replace && k.plan != nil {
		return fmt.Errorf("memory exclusive create: %w", unix.EEXIST)
	}
	if replace && k.plan == nil {
		return fmt.Errorf("memory replace missing table: %w", unix.ENOENT)
	}
	k.plan, k.writes = plan, k.writes+1
	return nil
}

func (k *memoryKernel) remove(ctx context.Context, _ *nft.Table) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("memory remove: %w", err)
	}
	k.plan, k.writes = nil, k.writes+1
	return nil
}

func TestMemoryLifecycle(t *testing.T) {
	ctx := context.Background()
	k := &memoryKernel{}
	d := &driver{config: testConfig(), kernel: k}
	before, err := d.Inspect(ctx)
	requireCleanupSafety(t, before, false)
	if err != nil || before.Ownership != dataplane.InstallationAbsent || before.Coverage != dataplane.CoverageNone || k.writes != 0 {
		t.Fatalf("inspection mutated absent state: %+v %v", before, err)
	}
	b, err := d.Open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	guard, err := d.Inspect(ctx)
	requireCleanupSafety(t, guard, true)
	if err != nil || guard.Ownership != dataplane.InstallationCompatible || guard.Coverage != dataplane.CoverageClosed {
		t.Fatalf("guard inspection: %+v %v", guard, err)
	}
	if applyErr := b.Apply(ctx, testState()); applyErr != nil {
		t.Fatal(applyErr)
	}
	good, _ := d.Inspect(ctx)
	requireCleanupSafety(t, good, true)
	if good.Coverage != dataplane.CoveragePolicy {
		t.Fatalf("published policy coverage: %+v", good)
	}
	k.fail = true
	if failErr := b.FailClosed(ctx); failErr == nil {
		t.Fatal("injected failure not surfaced")
	}
	still, _ := d.Inspect(ctx)
	if good.Fingerprint != still.Fingerprint {
		t.Fatal("failed transaction replaced last-good policy")
	}
	k.fail = false
	if cleanupErr := d.Cleanup(ctx, guard); !errors.Is(cleanupErr, ErrOwnership) {
		t.Fatalf("stale cleanup evidence accepted: %v", cleanupErr)
	}
	memoryAdoptionAndCleanup(t, d, b, k)
}

func memoryAdoptionAndCleanup(t *testing.T, d *driver, b dataplane.Backend, k *memoryKernel) {
	t.Helper()
	ctx := context.Background()
	writes := k.writes
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	adopted, err := d.Open(ctx)
	if err != nil || k.writes != writes {
		t.Fatalf("adoption rewrote last-good policy: %v", err)
	}
	if err := adopted.FailClosed(ctx); err != nil {
		t.Fatal(err)
	}
	fresh, _ := d.Inspect(ctx)
	if err := d.Cleanup(ctx, fresh); err != nil || k.plan != nil {
		t.Fatalf("cleanup: %v", err)
	}
}

func TestHandoffAndForeignOwnership(t *testing.T) {
	ctx := context.Background()
	k := &memoryKernel{}
	d := &driver{config: testConfig(), kernel: k}
	predecessor := dataplane.Installation{
		Backend: "ebpf", Location: "/pins", Ownership: dataplane.InstallationCompatible, Coverage: dataplane.CoveragePolicy,
	}
	b, err := d.OpenHandoff(ctx, predecessor)
	if err != nil || k.writes != 0 {
		t.Fatalf("handoff must defer target guard: %v", err)
	}

	k.fail = true
	if err := b.Apply(ctx, testState()); err == nil || k.plan != nil {
		t.Fatal("failed handoff publication created partial policy")
	}
	k.fail = false
	if err := b.Apply(ctx, testState()); err != nil {
		t.Fatal(err)
	}
	original, _ := d.Inspect(ctx)
	k.plan.Rules = append(k.plan.Rules, &nft.Rule{
		Chain: findChain(k.plan, "forward"), Table: k.plan.Table, Exprs: []expr.Any{verdict(expr.VerdictReturn)},
	})
	foreign, _ := d.Inspect(ctx)
	requireCleanupSafety(t, foreign, false)
	if foreign.Ownership != dataplane.InstallationUnverifiable {
		t.Fatalf("foreign addition: %+v", foreign)
	}
	for name, op := range map[string]func() error{
		"open":        func() error { _, err := d.Open(ctx); return err },
		"apply":       func() error { return b.Apply(ctx, testState()) },
		"fail closed": func() error { return b.FailClosed(ctx) },
		"cleanup":     func() error { return d.Cleanup(ctx, original) },
	} {
		t.Run(name, func(t *testing.T) {
			if err := op(); !errors.Is(err, ErrOwnership) {
				t.Fatalf("foreign ownership was not refused: %v", err)
			}
		})
	}
}

func TestHandoffRequiresCoverage(t *testing.T) {
	for _, coverage := range []dataplane.Coverage{"", dataplane.CoverageNone, dataplane.CoverageClosed, dataplane.CoveragePolicy} {
		t.Run(string(coverage), func(t *testing.T) {
			k := &memoryKernel{}
			d := &driver{config: testConfig(), kernel: k}
			predecessor := dataplane.Installation{
				Backend: "ebpf", Location: "/retiring-or-active", Ownership: dataplane.InstallationCompatible, Coverage: coverage,
			}
			b, err := d.OpenHandoff(context.Background(), predecessor)
			active := coverage == dataplane.CoverageClosed || coverage == dataplane.CoveragePolicy
			if active {
				if err != nil || b == nil {
					t.Fatalf("verified active coverage refused: %v", err)
				}
			} else if !errors.Is(err, ErrOwnership) || b != nil {
				t.Fatalf("compatible non-enforcing remnant accepted: %v", err)
			}
			if k.plan != nil || k.writes != 0 {
				t.Fatal("handoff validation mutated absent target")
			}
		})
	}
}

func requireCleanupSafety(t *testing.T, installation dataplane.Installation, want bool) {
	t.Helper()
	if installation.CleanupSafe != want {
		t.Fatalf("cleanup safety = %t, want %t: %+v", installation.CleanupSafe, want, installation)
	}
}

func TestManifestAndIncompatibleCIDRs(t *testing.T) {
	d := &driver{config: testConfig(), kernel: &memoryKernel{}}
	ctx := context.Background()
	if _, err := d.Open(ctx); err != nil {
		t.Fatal(err)
	}
	d.config.LocalPodCIDRs = []netip.Prefix{netip.MustParsePrefix("10.44.0.0/24")}
	result, err := d.Inspect(ctx)
	requireCleanupSafety(t, result, true)
	if err != nil || result.Ownership != dataplane.InstallationIncompatible {
		t.Fatalf("changed CIDRs: %+v %v", result, err)
	}
	if _, err := d.Open(ctx); !errors.Is(err, ErrOwnership) {
		t.Fatal("adopted incompatible CIDRs", err)
	}
	if err := d.Cleanup(ctx, result); err != nil {
		t.Fatal("exact verified incompatible cleanup", err)
	}
	for _, owner := range []string{"a", "abcdefghijklmnopqrstuv0123456789"} {
		c := testConfig()
		c.Owner = owner
		plan := guardPlan(c)
		if err := seal(plan, c, true); err != nil {
			t.Fatalf("valid owner %s manifest: %v", owner, err)
		}
	}
}
