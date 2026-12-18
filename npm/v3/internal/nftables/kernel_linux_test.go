//go:build linux

package nftables

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
	nft "github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

// Kernel tests enter a fresh namespace before opening any netlink socket, even inside network=none Docker.
func isolatedKernel(t *testing.T) {
	t.Helper()
	if os.Getenv("NPM_NFTABLES_KERNEL_TEST") != "1" {
		t.Skip("set NPM_NFTABLES_KERNEL_TEST=1 in a privileged isolated test container")
	}
	original, err := os.Open("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		runtime.UnlockOSThread()
		_ = original.Close()
		t.Fatalf("isolated network namespace required: %v", err)
	}
	t.Cleanup(func() {
		err := unix.Setns(int(original.Fd()), unix.CLONE_NEWNET)
		_ = original.Close()
		if err != nil {
			t.Fatalf("restore original network namespace: %v", err)
		}
		runtime.UnlockOSThread()
	})
}

func TestKernelLifecycle(t *testing.T) {
	isolatedKernel(t)
	ctx := context.Background()
	lifecycle, err := NewDriver(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	d := lifecycle.(*driver)
	absent, err := d.Inspect(ctx)
	if err != nil || absent.Ownership != dataplane.InstallationAbsent || absent.Coverage != dataplane.CoverageNone {
		t.Fatalf("absent: %+v %v", absent, err)
	}
	b, err := d.Open(ctx)
	if err != nil {
		t.Fatal("create dual-stack guard", err)
	}
	t.Cleanup(func() { _ = b.Close() })
	guard, err := d.Inspect(ctx)
	if err != nil || guard.Ownership != dataplane.InstallationCompatible || guard.Coverage != dataplane.CoverageClosed {
		t.Fatalf("native guard cannot be verified: %+v %v", guard, err)
	}
	b = kernelAdoption(t, d, b)
	kernelForeignRefusal(t, d, b)
}

func kernelAdoption(t *testing.T, d *driver, b dataplane.Backend) dataplane.Backend {
	t.Helper()
	ctx := context.Background()
	if err := b.Apply(ctx, testState()); err != nil {
		t.Fatal("publish identity/prefix/port/vmap rules", err)
	}
	good, err := d.Inspect(ctx)
	if err != nil || good.Ownership != dataplane.InstallationCompatible || good.Coverage != dataplane.CoveragePolicy {
		logKernelDifference(t, d)
		t.Fatalf("policy: %+v %v", good, err)
	}
	if closeErr := b.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	b, err = d.Open(ctx)
	if err != nil {
		t.Fatal("verified adoption", err)
	}
	t.Cleanup(func() { _ = b.Close() })
	after, _ := d.Inspect(ctx)
	if good.Fingerprint != after.Fingerprint {
		t.Fatal("close/open replaced last-good enforcement")
	}
	assertKernelRollback(t, d, good)
	return b
}

func logKernelDifference(t *testing.T, d *driver) {
	t.Helper()
	actual, err := d.kernel.read(context.Background(), tableName(d.config))
	if err != nil {
		t.Fatal(err)
	}
	expected := requirePlan(t, testState())
	for _, set := range expected.Sets {
		for _, other := range actual.Sets {
			if set.Set.Name == other.Set.Name && binarySetFingerprint(set) != binarySetFingerprint(other) {
				t.Logf("set %s expected %s actual %s; expectedMetadata=%+v actualMetadata=%+v",
					set.Set.Name, setFingerprint(set), setFingerprint(other), set.Set, other.Set)
			}
		}
	}
	for _, chain := range expected.Chains {
		if !sameChain(chain, findChain(actual, chain.Name)) {
			t.Logf("chain %s differs", chain.Name)
		}
		left, right := rulesIn(expected, chain.Name), rulesIn(actual, chain.Name)
		for i := range left {
			x, _ := ruleFingerprint(left[i])
			y, _ := ruleFingerprint(right[i])
			if x != y {
				t.Logf("chain %s rule %d differs expected %#v actual %#v", chain.Name, i, left[i].Exprs, right[i].Exprs)
				for j := range left[i].Exprs {
					t.Logf("expression %d expected %+v actual %+v", j, left[i].Exprs[j], right[i].Exprs[j])
				}
			}
		}
	}
}

func kernelForeignRefusal(t *testing.T, d *driver, b dataplane.Backend) {
	t.Helper()
	ctx := context.Background()
	if err := b.FailClosed(ctx); err != nil {
		t.Fatal("native fail-closed", err)
	}
	evidence, _ := d.Inspect(ctx)
	if err := d.Cleanup(ctx, evidence); err != nil {
		t.Fatal("exact cleanup", err)
	}
	conn := &nft.Conn{}
	conn.CreateTable(&nft.Table{Name: tableName(testConfig()), Family: nft.TableFamilyINet})
	if err := conn.Flush(); err != nil {
		t.Fatal(err)
	}
	foreign, err := d.Inspect(ctx)
	requireCleanupSafety(t, foreign, false)
	if err != nil || foreign.Ownership != dataplane.InstallationUnverifiable {
		t.Fatalf("foreign table: %+v %v", foreign, err)
	}
	if _, err := d.Open(ctx); !errors.Is(err, ErrOwnership) {
		t.Fatalf("open foreign: %v", err)
	}
	if err := d.Cleanup(ctx, evidence); !errors.Is(err, ErrOwnership) {
		t.Fatalf("cleanup foreign: %v", err)
	}
	foreignStill, _ := d.Inspect(ctx)
	if foreignStill.Ownership != dataplane.InstallationUnverifiable {
		t.Fatal("foreign table was mutated")
	}
}

func assertKernelRollback(t *testing.T, d *driver, before dataplane.Installation) {
	t.Helper()
	plan := requirePlan(t, testState())
	plan.Rules = append(plan.Rules, &nft.Rule{
		Table: plan.Table, Chain: findChain(plan, "forward"),
		Exprs: []expr.Any{jump("missing_chain_causes_atomic_rollback")},
	})
	if err := seal(plan, d.config, false); err != nil {
		t.Fatal(err)
	}
	if err := d.kernel.publish(context.Background(), plan, true); err == nil {
		t.Fatal("kernel accepted an invalid transaction")
	}
	after, err := d.Inspect(context.Background())
	if err != nil || after.Ownership != dataplane.InstallationCompatible || after.Fingerprint != before.Fingerprint {
		t.Fatalf("dual-family rollback failed: %+v %v", after, err)
	}
	t.Log("invalid replacement transaction rolled back; live dual-family fingerprint unchanged")
}

func TestKernelHandoff(t *testing.T) {
	isolatedKernel(t)
	ctx := context.Background()
	lifecycle, err := NewDriver(testConfig())
	if err != nil {
		t.Fatal(err)
	}

	d := lifecycle.(*driver)
	b, err := d.OpenHandoff(ctx, dataplane.Installation{
		Backend: "ebpf", Location: "/verified/pins", Ownership: dataplane.InstallationCompatible, Coverage: dataplane.CoveragePolicy,
	})
	if err != nil {
		t.Fatal(err)
	}
	absent, err := d.Inspect(ctx)
	if err != nil || absent.Ownership != dataplane.InstallationAbsent || absent.Coverage != dataplane.CoverageNone {
		t.Fatalf("handoff created a blackout guard: %+v %v", absent, err)
	}
	t.Cleanup(func() { _ = b.Close() })
	if applyErr := b.Apply(ctx, testState()); applyErr != nil {
		t.Fatal(applyErr)
	}
	installed, err := d.Inspect(ctx)
	if err != nil || installed.Ownership != dataplane.InstallationCompatible || installed.Coverage != dataplane.CoveragePolicy {
		t.Fatalf("handoff policy: %+v %v", installed, err)
	}
	if cleanupErr := d.Cleanup(ctx, installed); cleanupErr != nil {
		t.Fatal(cleanupErr)
	}
}

func TestKernelPrefixAndChunkedSets(t *testing.T) {
	isolatedKernel(t)
	ctx := context.Background()
	lifecycle, err := NewDriver(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	d := lifecycle.(*driver)
	b, err := d.Open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	state := testState()
	state.Policy.Groups[1] = policy.Group{
		Prefixes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
	}
	t.Cleanup(func() { _ = b.Close() })
	for i := uint32(1); i <= 2500; i++ {
		address := netip.MustParseAddr(fmt.Sprintf("2001:db8::%x", i))
		state.Policy.Addresses[address] = i
	}
	if applyErr := b.Apply(ctx, state); applyErr != nil {
		t.Fatal("publish universal prefixes and chunked identity map", applyErr)
	}
	installed, err := d.Inspect(ctx)
	if err != nil || installed.Ownership != dataplane.InstallationCompatible {
		t.Fatalf("prefix/scale adoption: %+v %v", installed, err)
	}
	if cleanupErr := d.Cleanup(ctx, installed); cleanupErr != nil {
		t.Fatal(cleanupErr)
	}
}

func TestKernelLegacySchemaMigration(t *testing.T) {
	isolatedKernel(t)
	lifecycle, err := NewDriver(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	d := lifecycle.(*driver)
	assertLegacyMigration(t, d)
	if _, openErr := d.Open(context.Background()); openErr != nil {
		t.Fatal("create current-schema guard after explicit cleanup", openErr)
	}
	installed, err := d.Inspect(context.Background())
	if err != nil || installed.Ownership != dataplane.InstallationCompatible || installed.Version != manifestVersion {
		t.Fatalf("current-schema adoption: %+v %v", installed, err)
	}
}

func TestKernelForeignObjectsAndFamilies(t *testing.T) {
	isolatedKernel(t)
	ctx := context.Background()
	lifecycle, err := NewDriver(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	d := lifecycle.(*driver)
	if _, openErr := d.Open(ctx); openErr != nil {
		t.Fatal(openErr)
	}
	evidence, _ := d.Inspect(ctx)
	conn := &nft.Conn{}
	conn.AddObject(&nft.CounterObj{Table: &nft.Table{Name: tableName(d.config), Family: nft.TableFamilyINet}, Name: "foreign_counter"})
	if flushErr := conn.Flush(); flushErr != nil {
		t.Fatal(flushErr)
	}
	foreign, inspectErr := d.Inspect(ctx)
	if inspectErr != nil || foreign.Ownership != dataplane.InstallationUnverifiable {
		t.Fatalf("foreign object accepted: %+v %v", foreign, inspectErr)
	}
	if _, openErr := d.Open(ctx); !errors.Is(openErr, ErrOwnership) {
		t.Fatalf("open accepted a classified foreign object: %v", openErr)
	}
	if cleanupErr := d.Cleanup(ctx, evidence); !errors.Is(cleanupErr, ErrOwnership) {
		t.Fatalf("cleanup deleted a foreign named object: %v", cleanupErr)
	}
	conn.CreateTable(&nft.Table{Name: tableName(d.config), Family: nft.TableFamilyIPv4})
	if flushErr := conn.Flush(); flushErr != nil {
		t.Fatal(flushErr)
	}
	foreign, inspectErr = d.Inspect(ctx)
	if inspectErr != nil || foreign.Ownership != dataplane.InstallationUnverifiable {
		t.Fatalf("same-name foreign family accepted: %+v %v", foreign, inspectErr)
	}
	if _, openErr := d.Open(ctx); !errors.Is(openErr, ErrOwnership) {
		t.Fatalf("open accepted a classified foreign table family: %v", openErr)
	}
	t.Log("foreign objects/families return classified evidence with nil Inspect error; Open/Cleanup remain refused")
}
