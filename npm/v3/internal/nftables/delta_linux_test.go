//go:build linux

package nftables

import (
	"context"
	"errors"
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
	nft "github.com/google/nftables"
	"golang.org/x/sys/unix"
)

func TestKernelIncrementalPublication(t *testing.T) {
	isolatedKernel(t)
	ctx := context.Background()
	d := &driver{config: testConfig(), kernel: nativeKernel{}}
	enforcer, err := d.Open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	b := enforcer.(*backend)
	defer func() { _ = b.Close() }()
	if applyErr := b.Apply(ctx, testState()); applyErr != nil {
		t.Fatal(applyErr)
	}
	state := testState()
	group := state.Policy.Groups[1]
	group.Identities = nil
	state.Policy.Groups[1] = group
	if applyErr := b.Apply(ctx, state); applyErr != nil {
		t.Fatal(applyErr)
	}
	if metrics := b.PublicationMetrics(); metrics.Mode != "delta" || metrics.Added != 0 || metrics.Removed != 1 || metrics.Readback != 0 {
		t.Fatalf("single membership did not use a verified incremental transaction: %+v", metrics)
	}
	installed, err := d.Inspect(ctx)
	if err != nil || installed.Ownership != dataplane.InstallationCompatible {
		t.Fatal("incremental publication failed full integrity verification", installed, err)
	}
	before, err := (nativeKernel{}).generation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if applyErr := b.Apply(ctx, state); applyErr != nil {
		t.Fatal(applyErr)
	}
	after, err := (nativeKernel{}).generation(ctx)
	if err != nil || before != after || b.PublicationMetrics().Mode != "noop" {
		t.Fatal("unchanged publication modified the kernel", before, after, b.PublicationMetrics(), err)
	}
}

func TestKernelGenerationPreconditionPreservesConcurrentState(t *testing.T) {
	isolatedKernel(t)
	ctx := context.Background()
	d := &driver{config: testConfig(), kernel: nativeKernel{}}
	enforcer, err := d.Open(ctx)
	if err != nil {
		t.Fatal(err)
	}

	b := enforcer.(*backend)
	defer func() { _ = b.Close() }()
	if applyErr := b.Apply(ctx, testState()); applyErr != nil {
		t.Fatal(applyErr)
	}
	next := requirePlan(t, testState())
	if sealErr := seal(next, d.config, false); sealErr != nil {
		t.Fatal(sealErr)
	}
	delta, err := planDelta(b.cached, next, b.manifestHandle)
	if err != nil || delta == nil {
		t.Fatal("missing incremental candidate", err)
	}
	conn := &nft.Conn{}
	conn.AddTable(&nft.Table{Name: "foreign_preserve", Family: nft.TableFamilyINet})
	if flushErr := conn.Flush(); flushErr != nil {
		t.Fatal(flushErr)
	}
	before := testKernelFingerprint(ctx, t, d.kernel)
	if publishErr := (nativeKernel{}).publishDelta(ctx, delta, b.generation); !errors.Is(publishErr, unix.ERESTART) && !errors.Is(publishErr, unix.EAGAIN) {
		t.Fatalf("stale generation was not refused: %v", publishErr)
	}
	if after := testKernelFingerprint(ctx, t, d.kernel); after != before {
		t.Fatal("stale transaction modified installed policy")
	}
}

func TestKernelMonitorDistinguishesForeignAndUnrelatedChanges(t *testing.T) {
	isolatedKernel(t)
	ctx := context.Background()
	d := &driver{config: testConfig(), kernel: nativeKernel{}}
	enforcer, err := d.Open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	b := enforcer.(*backend)
	defer func() { _ = b.Close() }()
	if applyErr := b.Apply(ctx, testState()); applyErr != nil {
		t.Fatal(applyErr)
	}
	conn := &nft.Conn{}
	conn.AddTable(&nft.Table{Name: "unrelated_service_proxy", Family: nft.TableFamilyINet})
	if flushErr := conn.Flush(); flushErr != nil {
		t.Fatal(flushErr)
	}
	state := testState()
	group := state.Policy.Groups[1]
	group.Identities = nil
	state.Policy.Groups[1] = group
	if applyErr := b.Apply(ctx, state); applyErr != nil {
		t.Fatal(applyErr)
	}
	if metrics := b.PublicationMetrics(); metrics.Mode != "delta" || metrics.Readback != 0 {
		t.Fatalf("unrelated table forced full readback: %+v", metrics)
	}
	table := &nft.Table{Name: tableName(d.config), Family: nft.TableFamilyINet}
	if addErr := conn.SetAddElements(&nft.Set{Table: table, Name: membershipSetName(1)}, []nft.SetElement{{Key: append(u32(9), u32(99)...)}}); addErr != nil {
		t.Fatal(addErr)
	}
	if flushErr := conn.Flush(); flushErr != nil {
		t.Fatal(flushErr)
	}
	before := testKernelFingerprint(ctx, t, d.kernel)
	if applyErr := b.Apply(ctx, state); !errors.Is(applyErr, ErrOwnership) {
		t.Fatal("foreign member mutation was not refused", applyErr)
	}
	if after := testKernelFingerprint(ctx, t, d.kernel); after != before {
		t.Fatal("foreign member changed during refused publication")
	}
}

func TestKernelMonitorLossRequiresFullReverification(t *testing.T) {
	isolatedKernel(t)
	ctx := context.Background()
	d := &driver{config: testConfig(), kernel: nativeKernel{}}
	enforcer, err := d.Open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	b := enforcer.(*backend)
	defer func() { _ = b.Close() }()
	if applyErr := b.Apply(ctx, testState()); applyErr != nil {
		t.Fatal(applyErr)
	}
	if b.monitor == nil {
		t.Fatal("native publication did not establish its ownership monitor")
	}
	b.monitor.fail(errInjectedPublication)
	if applyErr := b.Apply(ctx, testState()); applyErr != nil {
		t.Fatal(applyErr)
	}
	if b.PublicationMetrics().Readback == 0 {
		t.Fatal("lost monitoring evidence bypassed full verification")
	}
	if applyErr := b.Apply(ctx, testState()); applyErr != nil {
		t.Fatal(applyErr)
	}
	if b.PublicationMetrics().Readback != 0 {
		t.Fatal("verified monitor did not regain the fast path")
	}
}

func TestKernelPreviousFingerprintAdoption(t *testing.T) {
	isolatedKernel(t)
	assertPreviousFingerprintAdoption(t, &driver{config: testConfig(), kernel: nativeKernel{}})
}
