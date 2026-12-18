package nftables

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
	nft "github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

type beforePublicationKernel struct {
	kernel
	before func(context.Context) error
}

func (k *beforePublicationKernel) publish(ctx context.Context, plan *Plan, replace bool) error {
	if k.before != nil {
		before := k.before
		k.before = nil
		if err := before(ctx); err != nil {
			return err
		}
	}
	return k.kernel.publish(ctx, plan, replace)
}

func TestDeletedTableRecovery(t *testing.T) {
	d := &driver{config: testConfig(), kernel: &memoryKernel{}}
	b, err := d.Open(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	assertDeletedTableRecovery(t, d, b)
	assertForeignRecoveryRefusal(t, d, b)
	assertRecoveryCreateRace(t, d, b)
}

func assertDeletedTableRecovery(t *testing.T, d *driver, b dataplane.Backend) {
	t.Helper()
	ctx := context.Background()
	if err := b.Apply(ctx, testState()); err != nil {
		t.Fatal(err)
	}
	for _, closed := range []bool{false, true} {
		removeTestTable(t, d.kernel)
		if err := recoveryPublication(ctx, b, closed); err != nil {
			t.Fatalf("closed=%t: absent-table recovery failed: %v", closed, err)
		}
		installed, err := d.Inspect(ctx)
		if err != nil || installed.Ownership != dataplane.InstallationCompatible || !installed.CleanupSafe {
			t.Fatalf("closed=%t: recovered table not verified: %+v %v", closed, installed, err)
		}
		want := dataplane.CoveragePolicy
		if closed {
			want = dataplane.CoverageClosed
		}
		if installed.Coverage != want {
			t.Fatalf("closed=%t: recovered coverage %s, want %s", closed, installed.Coverage, want)
		}
		t.Logf("deleted live table: closed=%t recovery verified coverage=%s", closed, installed.Coverage)
	}
}

func removeTestTable(t *testing.T, k kernel) {
	t.Helper()
	ctx := context.Background()
	plan, err := k.read(ctx, tableName(testConfig()))
	if err != nil || plan == nil {
		t.Fatalf("missing test table: %v", err)
	}
	if removeErr := k.remove(ctx, plan.Table); removeErr != nil {
		t.Fatal(removeErr)
	}
}

func foreignRecoveryPlan() *Plan {
	table := &nft.Table{Name: tableName(testConfig()), Family: nft.TableFamilyINet}
	chain := &nft.Chain{Name: "foreign_preserve", Table: table}
	return &Plan{Table: table, Chains: []*nft.Chain{chain}, Rules: []*nft.Rule{{
		Table: table, Chain: chain, Exprs: []expr.Any{verdict(expr.VerdictReturn)}, UserData: []byte("foreign-state"),
	}}}
}

func recoveryPublication(ctx context.Context, b dataplane.Backend, closed bool) error {
	var err error
	if closed {
		err = b.FailClosed(ctx)
	} else {
		err = b.Apply(ctx, testState())
	}
	if err != nil {
		return fmt.Errorf("publish recovery closed=%t: %w", closed, err)
	}
	return nil
}

func assertForeignRecoveryRefusal(t *testing.T, d *driver, b dataplane.Backend) {
	t.Helper()
	ctx := context.Background()
	removeTestTable(t, d.kernel)
	if err := d.kernel.publish(ctx, foreignRecoveryPlan(), false); err != nil {
		t.Fatal(err)
	}
	before := testKernelFingerprint(ctx, t, d.kernel)
	for _, closed := range []bool{false, true} {
		if err := recoveryPublication(ctx, b, closed); !errors.Is(err, ErrOwnership) {
			t.Fatalf("closed=%t: existing foreign table was not refused: %v", closed, err)
		}
		if after := testKernelFingerprint(ctx, t, d.kernel); before != after {
			t.Fatal("foreign table changed during refused recovery")
		}
		t.Logf("closed=%t: existing foreign table refused and unchanged", closed)
	}
	removeTestTable(t, d.kernel)
}

func assertRecoveryCreateRace(t *testing.T, d *driver, b dataplane.Backend) {
	t.Helper()
	ctx := context.Background()
	original := d.kernel
	for _, closed := range []bool{false, true} {
		var before string
		d.kernel = &beforePublicationKernel{kernel: original, before: func(ctx context.Context) error {
			if err := original.publish(ctx, foreignRecoveryPlan(), false); err != nil {
				return err
			}
			before = testKernelFingerprint(ctx, t, original)
			return nil
		}}
		err := recoveryPublication(ctx, b, closed)
		d.kernel = original
		if !errors.Is(err, unix.EEXIST) {
			t.Fatalf("closed=%t: exclusive creation did not reject racing foreign table: %v", closed, err)
		}
		if after := testKernelFingerprint(ctx, t, original); before != after {
			t.Fatal("racing foreign table was changed by aborted recovery transaction")
		}
		t.Logf("closed=%t: foreign TOCTOU returned EEXIST and preserved complete fingerprint", closed)
		removeTestTable(t, original)
	}
	if err := b.FailClosed(ctx); err != nil {
		t.Fatalf("recovery remained wedged after a failed exclusive create: %v", err)
	}
}

func testKernelFingerprint(ctx context.Context, t *testing.T, k kernel) string {
	t.Helper()
	plan, err := k.read(ctx, tableName(testConfig()))
	if err != nil || plan == nil {
		t.Fatalf("read test fingerprint: %v", err)
	}
	value, err := fingerprint(plan)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func TestDeletedRecoveryFailureCanRetry(t *testing.T) {
	ctx := context.Background()
	k := &memoryKernel{}
	d := &driver{config: testConfig(), kernel: k}
	b, err := d.Open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	removeTestTable(t, k)
	k.fail = true
	if applyErr := b.Apply(ctx, testState()); !errors.Is(applyErr, errInjectedPublication) || k.plan != nil {
		t.Fatalf("failed recovery did not preserve absence: %v", applyErr)
	}
	k.fail = false
	if recoverErr := b.FailClosed(ctx); recoverErr != nil {
		t.Fatalf("cannot retry failed recovery: %v", recoverErr)
	}
}

type lostAckKernel struct {
	kernel
	lose bool
}

func (k *lostAckKernel) publish(ctx context.Context, plan *Plan, replace bool) error {
	if err := k.kernel.publish(ctx, plan, replace); err != nil {
		return err
	}
	if k.lose {
		k.lose = false
		return errInjectedPublication
	}
	return nil
}

func TestLostAcknowledgementCanStillInstallClosedGuard(t *testing.T) {
	k := &lostAckKernel{kernel: &memoryKernel{}}
	d := &driver{config: testConfig(), kernel: k}
	b, err := d.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	k.lose = true
	if applyErr := b.Apply(t.Context(), testState()); !errors.Is(applyErr, errInjectedPublication) {
		t.Fatal("lost acknowledgement did not surface", applyErr)
	}
	if guardErr := b.FailClosed(t.Context()); guardErr != nil {
		t.Fatal("verified committed intent prevented fail-closed recovery", guardErr)
	}
	installed, err := d.Inspect(t.Context())
	if err != nil || installed.Ownership != dataplane.InstallationCompatible || installed.Coverage != dataplane.CoverageClosed {
		t.Fatal("lost ACK recovery did not close the guard", installed, err)
	}
}
