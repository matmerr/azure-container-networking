//go:build linux

package nftables

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
	nft "github.com/google/nftables"
)

func openIncrementalKernel(t *testing.T) (*driver, *backend) {
	t.Helper()
	isolatedKernel(t)
	d := &driver{config: testConfig(), kernel: nativeKernel{}}
	enforcer, err := d.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	b := enforcer.(*backend)
	t.Cleanup(func() { _ = b.Close() })
	if applyErr := b.Apply(t.Context(), testState()); applyErr != nil {
		t.Fatal(applyErr)
	}
	return d, b
}

func changedSetState() dataplane.State {
	state := testState()
	state.Policy.Addresses[netip.MustParseAddr("10.43.0.2")] = 3
	group := state.Policy.Groups[1]
	group.Identities = []uint32{3}
	group.Prefixes = []netip.Prefix{netip.MustParsePrefix("192.0.2.128/25"), netip.MustParsePrefix("2001:db8::/32")}
	state.Policy.Groups[1] = group
	delete(state.Policy.NamedPorts, policy.NamedPortKey{IdentityID: 2, NameID: 1, Protocol: 6})
	state.Policy.NamedPorts[policy.NamedPortKey{IdentityID: 3, NameID: 1, Protocol: 6}] = 9090
	return state
}

func TestKernelDeltaIdentityPrefixAndNamedPort(t *testing.T) {
	d, b := openIncrementalKernel(t)
	if err := b.Apply(t.Context(), changedSetState()); err != nil {
		t.Fatal(err)
	}
	if metrics := b.PublicationMetrics(); metrics.Mode != modeDelta || metrics.Added == 0 || metrics.Removed == 0 || metrics.Readback != 0 {
		t.Fatal("data-only changes did not use an atomic delta", metrics)
	}
	installed, err := d.Inspect(t.Context())
	if err != nil || installed.Ownership != dataplane.InstallationCompatible {
		t.Fatal("atomic identity/prefix/port change failed full verification", installed, err)
	}
	if applyErr := b.Apply(t.Context(), testState()); applyErr != nil {
		t.Fatal("second delta could not reuse the manifest handle", applyErr)
	}
	if b.PublicationMetrics().Mode != modeDelta {
		t.Fatal("reverse data-only change did not remain incremental", b.PublicationMetrics())
	}
}

func TestKernelDeltaFailureRollsBackMembersAndManifest(t *testing.T) {
	d, b := openIncrementalKernel(t)
	next := requirePlan(t, changedSetState())
	if err := seal(next, d.config, false); err != nil {
		t.Fatal(err)
	}
	delta, err := planDelta(b.cached, next, b.manifestHandle)
	if err != nil || delta == nil {
		t.Fatal("missing data-only delta", err)
	}
	missing := &nft.Set{Table: next.Table, Name: "missing_set_aborts_whole_delta"}
	delta.sets = append(delta.sets, setChange{add: PlannedSet{Set: missing, Elements: []nft.SetElement{{Key: u32(1)}}}})
	before := testKernelFingerprint(t.Context(), t, d.kernel)
	if publishErr := (nativeKernel{}).publishDelta(t.Context(), delta, b.generation); publishErr == nil {
		t.Fatal("kernel accepted a delta referencing a missing set")
	}
	if after := testKernelFingerprint(t.Context(), t, d.kernel); after != before {
		t.Fatal("failed delta partially changed members, identities, ports or manifest")
	}
}

type interruptedDeltaKernel struct {
	nativeKernel
	before func(context.Context) error
	lose   bool
}

func (k *interruptedDeltaKernel) publishDelta(ctx context.Context, delta *publicationDelta, generation uint32) error {
	if k.before != nil {
		before := k.before
		k.before = nil
		if err := before(ctx); err != nil {
			return fmt.Errorf("inject unrelated generation change: %w", err)
		}
	}
	if err := k.nativeKernel.publishDelta(ctx, delta, generation); err != nil {
		return err
	}
	if k.lose {
		k.lose = false
		return errInjectedPublication
	}
	return nil
}

func TestKernelUnrelatedGenerationRaceRetriesWithoutQuarantine(t *testing.T) {
	d, b := openIncrementalKernel(t)
	d.kernel = &interruptedDeltaKernel{before: func(context.Context) error {
		conn := &nft.Conn{}
		conn.AddTable(&nft.Table{Name: "unrelated_commit_between_check_and_write", Family: nft.TableFamilyINet})
		if err := conn.Flush(); err != nil {
			return fmt.Errorf("commit unrelated generation change: %w", err)
		}
		return nil
	}}
	if err := b.Apply(t.Context(), changedSetState()); err != nil {
		t.Fatal("unrelated generation race did not retry safely", err)
	}
	if metrics := b.PublicationMetrics(); !metrics.Success || metrics.Mode != modeDelta || metrics.Readback != 0 {
		t.Fatal("generation retry performed unnecessary full verification", metrics)
	}
}

func TestKernelLostDeltaAckCanStillFailClosed(t *testing.T) {
	d, b := openIncrementalKernel(t)
	d.kernel = &interruptedDeltaKernel{lose: true}
	if err := b.Apply(t.Context(), changedSetState()); !errors.Is(err, errInjectedPublication) {
		t.Fatal("lost delta acknowledgement did not surface", err)
	}
	if err := b.FailClosed(t.Context()); err != nil {
		t.Fatal("uncertain committed delta prevented verified quarantine", err)
	}
	installed, err := d.Inspect(t.Context())
	if err != nil || installed.Ownership != dataplane.InstallationCompatible || installed.Coverage != dataplane.CoverageClosed {
		t.Fatal("failed delta acknowledgement did not recover closed", installed, err)
	}
}
