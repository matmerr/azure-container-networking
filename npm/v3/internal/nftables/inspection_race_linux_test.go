//go:build linux

package nftables

import (
	"context"
	"fmt"
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
	nft "github.com/google/nftables"
)

type concurrentInspectionKernel struct {
	nativeKernel
	commits int
}

func (k *concurrentInspectionKernel) read(ctx context.Context, table string) (*Plan, error) {
	plan, err := k.nativeKernel.read(ctx, table)
	if err != nil {
		return nil, err
	}
	k.commits++
	conn := &nft.Conn{}
	conn.AddTable(&nft.Table{Name: fmt.Sprintf("unrelated_during_dump_%d", k.commits), Family: nft.TableFamilyINet})
	if err := conn.Flush(); err != nil {
		return nil, fmt.Errorf("commit unrelated inspection race: %w", err)
	}
	return plan, nil
}

func TestKernelInspectionAndGuardSurviveUnrelatedCommits(t *testing.T) {
	d, b := openIncrementalKernel(t)
	d.kernel = &concurrentInspectionKernel{}
	b.monitor.fail(errInjectedPublication)
	if err := b.Apply(t.Context(), changedSetState()); err != nil {
		t.Fatal("unrelated commit invalidated stable owned-table inspection", err)
	}
	b.monitor.fail(errInjectedPublication)
	if err := b.FailClosed(t.Context()); err != nil {
		t.Fatal("unrelated inspection commit prevented quarantine", err)
	}
	installed, err := d.Inspect(t.Context())
	if err != nil || installed.Ownership != dataplane.InstallationCompatible || installed.Coverage != dataplane.CoverageClosed {
		t.Fatal("quarantine did not survive unrelated commits", installed, err)
	}
}

func TestKernelAbortedUnrelatedBatchRegainsFastPath(t *testing.T) {
	d, b := openIncrementalKernel(t)
	before, err := (nativeKernel{}).generation(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	conn := &nft.Conn{}
	conn.AddChain(&nft.Chain{Name: "invalid_aborted_chain", Table: &nft.Table{Name: "nonexistent_table", Family: nft.TableFamilyINet}})
	if flushErr := conn.Flush(); flushErr == nil {
		t.Fatal("invalid unrelated batch committed")
	}
	after, err := (nativeKernel{}).generation(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("aborted unrelated batch generation before=%d after=%d", before, after)
	if applyErr := b.Apply(t.Context(), changedSetState()); applyErr != nil {
		t.Fatal("aborted unrelated batch prevented recovery", applyErr)
	}
	if applyErr := b.Apply(t.Context(), testState()); applyErr != nil {
		t.Fatal("verified stream did not regain its fast path", applyErr)
	}
	if metrics := b.PublicationMetrics(); metrics.Mode != modeDelta || metrics.Readback != 0 {
		t.Fatal("aborted batch permanently disabled verified fast publication", metrics)
	}
	installed, err := d.Inspect(t.Context())
	if err != nil || installed.Ownership != dataplane.InstallationCompatible {
		t.Fatal(installed, err)
	}
}

func TestKernelCloseJoinsMonitorWithoutRemovingPolicy(t *testing.T) {
	d, b := openIncrementalKernel(t)
	monitor := b.monitor
	if monitor == nil {
		t.Fatal("ownership monitor was not started")
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-monitor.done:
	default:
		t.Fatal("Close left a monitor reader running")
	}
	installed, err := d.Inspect(t.Context())
	if err != nil || installed.Ownership != dataplane.InstallationCompatible || installed.Coverage != dataplane.CoveragePolicy {
		t.Fatal("Close removed last-good enforcement", installed, err)
	}
}
