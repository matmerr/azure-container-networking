//go:build linux

package nftables

import (
	"os"
	"slices"
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
	nft "github.com/google/nftables"
	"github.com/google/nftables/expr"
)

func structuralState() dataplane.State {
	state := testState()
	class := state.Policy.Classes[1]
	class.Ingress, class.Egress = slices.Clone(class.Ingress), slices.Clone(class.Egress)
	class.Ingress[0].GroupID, class.Egress[0].GroupID = 7, 7
	delete(state.Policy.Classes, 1)
	state.Policy.Classes[77] = class
	state.Policy.Groups[7] = state.Policy.Groups[1]
	delete(state.Policy.Groups, 1)
	for uid, pod := range state.Policy.Pods {
		pod.ClassID = 77
		state.Policy.Pods[uid] = pod
	}
	return state
}

func TestKernelStructuralDeltaPreservesExistingSetAndManifest(t *testing.T) {
	d, b := openIncrementalKernel(t)
	handle := b.manifestHandle
	if err := b.Apply(t.Context(), structuralState()); err != nil {
		t.Fatal("structural delta failed", err)
	}
	metrics := b.PublicationMetrics()
	if metrics.Mode != modeDelta || metrics.Readback != 0 || metrics.Added > 20 || metrics.Removed > 20 || b.manifestHandle != handle {
		t.Fatal("structural policy change rebuilt stable shared state", metrics, handle, b.manifestHandle)
	}
	installed, err := d.Inspect(t.Context())
	if err != nil || installed.Ownership != dataplane.InstallationCompatible {
		logKernelDifference(t, d)
		t.Fatal("structural delta failed full verification", installed, err)
	}
	if os.Getenv("NPM_NFTABLES_NFT_CLI_TEST") == "1" {
		runNFTDumps(t)
	}
	if applyErr := b.Apply(t.Context(), testState()); applyErr != nil {
		t.Fatal("reverse structural delta failed", applyErr)
	}
	if b.manifestHandle != handle || b.PublicationMetrics().Mode != modeDelta {
		t.Fatal("reverse structural delta replaced the table")
	}
	if err := requireStructuralInspection(t, d); err != nil {
		t.Fatal(err)
	}
}

func requireStructuralInspection(t *testing.T, d *driver) error {
	t.Helper()
	installed, err := d.Inspect(t.Context())
	if err != nil {
		return err
	}
	if installed.Ownership != dataplane.InstallationCompatible {
		return ErrOwnership
	}
	return nil
}

func TestKernelStructuralDeltaRollsBackAllDependencies(t *testing.T) {
	d, b := openIncrementalKernel(t)
	next := requirePlan(t, structuralState())
	if err := seal(next, d.config, false); err != nil {
		t.Fatal(err)
	}
	delta, err := planDelta(b.cached, next, b.manifestHandle)
	if err != nil || delta == nil {
		t.Fatal("missing structural delta", err)
	}
	delta.rules = append(delta.rules, &nft.Rule{
		Table: next.Table, Chain: findChain(next, "forward"),
		Exprs: []expr.Any{jump("missing_chain_aborts_structural_delta")},
	})
	before := testKernelFingerprint(t.Context(), t, d.kernel)
	if publishErr := (nativeKernel{}).publishDelta(t.Context(), delta, b.generation); publishErr == nil {
		t.Fatal("invalid structural delta committed")
	}
	if after := testKernelFingerprint(t.Context(), t, d.kernel); after != before {
		t.Fatal("failed structural delta changed sets, rules, chains or manifest")
	}
}
