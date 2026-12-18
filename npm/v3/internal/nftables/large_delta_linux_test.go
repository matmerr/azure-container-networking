//go:build linux

package nftables

import (
	"slices"
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
)

func TestKernelLargeDeltaReanchorsWithoutLosingEvidence(t *testing.T) {
	isolatedKernel(t)
	d := &driver{config: testConfig(), kernel: nativeKernel{}}
	enforcer, err := d.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	b := enforcer.(*backend)
	defer func() { _ = b.Close() }()
	state := twentyThousandState(false)
	if applyErr := b.Apply(t.Context(), state); applyErr != nil {
		t.Fatal(applyErr)
	}
	group := state.Policy.Groups[1]
	group.Identities = slices.Clone(group.Identities[5000:])
	state.Policy.Groups[1] = group
	if applyErr := b.Apply(t.Context(), state); applyErr != nil {
		t.Fatal("large transaction failed", applyErr)
	}
	if metrics := b.PublicationMetrics(); metrics.Mode != modeDelta || metrics.Removed != 5000 || metrics.Readback != 0 {
		t.Fatal("large transaction did not retain the compact delta path", metrics)
	}
	if b.monitor == nil || !b.generationKnown {
		t.Fatal("large transaction did not establish new ownership evidence")
	}
	group.Identities = slices.Clone(group.Identities[:len(group.Identities)-1])
	state.Policy.Groups[1] = group
	if applyErr := b.Apply(t.Context(), state); applyErr != nil {
		t.Fatal("transaction after re-anchoring failed", applyErr)
	}
	if b.PublicationMetrics().Readback != 0 {
		t.Fatal("large transaction forced a full dump on the next change")
	}
	installed, err := d.Inspect(t.Context())
	if err != nil || installed.Ownership != dataplane.InstallationCompatible {
		t.Fatal("large and small deltas failed full verification", installed, err)
	}
}
