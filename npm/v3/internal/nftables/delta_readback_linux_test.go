//go:build linux

package nftables

import (
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
)

func TestKernelStructuralDeltaFromVerifiedReadback(t *testing.T) {
	d, b := openIncrementalKernel(t)
	b.monitor.fail(errInjectedPublication)
	if err := b.Apply(t.Context(), structuralState()); err != nil {
		t.Fatal("structural delta from decoded kernel plan failed", err)
	}
	if metrics := b.PublicationMetrics(); metrics.Mode != modeDelta || metrics.Readback == 0 {
		t.Fatal("lost cache did not use full verification before structural delta", metrics)
	}
	installed, err := d.Inspect(t.Context())
	if err != nil || installed.Ownership != dataplane.InstallationCompatible {
		t.Fatal("decoded-plan structural delta failed independent verification", installed, err)
	}
}
