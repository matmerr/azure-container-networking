//go:build linux

package nftables

import (
	"context"
	"testing"
	"time"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
)

func TestKernelDenseGuardAfterMonitorLoss(t *testing.T) {
	isolatedKernel(t)
	d := &driver{config: testConfig(), kernel: nativeKernel{}}
	enforcer, err := d.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	b := enforcer.(*backend)
	defer func() { _ = b.Close() }()
	if applyErr := b.Apply(t.Context(), twentyThousandState(true)); applyErr != nil {
		t.Fatal(applyErr)
	}
	b.monitor.fail(errInjectedPublication)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	started := time.Now()
	if guardErr := b.FailClosed(ctx); guardErr != nil {
		t.Fatal("dense guard exceeded its verified recovery budget", guardErr)
	}
	t.Logf("dense full verification plus guard elapsed=%s", time.Since(started))
	installed, err := d.Inspect(t.Context())
	if err != nil || installed.Ownership != dataplane.InstallationCompatible || installed.Coverage != dataplane.CoverageClosed {
		t.Fatal("dense recovery did not leave verified closed enforcement", installed, err)
	}
}
