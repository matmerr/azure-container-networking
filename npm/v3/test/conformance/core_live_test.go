//go:build live

package conformance

import (
	"flag"
	"testing"
	"time"
)

var (
	coreBinary     = flag.String("core-e2e-binary", "", "absolute path to the pinned Kubernetes v1.34.0 linux/amd64 e2e.test")
	coreDirectory  = flag.String("core-report-dir", "", "fresh absolute directory for raw reports and reconciled evidence")
	coreMode       = flag.String("core-mode", coreFull, "full (all 50 cases) or smoke (3 protocol default-deny cases)")
	coreClusterUID = flag.String("core-expected-cluster-uid", "", "confirm kube-system namespace UID before mutation")
	coreSingleNode = flag.Bool("core-allow-single-node", false, "scope full-mode evidence to a single node; does not test cross-node behavior")
)

func TestCoreNetworkPolicy(t *testing.T) {
	timeout, err := time.ParseDuration(flag.Lookup("test.timeout").Value.String())
	if err != nil || timeout < 60*time.Minute {
		t.Fatal("require -timeout at least 60m so the child suite can finish or clean up")
	}
	if flag.Lookup("test.count").Value.String() != "1" || testing.Short() ||
		flag.Lookup("test.skip").Value.String() != "" ||
		flag.Lookup("test.run").Value.String() != "^TestCoreNetworkPolicy$" {
		t.Fatal("require -count=1 -run '^TestCoreNetworkPolicy$', without -short or -skip")
	}
	report, err := RunCore(t.Context(), CoreOptions{
		Binary: *coreBinary, Kubeconfig: *kubeconfig, ExpectedServer: *expectedServer,
		ProviderEvidence: *providerEvidence, ReportDirectory: *coreDirectory,
		Mode: *coreMode, Disposable: *disposable,
		ExpectedClusterUID: *coreClusterUID, AllowSingleNode: *coreSingleNode,
	})
	if report != nil {
		t.Logf("core evidence: directory=%s coverage=%+v", *coreDirectory, report.Coverage)
	}
	if err != nil {
		t.Fatal(err)
	}
}
