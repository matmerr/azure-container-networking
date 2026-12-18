//go:build live

package conformance

import (
	"flag"
	"testing"
	"time"
)

var (
	gapDirectory  = flag.String("gap-report-dir", "", "fresh absolute directory for extended traffic evidence")
	gapFamily     = flag.String("gap-ip-family", "", "explicit extended-suite family: ipv4 or ipv6")
	gapClusterUID = flag.String("gap-expected-cluster-uid", "", "confirm kube-system namespace UID before gap-suite mutation")
)

func TestNetworkPolicyGaps(t *testing.T) {
	timeout, err := time.ParseDuration(flag.Lookup("test.timeout").Value.String())
	if err != nil || timeout < 30*time.Minute {
		t.Fatal("require -timeout at least 30m for gap execution and cleanup")
	}
	if flag.Lookup("test.count").Value.String() != "1" || testing.Short() ||
		flag.Lookup("test.skip").Value.String() != "" || flag.Lookup("test.run").Value.String() != "^TestNetworkPolicyGaps$" {
		t.Fatal("require -count=1 -run '^TestNetworkPolicyGaps$', without -short or -skip")
	}
	report, err := RunGaps(t.Context(), GapOptions{
		Kubeconfig: *kubeconfig, ExpectedServer: *expectedServer, ExpectedClusterUID: *gapClusterUID,
		ProviderEvidence: *providerEvidence, Disposable: *disposable,
		ReportDirectory: *gapDirectory, Family: *gapFamily,
	})
	if report != nil {
		t.Logf("extended evidence: directory=%s passed=%v cases=%d", *gapDirectory, report.Passed, len(report.Cases))
	}
	if err != nil {
		t.Fatal(err)
	}
}
