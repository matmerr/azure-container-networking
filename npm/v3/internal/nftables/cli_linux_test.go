//go:build linux

package nftables

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
)

func TestKernelNFTDump(t *testing.T) {
	if os.Getenv("NPM_NFTABLES_NFT_CLI_TEST") != "1" {
		t.Skip("set NPM_NFTABLES_NFT_CLI_TEST=1 with nft >= 1.0 available")
	}
	isolatedKernel(t)
	requireNFTVersion(t)
	lifecycle, err := NewDriver(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	b, err := lifecycle.Open(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close() }()
	assertNFTDump(t, lifecycle)
	cases := []struct {
		name  string
		class policy.Class
	}{
		{"nonisolated", policy.Class{}},
		{"identity", policy.Class{IngressIsolated: true, Ingress: []policy.Rule{{GroupID: 1}}}},
		{"numeric range", policy.Class{IngressIsolated: true, Ingress: []policy.Rule{{Protocol: 6, FirstPort: 80, LastPort: 90}}}},
		{"named port", policy.Class{EgressIsolated: true, Egress: []policy.Rule{{Protocol: 6, NamedPortID: 1}}}},
		{"combined", testState().Policy.Classes[1]},
	}
	for _, tc := range cases {
		t.Logf("dump policy: %s", tc.name)
		state := testState()
		state.Policy.Classes[1] = tc.class
		if applyErr := b.Apply(context.Background(), state); applyErr != nil {
			t.Fatal(applyErr)
		}
		assertNFTDump(t, lifecycle)
	}
}

func requireNFTVersion(t *testing.T) {
	t.Helper()
	output, err := exec.CommandContext(t.Context(), "nft", "--version").CombinedOutput()
	if err != nil {
		t.Fatalf("nft >= 1.0 required: %v: %s", err, output)
	}
	var major, minor int
	if _, scanErr := fmt.Sscanf(string(output), "nftables v%d.%d", &major, &minor); scanErr != nil || major < 1 {
		t.Fatalf("nft >= 1.0 required, got %q", output)
	}
	t.Logf("read-only CLI regression: %s", output)
}

func assertNFTDump(t *testing.T, lifecycle dataplane.Lifecycle) {
	t.Helper()
	before, err := lifecycle.Inspect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	runNFTDumps(t)
	after, err := lifecycle.Inspect(context.Background())
	if err != nil || after.Fingerprint != before.Fingerprint {
		t.Fatalf("CLI inspection changed enforcement: before %+v after %+v: %v", before, after, err)
	}
}

func runNFTDumps(t *testing.T) {
	t.Helper()
	for _, args := range [][]string{
		{"list", "tables"},
		{"list", "table", "inet", tableName(testConfig())},
		{"-j", "list", "ruleset"},
	} {
		output, dumpErr := exec.CommandContext(t.Context(), "nft", args...).CombinedOutput()
		if dumpErr != nil {
			t.Fatalf("native table is not nft CLI compatible: nft %v: %v: %s", args, dumpErr, output)
		}
	}
}
