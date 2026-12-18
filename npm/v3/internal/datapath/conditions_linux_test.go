//go:build linux

package datapath

import (
	"strings"
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
)

func oversizedRules() []policy.Rule {
	rules := make([]policy.Rule, 0, maxRulesPerDirection+1)
	for port := uint16(1); port <= (maxRulesPerDirection+1)*2; port += 2 {
		rules = append(rules, policy.Rule{Protocol: 6, FirstPort: port, LastPort: port})
	}
	return rules
}

func TestOversizedClassIsScopedDefaultDenyWithConditions(t *testing.T) {
	snapshot, local, bound := snapshotFixture()
	pod := snapshot.Pods["a"]
	pod.Namespace, pod.Name = "selected", "affected"
	snapshot.Pods["a"] = pod
	snapshot.Classes[1] = policy.Class{
		IngressIsolated: true, EgressIsolated: true, Egress: oversizedRules(),
		Ingress: []policy.Rule{{Protocol: 6, FirstPort: 8080, LastPort: 8080}},
	}
	data, err := encode(snapshot, local, bound, nil)
	if err != nil {
		t.Fatal(err)
	}
	keys, values := data["classes"].keys.([]uint32), data["classes"].values.([]classValue)
	for i, key := range keys {
		if key == 1 && values[i] != (classValue{IngressCount: 1, IngressIsolated: 1, EgressIsolated: 1}) {
			t.Fatalf("oversized class was not deny-only: %+v", values[i])
		}
	}
	conditions := classLimitConditions(snapshot, local)
	if len(conditions) != 1 || conditions[0].Reason != "RuleLimitExceeded" || conditions[0].AffectedPods != 1 {
		t.Fatalf("missing scoped degradation: %+v", conditions)
	}
	for _, detail := range []string{"class=1", "egress=257", "cap=256", "selected/affected"} {
		if !strings.Contains(conditions[0].Message, detail) {
			t.Fatalf("condition omitted actionable detail %q: %+v", detail, conditions[0])
		}
	}
	delete(local, "a")
	if got := classLimitConditions(snapshot, local); len(got) != 0 {
		t.Fatalf("remote/unmanaged class degraded this node: %+v", got)
	}
}

func TestAdapterConditionsAreCloned(t *testing.T) {
	kernel := &fakeKernel{conditions: []dataplane.Condition{{Reason: "RuleLimitExceeded", AffectedPods: 1}}}
	adapter := &Adapter{backend: kernel}
	conditions := adapter.Conditions()
	conditions[0].Reason = "changed"
	if got := adapter.Conditions(); got[0].Reason != "RuleLimitExceeded" {
		t.Fatalf("caller mutated retained publication conditions: %+v", got)
	}
}
