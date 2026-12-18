package conformance

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	legacy "sigs.k8s.io/network-policy-api/apis/v1alpha1"
	current "sigs.k8s.io/network-policy-api/apis/v1beta1"
	"sigs.k8s.io/network-policy-api/conformance/tests"
	"sigs.k8s.io/network-policy-api/pkg/consts"
)

var updatePolicyKinds = flag.Bool("update-policy-kinds", false, "regenerate policy-kinds.json; offline inventory, never a conformance result")

func TestPolicyKinds(t *testing.T) {
	kinds := mustPolicyKinds(t)
	assertPolicyKindIdentities(t, kinds)
	for index := range kinds {
		assertPolicyKindTruthfulness(t, &kinds[index])
		assertPolicyKindContracts(t, &kinds[index])
	}
	data, err := json.MarshalIndent(kinds, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	const path = "policy-kinds.json"
	if *updatePolicyKinds {
		if writeErr := os.WriteFile(path, data, 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}
		return
	}
	existing, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(existing, data) {
		t.Error("policy-kinds.json drift; review API/provider changes, then run go test -run '^TestPolicyKinds$' -args -update-policy-kinds")
	}
}

func mustPolicyKinds(t *testing.T) []PolicyKindAssessment {
	t.Helper()
	kinds, err := PolicyKindInventory()
	if err != nil {
		t.Fatal(err)
	}
	return kinds
}

func policyKindNamed(t *testing.T, kinds []PolicyKindAssessment, name string) *PolicyKindAssessment {
	t.Helper()
	for index := range kinds {
		if kinds[index].Kind == name {
			return &kinds[index]
		}
	}
	t.Fatalf("missing policy kind %s", name)
	return nil
}

func assertPolicyKindIdentities(t *testing.T, kinds []PolicyKindAssessment) {
	t.Helper()
	expected := []schema.GroupVersionKind{
		networkingv1.SchemeGroupVersion.WithKind(policyKindNetwork),
		{Group: current.GroupVersion.Group, Version: current.GroupVersion.Version, Kind: policyKindCluster},
		{Group: legacy.GroupVersion.Group, Version: legacy.GroupVersion.Version, Kind: policyKindAdmin},
		{Group: legacy.GroupVersion.Group, Version: legacy.GroupVersion.Version, Kind: policyKindBaseline},
	}
	scheme := runtime.NewScheme()
	for _, install := range []func(*runtime.Scheme) error{networkingv1.AddToScheme, current.Install, legacy.Install} {
		if err := install(scheme); err != nil {
			t.Fatal(err)
		}
	}
	actual := make([]schema.GroupVersionKind, 0, len(kinds))
	seen := make(map[schema.GroupVersionKind]bool)
	for index := range kinds {
		kind := &kinds[index]
		key := schema.FromAPIVersionAndKind(kind.APIVersion, kind.Kind)
		if seen[key] || !scheme.Recognizes(key) {
			t.Errorf("duplicate or unregistered policy kind %s", key)
		}
		seen[key] = true
		actual = append(actual, key)
	}
	if !slices.Equal(actual, expected) {
		t.Fatalf("kind/version scope changed: got %v, want %v", actual, expected)
	}
}

func assertPolicyKindTruthfulness(t *testing.T, kind *PolicyKindAssessment) {
	t.Helper()
	assertPolicyKindReferences(t, kind)
	if kind.Scope != policyKindScope || kind.Execution != policyKindNotRun || kind.Summary == "" || len(kind.ProviderEvidence) == 0 {
		t.Errorf("%s lost scope, execution disclaimer or provider evidence", kind.Kind)
	}
	expectedSupport := PolicyKindUnsupported
	if kind.Kind == policyKindNetwork {
		expectedSupport = PolicyKindSupported
	}
	if kind.ProviderSupport != expectedSupport {
		t.Errorf("%s provider support %q, want %q; upstream cases and installed CRDs are not provider support",
			kind.Kind, kind.ProviderSupport, expectedSupport)
	}
	if kind.Kind != policyKindCluster && (len(kind.UpstreamScenarios) != 0 ||
		kind.UpstreamScenarioCount != 0 || kind.UpstreamDeclaredSubtestCount != 0) {
		t.Errorf("%s incorrectly claims cases from the CNP registry", kind.Kind)
	}
}

func assertPolicyKindReferences(t *testing.T, kind *PolicyKindAssessment) {
	t.Helper()
	if consts.BundleVersion != "v0.3.1" {
		t.Errorf("upstream bundle changed to %s; reassess kind coverage", consts.BundleVersion)
	}
	if kind.UpstreamVersion != consts.BundleVersion || kind.UpstreamRevision != UpstreamRevision {
		t.Errorf("%s lost pinned release identity", kind.Kind)
	}
	pinnedSource := policyKindSource
	if kind.Kind == policyKindNetwork {
		pinnedSource = "https://github.com/kubernetes/kubernetes/blob/" + CoreVersion + "/"
	}
	for _, source := range kind.Sources {
		if !strings.HasPrefix(source, pinnedSource) || !strings.Contains(source, "#L") {
			t.Errorf("%s source is not an anchored official pinned reference: %s", kind.Kind, source)
		}
	}
}

func TestPolicyKindsProviderEvidence(t *testing.T) {
	kinds := mustPolicyKinds(t)
	seen := make(map[string]string)
	for index := range kinds {
		kind := &kinds[index]
		for _, evidence := range kind.ProviderEvidence {
			if owner, duplicate := seen[evidence.Reference]; duplicate {
				t.Errorf("%s reuses %s provider evidence %s; distinguish kind-specific support from upstream API types", kind.Kind, owner, evidence.Reference)
			}
			seen[evidence.Reference] = kind.Kind
			assertPolicyKindProviderEvidence(t, kind, evidence)
		}
	}
}

func assertPolicyKindProviderEvidence(t *testing.T, kind *PolicyKindAssessment, evidence PolicyKindProviderEvidence) {
	t.Helper()
	if evidence.Detail == "" || evidence.Reference == "" {
		t.Errorf("%s has incomplete provider evidence", kind.Kind)
	}
	if kind.ProviderSupport == PolicyKindUnsupported {
		if evidence.Basis != policyKindEvidenceContract || !strings.HasPrefix(evidence.Reference, "policy_kinds.go:") ||
			!strings.Contains(evidence.Detail, kind.Kind) {
			t.Errorf("%s unsupported status is not identified as a kind-specific declared contract: %+v", kind.Kind, evidence)
		}
		return
	}
	if evidence.Basis != policyKindEvidenceSource || !strings.HasPrefix(evidence.Reference, "../../internal/") {
		t.Errorf("%s API intake evidence does not reference the current agent implementation: %+v", kind.Kind, evidence)
	}
}

func assertPolicyKindContracts(t *testing.T, kind *PolicyKindAssessment) {
	t.Helper()
	if len(kind.Requirements) == 0 {
		t.Fatalf("%s has no semantic requirements", kind.Kind)
	}
	seen := make(map[string]bool)
	for _, contract := range kind.Requirements {
		if contract.ID == "" || seen[contract.ID] {
			t.Errorf("%s has empty/duplicate requirement %q", kind.Kind, contract.ID)
		}
		seen[contract.ID] = true
		if contract.Origin != policyKindPlanned || contract.Execution != policyKindNotRun {
			t.Errorf("%s/%s misrepresents a planned contract as executed or upstream", kind.Kind, contract.ID)
		}
		if contract.Detail == "" || len(contract.Fields) == 0 || len(contract.Sources) == 0 {
			t.Errorf("%s/%s is missing contract semantics or source", kind.Kind, contract.ID)
		}
		for _, source := range contract.Sources {
			if !slices.Contains(kind.Sources, source) {
				t.Errorf("%s/%s uses an unpinned/unlisted source %s", kind.Kind, contract.ID, source)
			}
		}
	}
}

func TestPolicyKindsPinnedRegistry(t *testing.T) {
	kinds := mustPolicyKinds(t)
	assertPolicyKindIdentities(t, kinds)
	cnp := policyKindNamed(t, kinds, policyKindCluster)
	scenarios, err := Inventory()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cnp.UpstreamScenarios, scenarios) {
		t.Fatal("CNP cases differ from Inventory: preserve every exact requirement, feature, manifest, source URL and literal subtest")
	}
	if cnp.UpstreamScenarioCount != 30 || len(cnp.UpstreamScenarios) != len(tests.ConformanceTests) {
		t.Fatalf("pinned registry drift: report=%d inventory=%d registry=%d",
			cnp.UpstreamScenarioCount, len(cnp.UpstreamScenarios), len(tests.ConformanceTests))
	}
	count := assertUniquePolicyKindCases(t, cnp.UpstreamScenarios)
	if count != 112 || cnp.UpstreamDeclaredSubtestCount != count {
		t.Fatalf("pinned literal-subtest drift: declarations=%d reported=%d", count, cnp.UpstreamDeclaredSubtestCount)
	}
	if !slices.Equal(cnp.Tiers, []string{string(current.AdminTier), string(current.BaselineTier)}) {
		t.Fatalf("CNP tiers do not match the pinned API: %v", cnp.Tiers)
	}
}

func assertUniquePolicyKindCases(t *testing.T, scenarios []Scenario) int {
	t.Helper()
	count := 0
	seen := make(map[string]bool)
	for index := range scenarios {
		scenario := &scenarios[index]
		if seen[scenario.Name] || !strings.HasPrefix(scenario.Source, upstreamSource+"tests/") {
			t.Errorf("duplicate scenario or unpinned source: %s %s", scenario.Name, scenario.Source)
		}
		seen[scenario.Name] = true
		subtests := make(map[string]bool)
		for _, subtest := range scenario.Subtests {
			if subtests[subtest.Name] || !strings.HasPrefix(subtest.Source, upstreamSource+"tests/") {
				t.Errorf("duplicate literal subtest or unpinned source: %s/%s %s", scenario.Name, subtest.Name, subtest.Source)
			}
			subtests[subtest.Name] = true
			count++
		}
	}
	return count
}

// Field paths are checked against the pinned Go API schemas, not inferred from kind names.
func TestPolicyKindsFields(t *testing.T) {
	types := map[string]reflect.Type{
		policyKindNetwork:  reflect.TypeFor[networkingv1.NetworkPolicy](),
		policyKindCluster:  reflect.TypeFor[current.ClusterNetworkPolicy](),
		policyKindAdmin:    reflect.TypeFor[legacy.AdminNetworkPolicy](),
		policyKindBaseline: reflect.TypeFor[legacy.BaselineAdminNetworkPolicy](),
	}
	kinds := mustPolicyKinds(t)
	for index := range kinds {
		kind := &kinds[index]
		for _, contract := range kind.Requirements {
			for _, field := range contract.Fields {
				if !hasPolicyKindJSONField(types[kind.Kind], field) {
					t.Errorf("%s/%s references nonexistent pinned API field %s", kind.Kind, contract.ID, field)
				}
			}
		}
	}
	for _, removed := range []struct {
		kind string
		path string
	}{
		{policyKindCluster, "spec.ingress[].ports"},
		{policyKindAdmin, "spec.tier"},
		{policyKindBaseline, "spec.tier"},
		{policyKindBaseline, "spec.priority"},
		{policyKindBaseline, "spec.egress[].to[].domainNames"},
	} {
		if hasPolicyKindJSONField(types[removed.kind], removed.path) {
			t.Errorf("historical/current schema boundary changed: %s now has %s; reassess migration contracts", removed.kind, removed.path)
		}
	}
}

func hasPolicyKindJSONField(typ reflect.Type, path string) bool {
	for _, part := range strings.Split(path, ".") {
		for typ != nil && (typ.Kind() == reflect.Pointer || typ.Kind() == reflect.Slice) {
			typ = typ.Elem()
		}
		if typ == nil || typ.Kind() != reflect.Struct {
			return false
		}
		next, ok := policyKindJSONField(typ, strings.TrimSuffix(part, "[]"))
		if !ok {
			return false
		}
		typ = next
	}
	return true
}

func policyKindJSONField(typ reflect.Type, name string) (reflect.Type, bool) {
	for index := range typ.NumField() {
		field := typ.Field(index)
		if strings.Split(field.Tag.Get("json"), ",")[0] == name {
			return field.Type, true
		}
	}
	return nil, false
}

func TestPolicyKindsIndependentSnapshots(t *testing.T) {
	const mutation = "mutated"
	first := mustPolicyKinds(t)
	firstCNP := policyKindNamed(t, first, policyKindCluster)
	original := firstCNP.UpstreamScenarios[0].Name
	firstCNP.UpstreamScenarios[0].Name = mutation
	firstCNP.Requirements[0].Fields[0] = mutation
	firstCNP.Tiers[0] = mutation
	second := mustPolicyKinds(t)
	secondCNP := policyKindNamed(t, second, policyKindCluster)
	if secondCNP.UpstreamScenarios[0].Name != original || secondCNP.Requirements[0].Fields[0] == mutation || secondCNP.Tiers[0] == mutation {
		t.Fatal("callers can mutate later policy-kind inventories")
	}
}
