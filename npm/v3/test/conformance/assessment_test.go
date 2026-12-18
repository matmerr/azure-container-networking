package conformance

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"os"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/util/sets"
	"sigs.k8s.io/network-policy-api/conformance/tests"
)

var updateAssessment = flag.Bool("update-assessment", false, "regenerate assessment.json and SCENARIOS.md for the legacy manual TCX API")

func TestAssessment(t *testing.T) {
	report, err := Assess(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Scenarios) != 30 || len(tests.ConformanceTests) != 30 || report.DeclaredSubtests != 112 {
		t.Fatalf("pinned upstream changed: scenarios=%d registry=%d declarations=%d", len(report.Scenarios), len(tests.ConformanceTests), report.DeclaredSubtests)
	}
	for i := range report.Scenarios {
		assertScenarioAssessment(t, &report.Scenarios[i])
	}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	var markdown bytes.Buffer
	if err := report.WriteMarkdown(&markdown); err != nil {
		t.Fatal(err)
	}
	for path, content := range map[string][]byte{"assessment.json": data, "SCENARIOS.md": markdown.Bytes()} {
		checkAssessmentFile(t, path, content)
	}
}

func assertScenarioAssessment(t *testing.T, scenario *ScenarioAssessment) {
	t.Helper()
	if scenario.Status != "blocked" || scenario.SubtestExecution != "not_run" || len(scenario.Blockers) == 0 {
		t.Errorf("%s has success-shaped or absent assessment: %+v", scenario.Name, scenario)
	}
	if strings.Contains(scenario.Name, "NamedPort") && !sets.New(scenario.Requirements...).Has("port.named") {
		t.Errorf("%s lost runtime named-port requirement", scenario.Name)
	}
	if sets.New(scenario.Requirements...).Has("protocol.sctp") && !sets.New(scenario.Blockers...).Has("cnp.protocol.sctp") {
		t.Errorf("%s lost the all-features CNP SCTP blocker", scenario.Name)
	}
	for _, subtest := range scenario.Subtests {
		if subtest.Name == "" || !strings.Contains(subtest.Source, UpstreamRevision) {
			t.Errorf("incomplete subtest: %+v", subtest)
		}
	}
}

func checkAssessmentFile(t *testing.T, path string, content []byte) {
	t.Helper()
	if *updateAssessment {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	existing, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(existing, content) {
		t.Errorf("%s is stale; run go test -run '^TestAssessment$' -args -update-assessment", path)
	}
}

func TestAssessmentCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if report, err := Assess(ctx); err == nil || report != nil {
		t.Fatalf("canceled assessment looked successful: report=%v error=%v", report, err)
	}
}

func TestManifestRequirements(t *testing.T) {
	manifest := []byte(`apiVersion: policy.networking.k8s.io/v1beta1
kind: ClusterNetworkPolicy
spec:
  tier: Admin
  egress:
  - action: Pass
    to:
    - nodes: {}
    protocols:
    - tcp:
        destinationPort:
          range:
            start: {{ index .HostNetworkPorts 0 }}
            end: {{ index .HostNetworkPorts 1 }}
    - destinationNamedPort: http
`)
	requirements := sets.New[string]()
	if err := manifestRequirements(manifest, requirements); err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"api.cluster-network-policy", "cnp.tier.admin", "direction.egress", "cnp.action.pass", "peer.node-selector", "protocol.tcp", "port.range", "port.named"} {
		if !requirements.Has(name) {
			t.Errorf("missing requirement %s", name)
		}
	}
	for _, manifest := range []string{
		"apiVersion: example/v1\nkind: Unknown\n",
		"apiVersion: policy.networking.k8s.io/v99\nkind: ClusterNetworkPolicy\n",
		"kind: {{ .Missing }}",
	} {
		if err := manifestRequirements([]byte(manifest), sets.New[string]()); err == nil {
			t.Errorf("unrecognized manifest looked successful: %s", manifest)
		}
	}
}

func TestManifestRequirementsKeepProtocolScope(t *testing.T) {
	requirements := sets.New[string]()
	err := manifestRequirements([]byte(`apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
spec:
  ingress:
  - ports:
    - protocol: SCTP
---
apiVersion: policy.networking.k8s.io/v1beta1
kind: ClusterNetworkPolicy
spec:
  tier: Admin
`), requirements)
	if err != nil {
		t.Fatal(err)
	}
	if !requirements.Has("protocol.sctp") || requirements.Has("cnp.protocol.sctp") {
		t.Fatalf("NetworkPolicy protocol leaked into CNP requirements: %v", requirements)
	}
}
