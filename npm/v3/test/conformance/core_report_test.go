package conformance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

func coreFixture() (suite coreSuite, expected []string) {
	start := time.Unix(1000, 0).UTC()
	suite = coreSuite{
		SuiteSucceeded: new(true), SuiteHasProgrammaticFocus: new(false),
		StartTime: start, EndTime: start.Add(time.Minute),
		SuiteConfig: &coreSuiteConfig{DryRun: new(false), FocusStrings: []string{"Netpol"}, ParallelTotal: 1},
	}
	expected = make([]string, 0, 2)
	for _, name := range []string{"first case", "second case"} {
		spec := coreSpec{
			ContainerHierarchyTexts: []string{"[sig-network] Netpol"},
			LeafNodeText:            name, LeafNodeType: "It", State: "passed", NumAttempts: 1,
			StartTime: start, EndTime: start.Add(time.Second),
		}
		suite.SpecReports = append(suite.SpecReports, spec)
		expected = append(expected, "[sig-network] Netpol "+name)
	}
	suite.PreRunStats.SpecsThatWillRun = len(expected)
	return suite, expected
}

func TestCoreReportCarriesBodyCompletionForPlacement(t *testing.T) {
	suite, expected := coreFixture()
	spec := &suite.SpecReports[0]
	finished := spec.EndTime.Add(-time.Millisecond)
	spec.SpecEvents = []coreSpecEvent{{Type: "Node (End)", NodeType: "It"}}
	spec.SpecEvents[0].Location.Time = finished
	data, err := json.Marshal([]coreSuite{suite})
	if err != nil {
		t.Fatal(err)
	}

	coverage, err := VerifyCoreReport(bytes.NewReader(data), expected, "Netpol")
	if err != nil || !coverage.Cases[0].BodyFinished.Equal(finished) {
		t.Fatalf("body completion lost: %+v err=%v", coverage, err)
	}
	spec.SpecEvents[0].Location.Time = spec.EndTime.Add(time.Second)
	if !spec.bodyFinished().IsZero() {
		t.Fatal("body completion outside case bounds accepted")
	}
}

func TestCorePreflightRejectsEveryProtocolNamespace(t *testing.T) {
	for _, name := range []string{"netpol-x-existing", "udp-network-policy-x-existing", "sctp-network-policy-x-existing"} {
		report := &CoreRunReport{}
		namespaces := []corev1.Namespace{
			{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster"}},
			{ObjectMeta: metav1.ObjectMeta{Name: name}},
		}
		if err := inspectCoreNamespaces(namespaces, "cluster", report); !errors.Is(err, ErrPrerequisites) {
			t.Fatalf("preexisting %s permitted mutation: %v", name, err)
		}
	}
}

func TestVerifyCoreReport(t *testing.T) {
	cases := []struct {
		name   string
		change func(*coreSuite)
		pass   bool
	}{
		{"complete", func(*coreSuite) {}, true},
		{"dry-run-false-pass", func(s *coreSuite) { s.SuiteConfig.DryRun = new(true) }, false},
		{"missing-dry-run-metadata", func(s *coreSuite) { s.SuiteConfig.DryRun = nil }, false},
		{"programmatic-focus", func(s *coreSuite) { s.SuiteHasProgrammaticFocus = new(true) }, false},
		{"hidden-label-filter", func(s *coreSuite) { s.SuiteConfig.LabelFilter = "!SCTP" }, false},
		{"hidden-skip", func(s *coreSuite) { s.SuiteConfig.SkipStrings = []string{"SCTP"} }, false},
		{"absent-leaf", func(s *coreSuite) { s.SpecReports = s.SpecReports[:1] }, false},
		{"skipped-leaf", func(s *coreSuite) { s.SpecReports[1].State = "skipped" }, false},
		{"failed-leaf", func(s *coreSuite) { s.SpecReports[1].State = "failed" }, false},
		{"retried-pass", func(s *coreSuite) { s.SpecReports[1].NumAttempts = 2 }, false},
		{"duplicate-leaf", func(s *coreSuite) { s.SpecReports = append(s.SpecReports, s.SpecReports[0]) }, false},
		{"duplicate-absent-marker", func(s *coreSuite) {
			duplicate := s.SpecReports[0]
			duplicate.State = "absent"
			s.SpecReports = append([]coreSpec{duplicate}, s.SpecReports...)
		}, false},
		{"after-suite-failure", func(s *coreSuite) { s.SuiteSucceeded = new(false) }, false},
		{"unexpected-executed-case", func(s *coreSuite) {
			extra := s.SpecReports[0]
			extra.LeafNodeText = "unexpected"
			s.SpecReports = append(s.SpecReports, extra)
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			suite, expected := coreFixture()
			tc.change(&suite)
			data, err := json.Marshal([]coreSuite{suite})
			if err != nil {
				t.Fatal(err)
			}
			report, err := VerifyCoreReport(bytes.NewReader(data), expected, "Netpol")
			if (err == nil) != tc.pass {
				t.Fatalf("report=%+v err=%v, want pass=%v", report, err, tc.pass)
			}
		})
	}
}

func TestCoreReportRejectsTrailingOrMultipleReports(t *testing.T) {
	suite, expected := coreFixture()
	for _, suites := range [][]coreSuite{{suite}, {suite, suite}} {
		data, err := json.Marshal(suites)
		if err != nil {
			t.Fatal(err)
		}
		if len(suites) == 1 {
			data = append(data, []byte("{}")...)
		}
		if _, err := VerifyCoreReport(bytes.NewReader(data), expected, "Netpol"); err == nil {
			t.Fatal("accepted ambiguous report")
		}
	}
}

func TestCoreInventorySelectionAndDuplicates(t *testing.T) {
	var inventory strings.Builder
	for index := range 50 {
		name := fmt.Sprintf("case %d", index)
		if index < 3 {
			name = fmt.Sprintf("NetworkPolicy between server and client protocol %d default-deny-ingress", index)
		}
		fmt.Fprintf(&inventory, "source.go:%d: [sig-network] Netpol %s\n", index+1, name)
	}
	cases, err := coreInventory(inventory.String(), coreSmoke)
	if err != nil || len(cases) != 3 {
		t.Fatalf("smoke=%v err=%v", cases, err)
	}
	duplicate := inventory.String() + "source.go:51: [sig-network] Netpol case 49\n"
	if _, err := coreInventory(duplicate, "Netpol"); !errors.Is(err, ErrCoreCoverage) {
		t.Fatalf("duplicate inventory accepted: %v", err)
	}
}

func TestCoreRunnerRequiresOptInBeforeArtifactsOrExecution(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "must-not-exist")
	_, err := RunCore(t.Context(), CoreOptions{ReportDirectory: directory})
	if !errors.Is(err, ErrPrerequisites) {
		t.Fatalf("missing opt-in accepted: %v", err)
	}
	if _, err := os.Stat(directory); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("created artifacts before validating opt-in: %v", err)
	}
}

func TestCoreBinaryRejectsUnpinnedExecutable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "not-the-release")
	if err := os.WriteFile(path, []byte("not an executable"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, _, err := prepareCoreBinary(context.Background(), path, "Netpol"); !errors.Is(err, ErrPrerequisites) {
		t.Fatalf("unverified binary accepted: %v", err)
	}
}

func TestCorePreflightRequiresConfirmedIdentityAndTopology(t *testing.T) {
	namespaces := []corev1.Namespace{{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: types.UID("actual-cluster")}}}
	if err := inspectCoreNamespaces(namespaces, "another-cluster", &CoreRunReport{}); !errors.Is(err, ErrPrerequisites) {
		t.Fatalf("accepted reused server URL with different cluster UID: %v", err)
	}
	node := corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "node-one"},
		Status: corev1.NodeStatus{
			NodeInfo:   corev1.NodeSystemInfo{OperatingSystem: coreLinux},
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
		},
	}
	report := &CoreRunReport{ClusterUID: "actual-cluster"}
	if err := inspectCoreNodes([]corev1.Node{node}, CoreOptions{Mode: "full"}, report); !errors.Is(err, ErrPrerequisites) {
		t.Fatalf("silently accepted single-node full run: %v", err)
	}
	report = &CoreRunReport{ClusterUID: "actual-cluster", Mode: "full", InventoryTotal: 50}
	if err := inspectCoreNodes([]corev1.Node{node}, CoreOptions{Mode: "full", AllowSingleNode: true}, report); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(coreScope(report), "single-node only") {
		t.Fatalf("single-node evidence was not downgraded: %+v", report)
	}
	node.Spec.Taints = []corev1.Taint{{Key: "control-plane", Effect: corev1.TaintEffectNoSchedule}}
	if readyCoreNode(&node) {
		t.Fatal("tainted control-plane node counted toward cross-node prerequisites")
	}
}
