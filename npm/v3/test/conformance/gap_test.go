package conformance

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
	remoteexec "k8s.io/client-go/util/exec"
)

var (
	updateGapInventory = flag.Bool("update-gap-inventory", false, "regenerate the extended traffic-contract inventory")
	errGapTest         = errors.New("test probe failure")
)

func TestGapInventory(t *testing.T) {
	if err := validateGapInventory(); err != nil {
		t.Fatal(err)
	}
	data, err := json.MarshalIndent(GapInventory(), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	if *updateGapInventory {
		if writeErr := os.WriteFile("gap-scenarios.json", data, 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}
	}
	stored, err := os.ReadFile("gap-scenarios.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(stored, data) {
		t.Fatal("gap scenario inventory changed; review and regenerate with -update-gap-inventory")
	}
}

func gapResultFixture() []GapCaseResult {
	results := make([]GapCaseResult, 0, len(GapInventory()))
	start := time.Unix(1000, 0).UTC()
	for caseIndex, scenario := range GapInventory() {
		base := start.Add(time.Duration(caseIndex) * time.Minute)
		result := GapCaseResult{ID: scenario.ID, State: corePassed, Started: base, Finished: base.Add(50 * time.Second)}
		for _, contract := range scenario.Assertions {
			assertion := GapAssertion{ID: contract.ID, Allowed: contract.Allowed, Passed: true}
			rounds := 2
			if !contract.Allowed {
				rounds = 3
			}
			for round := 1; round <= rounds; round++ {
				probe := GapObservation{
					Round: round, SourcePod: "owned/client", Target: "10.0.0.2:8080", Protocol: gapTCP,
					SourceUID: "client-uid", SourceIP: "10.0.0.1", SourceNode: "node-a",
					TargetPod: "target/remote", TargetPodUID: "target-uid", TargetPodIP: "10.0.0.2", TargetNode: "node-b",
					Started: base.Add(time.Duration(round) * time.Second), Finished: base.Add(time.Duration(round)*time.Second + time.Millisecond),
					Verdict: gapAllowed,
				}
				admin, eligible := gapAdminContract(scenario.ID, contract.ID)
				if eligible {
					probe.Protocol = gapUDP
				}
				global, listener, path := probe, probe, probe
				global.ControlRole, listener.ControlRole = "global-cross-node", "listener"
				global.SourceUID, global.TargetPodUID, global.Target = "control-a", "control-b", "10.0.0.3:8080"
				listener.SourceUID, listener.SourceIP, listener.SourceNode = probe.TargetPodUID, probe.TargetPodIP, probe.TargetNode
				listener.Target = "127.0.0.1:8080"
				path.ControlRole, path.SourceUID = "same-target-path", "control-a"
				assertion.Controls = append(assertion.Controls, global, listener, path)
				if eligible {
					before, after := probe, probe
					before.ControlRole, after.ControlRole = gapUDPBefore, gapUDPAfter
					before.Target, after.Target = "10.0.0.2:"+strconv.Itoa(admin.CanaryPort), "10.0.0.2:"+strconv.Itoa(admin.CanaryPort)
					before.Started, before.Finished = probe.Started.Add(-2*time.Millisecond), probe.Started.Add(-time.Millisecond)
					after.Started, after.Finished = probe.Finished.Add(time.Millisecond), probe.Finished.Add(2*time.Millisecond)
					assertion.Controls = append(assertion.Controls, before, after)
				}
				if !contract.Allowed {
					probe.Verdict, probe.ExitCode, probe.Stderr = gapDenied, 1, "TIMEOUT\n"
					probe.DenialForm = gapTimeout
				}
				assertion.Probes = append(assertion.Probes, probe)
			}
			result.Assertions = append(result.Assertions, assertion)
		}
		results = append(results, result)
	}
	return results
}

func TestVerifyGapCasesRejectsFalsePasses(t *testing.T) {
	cases := []struct {
		name   string
		change func([]GapCaseResult) []GapCaseResult
		valid  bool
	}{
		{"complete", func(r []GapCaseResult) []GapCaseResult { return r }, true},
		{"missing-case", func(r []GapCaseResult) []GapCaseResult { return r[:1] }, false},
		{"skipped-case", func(r []GapCaseResult) []GapCaseResult { r[0].State = coreSkipped; return r }, false},
		{"missing-assertion", func(r []GapCaseResult) []GapCaseResult { r[0].Assertions = r[0].Assertions[:1]; return r }, false},
		{"duplicate-assertion", func(r []GapCaseResult) []GapCaseResult { r[0].Assertions[1].ID = r[0].Assertions[0].ID; return r }, false},
		{"wrong-contract-verdict", func(r []GapCaseResult) []GapCaseResult { r[0].Assertions[0].Allowed = false; return r }, false},
		{"missing-controls", func(r []GapCaseResult) []GapCaseResult { r[0].Assertions[0].Controls = nil; return r }, false},
		{"missing-round", func(r []GapCaseResult) []GapCaseResult { r[0].Assertions[0].Probes[0].Round = 2; return r }, false},
		{"refused-is-not-denied", func(r []GapCaseResult) []GapCaseResult { r[0].Assertions[1].Probes[0].Stderr = "REFUSED"; return r }, false},
		{"flapped-after-convergence", func(r []GapCaseResult) []GapCaseResult {
			p := &r[0].Assertions[1].Probes[1]
			p.Verdict = gapAllowed
			p.ExitCode = 0
			return r
		}, false},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			err := VerifyGapCases(test.change(gapResultFixture()))
			if (err == nil) != test.valid {
				t.Fatalf("verification err=%v want valid=%v", err, test.valid)
			}
		})
	}
}

func TestGapExecSeparatesPolicyTimeoutFromInfrastructure(t *testing.T) {
	cases := []struct {
		name    string
		err     error
		stderr  string
		verdict string
		failed  bool
	}{
		{"success", nil, "", gapAllowed, false},
		{"tcp-timeout", remoteexec.CodeExitError{Err: errGapTest, Code: 1}, "TIMEOUT\n", gapDenied, false},
		{"udp-timeout", remoteexec.CodeExitError{Err: errGapTest, Code: 1}, "TIMEOUT: read udp: timeout\n", gapDenied, false},
		{"refused", remoteexec.CodeExitError{Err: errGapTest, Code: 1}, "REFUSED: connection refused\n", "infrastructure_error", true},
		{"transport", errGapTest, "TIMEOUT\n", "infrastructure_error", true},
		{"exec-not-found", remoteexec.CodeExitError{Err: errGapTest, Code: 127}, "TIMEOUT\n", "infrastructure_error", true},
		{"embedded-text", remoteexec.CodeExitError{Err: errGapTest, Code: 1}, "OTHER: bad exec\nTIMEOUT\n", "infrastructure_error", true},
		{
			"udp-write-rejected",
			remoteexec.CodeExitError{Err: errGapTest, Code: 1},
			"UNKNOWN: write udp 10.0.0.1:20000->10.0.0.2:8080: write: operation not permitted\n", gapAdminDenied, false,
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			verdict, _, err := classifyGapExec(test.err, test.stderr)
			if verdict != test.verdict || (err != nil) != test.failed {
				t.Fatalf("verdict=%s err=%v", verdict, err)
			}
		})
	}
}

func TestGapRunnerRejectsMissingOptInBeforeArtifacts(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "not-created")
	if _, err := RunGaps(t.Context(), GapOptions{ReportDirectory: directory}); !errors.Is(err, ErrPrerequisites) {
		t.Fatalf("missing opt-in accepted: %v", err)
	}
	if _, err := os.Stat(directory); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("artifact directory created before opt-in: %v", err)
	}
}

func TestGapCleanupPreservesReplacedNamespace(t *testing.T) {
	client := fake.NewClientset(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name: "owned-test", UID: "replacement", Labels: map[string]string{gapOwnerLabel: "run"},
	}})
	fixture := &gapFixture{client: client, runID: "run", namespaces: map[string]types.UID{"owned-test": "original"}}
	if err := fixture.cleanup(t.Context()); !errors.Is(err, ErrGapCoverage) {
		t.Fatalf("replaced namespace cleanup not rejected: %v", err)
	}
	for _, action := range client.Actions() {
		if action.GetVerb() == "delete" {
			t.Fatal("deleted a namespace with a replaced UID")
		}
	}
}

func TestGapPatchFailurePreservesFixtureIdentity(t *testing.T) {
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: gapRemote, Namespace: "owned", UID: "original", Labels: map[string]string{gapOwnerLabel: "run", "allowed": "true"}}}
	client := fake.NewClientset(pod)
	client.PrependReactor("patch", "pods", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, &corev1.Pod{}, errGapTest
	})
	fixture := &gapFixture{client: client, runID: "run", pods: map[string]*corev1.Pod{gapRemote: pod}}
	if err := fixture.peerAllowed(t.Context(), gapRemote, "false"); err == nil {
		t.Fatal("patch failure hidden")
	}
	if fixture.pods[gapRemote] != pod || fixture.pods[gapRemote].UID != "original" {
		t.Fatal("failed patch discarded the last known fixture identity")
	}
}

func TestGapCleanupRecoversUncertainCreateAndDeletesOnlyOnce(t *testing.T) {
	client := fake.NewClientset(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name: "owned-client", UID: "created", Labels: map[string]string{gapOwnerLabel: "run"},
	}})
	fixture := &gapFixture{client: client, runID: "run", clientNS: "owned-client", targetNS: "owned-target", namespaces: make(map[string]types.UID)}
	if err := fixture.cleanup(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := fixture.cleanup(t.Context()); err != nil {
		t.Fatal(err)
	}
	deletes := 0
	for _, action := range client.Actions() {
		deletion, ok := action.(clienttesting.DeleteAction)
		if !ok {
			continue
		}
		deletes++
		options := deletion.GetDeleteOptions()
		if options.Preconditions == nil || options.Preconditions.UID == nil || *options.Preconditions.UID != "created" {
			t.Fatal("uncertain-create cleanup omitted UID precondition")
		}
	}
	if deletes != 1 {
		t.Fatalf("cleanup deleted %d times", deletes)
	}
}

func TestGapBackendRequiresUIDReadinessAddressAndTranslatedPort(t *testing.T) {
	ready, port := true, int32(8080)
	fixture := &gapFixture{family: gapIPv4, pods: map[string]*corev1.Pod{
		gapRemote: {
			ObjectMeta: metav1.ObjectMeta{UID: "backend"},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Ports: []corev1.ContainerPort{{Name: "api", ContainerPort: 8080}}}}},
			Status:     corev1.PodStatus{PodIPs: []corev1.PodIP{{IP: "10.0.0.2"}}},
		},
	}}
	endpoint := discoveryv1.EndpointSlice{
		Ports:     []discoveryv1.EndpointPort{{Port: &port}},
		Endpoints: []discoveryv1.Endpoint{{TargetRef: &corev1.ObjectReference{UID: "backend"}, Addresses: []string{"10.0.0.2"}, Conditions: discoveryv1.EndpointConditions{Ready: &ready}}},
	}
	if !fixture.backendMatches([]discoveryv1.EndpointSlice{endpoint}, gapRemote) {
		t.Fatal("valid ready backend rejected")
	}
	wrong := endpoint.DeepCopy()
	wrong.Endpoints[0].TargetRef.UID = "old-backend"
	if fixture.backendMatches([]discoveryv1.EndpointSlice{*wrong}, gapRemote) {
		t.Fatal("stale backend UID accepted")
	}
	port = 8082
	if fixture.backendMatches([]discoveryv1.EndpointSlice{endpoint}, gapRemote) {
		t.Fatal("stale translated target port accepted")
	}
}
