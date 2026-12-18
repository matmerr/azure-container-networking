package conformance

import (
	"errors"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/cache"
)

func TestPlacementRecorderRetainsAssignedPodsWithoutCountingUpdatesTwice(t *testing.T) {
	recorder := &placementRecorder{pods: make(map[string]CorePlacement)}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "netpol-x-test", Name: "a", UID: types.UID("pod-one")}}
	recorder.observe(pod)
	pod.Spec.NodeName = "node-one"
	pod.Status.Phase = corev1.PodRunning
	recorder.observe(pod)
	compacted, compactErr := compactPlacementPod(pod)
	if compactErr != nil {
		t.Fatal(compactErr)
	}
	recorder.observe(compacted)
	placements, err := recorder.snapshot()
	if err != nil || len(placements) != 1 || placements[0].Node != "node-one" || len(placements[0].Running) != 1 {
		t.Fatalf("placements=%+v err=%v", placements, err)
	}
	recorder.remove(cache.DeletedFinalStateUnknown{Obj: pod})
	placements, err = recorder.snapshot()
	if err != nil || len(placements) != 1 || placements[0].Deleted == nil {
		t.Fatalf("deleted pod placement lost: %+v err=%v", placements, err)
	}
	pod.UID = "pod-two"
	pod.Namespace = "udp-network-policy-x-test"
	pod.DeletionTimestamp = &metav1.Time{Time: time.Now().Add(-time.Second)}
	recorder.observe(pod)
	placements, err = recorder.snapshot()
	if err != nil || len(placements) != 2 || placements[1].presentAt(time.Now()) {
		t.Fatalf("already-terminating pod counted as active: %+v err=%v", placements, err)
	}
	pod.UID = "pod-three"
	pod.Namespace = "sctp-network-policy-x-test"
	pod.DeletionTimestamp = nil
	recorder.observe(pod)
	placements, err = recorder.snapshot()
	if err != nil || len(placements) != 3 {
		t.Fatalf("SCTP namespace missing from placement: %+v err=%v", placements, err)
	}
	recorder.observe(&corev1.Namespace{})
	if _, err := recorder.snapshot(); !errors.Is(err, ErrCoreCoverage) {
		t.Fatalf("unexpected informer objects silently ignored: %v", err)
	}
}

func TestPlacementIsPerCaseNotUnionAcrossSuite(t *testing.T) {
	start := time.Unix(1000, 0)
	deleted := start.Add(time.Minute)
	firstBody := start.Add(30 * time.Second)
	secondBody := start.Add(150 * time.Second)
	report := &CoreRunReport{
		Nodes: []string{"node-one", "node-two"},
		Coverage: &CoreCoverage{Passed: true, Cases: []CoreCaseResult{
			{Name: "NetworkPolicy between server and client first", State: corePassed, BodyFinished: firstBody},
			{Name: "NetworkPolicy between server and client second", State: corePassed, BodyFinished: secondBody},
		}},
		Placements: []CorePlacement{
			runningPlacement("node-one", start.Add(time.Second), &deleted),
			runningPlacement("node-two", start.Add(2*time.Minute+time.Second), nil),
		},
	}
	if err := verifyCorePlacements(report, CoreOptions{Mode: "full"}); !errors.Is(err, ErrCoreCoverage) || report.Coverage.Passed {
		t.Fatalf("suite-wide node union misrepresented as per-case coverage: %+v err=%v", report, err)
	}
	report.Coverage.Passed = true
	report.Placements = append(report.Placements,
		runningPlacement("node-two", start.Add(time.Second), &deleted),
		runningPlacement("node-one", start.Add(2*time.Minute+time.Second), nil),
	)
	if err := verifyCorePlacements(report, CoreOptions{Mode: "full"}); err != nil || !report.Coverage.Passed {
		t.Fatalf("rejected actual two-node placement in both cases: %+v err=%v", report, err)
	}

	for index := range report.Coverage.Cases {
		result := &report.Coverage.Cases[index]
		if len(result.ObservedNodes) != 2 {
			t.Fatalf("reverification duplicated observed nodes: %+v", result)
		}
	}
}

func runningPlacement(node string, started time.Time, ended *time.Time) CorePlacement {
	return CorePlacement{
		Node: node, Observed: started, Deleted: ended,
		Running: []CoreRunningInterval{{Started: started, Ended: ended}},
	}
}

func TestPlacementRejectsPendingOrFailedPods(t *testing.T) {
	start := time.Unix(1000, 0)
	placement := CorePlacement{Observed: start}
	recordRunningPhase(&placement, corev1.PodPending, start)
	if placement.presentAt(start.Add(time.Second)) {
		t.Fatal("assigned but pending pod counted toward coverage")
	}
	recordRunningPhase(&placement, corev1.PodRunning, start.Add(time.Second))
	recordRunningPhase(&placement, corev1.PodFailed, start.Add(3*time.Second))
	if !placement.presentAt(start.Add(2*time.Second)) || placement.presentAt(start.Add(4*time.Second)) {
		t.Fatal("failed pod running interval is inaccurate")
	}
	recordRunningPhase(&placement, corev1.PodRunning, start.Add(5*time.Second))
	if !placement.presentAt(start.Add(2*time.Second)) || !placement.presentAt(start.Add(6*time.Second)) {
		t.Fatal("resumed pod lost its earlier or current running interval")
	}
}

func TestPlacementAccountsForPodsReusedByUpstream(t *testing.T) {
	start := time.Unix(1000, 0)
	report := &CoreRunReport{
		Nodes: []string{"node-one", "node-two"},
		Coverage: &CoreCoverage{Passed: true, Cases: []CoreCaseResult{
			{Name: "NetworkPolicy between server and client first", State: corePassed, BodyFinished: start.Add(time.Minute)},
			{Name: "NetworkPolicy between server and client reused", State: corePassed, BodyFinished: start.Add(3 * time.Minute)},
		}},
		Placements: []CorePlacement{
			runningPlacement("node-one", start.Add(-time.Minute), nil),
			runningPlacement("node-two", start.Add(-time.Minute), nil),
		},
	}

	if err := verifyCorePlacements(report, CoreOptions{Mode: "full"}); err != nil || !report.Coverage.Passed {
		t.Fatalf("reused upstream pods lost from subsequent cases: %+v err=%v", report, err)
	}
	report.Coverage.Cases[0].BodyFinished = time.Time{}
	if err := verifyCorePlacements(report, CoreOptions{Mode: "full"}); !errors.Is(err, ErrCoreCoverage) {
		t.Fatalf("missing It-body completion silently accepted: %v", err)
	}
}
