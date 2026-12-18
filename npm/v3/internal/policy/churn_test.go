package policy

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

func TestAddressOwnershipDuringPodChurn(t *testing.T) {
	tests := []struct {
		name   string
		change func(*Resources)
		winner types.UID
	}{
		{"newer pod", func(*Resources) {}, "a/new"},
		{"nonterminating pod", func(r *Resources) {
			now := metav1.NewTime(time.Unix(200, 0))
			r.Pods[1].DeletionTimestamp = &now
		}, "a/old"},
		{"explicit address override", func(r *Resources) {
			r.WorkloadAddresses = map[types.UID][]netip.Addr{
				"a/old": {netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("fd00::1")},
			}
		}, "a/old"},
		{"deterministic UID tie", func(r *Resources) {
			r.Pods[1].CreationTimestamp = r.Pods[0].CreationTimestamp
		}, "a/old"},
		{"remote newer owner", func(r *Resources) { r.Pods[1].Spec.NodeName = testRemoteNode }, "a/new"},
		{"name reused with new UID", func(r *Resources) { r.Pods[1].Name = r.Pods[0].Name }, "a/new"},
		{"terminal pod excluded", func(r *Resources) { r.Pods[1].Status.Phase = corev1.PodFailed }, "a/old"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			old := testPod("a", "old", "10.0.0.1", map[string]string{"role": "old"})
			next := testPod("a", "new", "10.0.0.1", map[string]string{"role": "new"})
			old.CreationTimestamp = metav1.NewTime(time.Unix(100, 0))
			next.CreationTimestamp = metav1.NewTime(time.Unix(150, 0))
			old.Status.PodIPs = []corev1.PodIP{{IP: old.Status.PodIP}, {IP: "fd00::1"}}
			next.Status.PodIPs = []corev1.PodIP{{IP: next.Status.PodIP}, {IP: "fd00::2"}}
			p := testPolicy("a", "isolate-old", selector("role", "old"))
			resources := Resources{NodeName: "local", Pods: []*corev1.Pod{old, next}, Policies: []*networkingv1.NetworkPolicy{p}}
			tt.change(&resources)
			snapshot := buildTest(t, resources)
			winningIdentity := snapshot.Addresses[netip.MustParseAddr("fd00::1")]
			if tt.winner == next.UID {
				winningIdentity = snapshot.Addresses[netip.MustParseAddr("fd00::2")]
			}
			if snapshot.Addresses[netip.MustParseAddr("10.0.0.1")] != winningIdentity {
				t.Fatal("duplicate IP did not receive the preferred owner's identity")
			}
			oldEndpoint := snapshot.Pods[old.UID]
			if !snapshot.Classes[oldEndpoint.ClassID].IngressIsolated {
				t.Fatal("a losing pod must retain its policy class")
			}
			if slices.Contains(oldEndpoint.Addresses, netip.MustParseAddr("10.0.0.1")) != (tt.winner == old.UID) {
				t.Fatal("losing endpoint retained another pod's IP")
			}
			slices.Reverse(resources.Pods)
			if reversed := buildTest(t, resources); !reflect.DeepEqual(snapshot, reversed) {
				t.Fatal("input order changed IP ownership")
			}
		})
	}
}

func TestNamedPortsUseKubernetesFirstContainerMatch(t *testing.T) {
	pod := testPod("a", "server", "10.0.0.1", nil)
	declarePort(pod, "http", corev1.ProtocolTCP, 8080)
	declarePort(pod, "http", corev1.ProtocolTCP, 9090)
	always := corev1.ContainerRestartPolicyAlways
	pod.Spec.InitContainers = []corev1.Container{{
		Name: "sidecar", RestartPolicy: &always, Ports: []corev1.ContainerPort{{Name: "http", ContainerPort: 7070}},
	}}
	p := testPolicy("a", "named", selector())
	p.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{Ports: []networkingv1.NetworkPolicyPort{namedPort("", "http")}}}
	resources := Resources{Pods: []*corev1.Pod{pod}, Policies: []*networkingv1.NetworkPolicy{p}}
	first := buildTest(t, resources)
	expectFlow(t, first, flow("203.0.113.1", pod.Status.PodIP, 6, 8080), true)
	expectFlow(t, first, flow("203.0.113.1", pod.Status.PodIP, 6, 9090), false)
	expectFlow(t, first, flow("203.0.113.1", pod.Status.PodIP, 6, 7070), false)
	slices.Reverse(pod.Spec.Containers)
	second := buildTest(t, resources)
	expectFlow(t, second, flow("203.0.113.1", pod.Status.PodIP, 6, 9090), true)
	expectFlow(t, second, flow("203.0.113.1", pod.Status.PodIP, 6, 8080), false)
	pod.Spec.Containers = nil
	expectFlow(t, buildTest(t, resources), flow("203.0.113.1", pod.Status.PodIP, 6, 7070), true)
	expectFlow(t, first, flow("203.0.113.1", pod.Status.PodIP, 6, 8080), true)
}

func TestPolicyTypesIgnoreRulesInUnlistedDirections(t *testing.T) {
	pod := testPod("a", "server", "10.0.0.1", nil)
	inactiveIngress := testPolicy("a", "egress-only", selector(), networkingv1.PolicyTypeEgress)
	inactiveIngress.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{}}
	inactiveEgress := testPolicy("a", "ingress-only", selector(), networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeIngress)
	inactiveEgress.Spec.Egress = []networkingv1.NetworkPolicyEgressRule{{}}
	snapshot := buildTest(t, Resources{
		Pods: []*corev1.Pod{pod}, Policies: []*networkingv1.NetworkPolicy{inactiveIngress, inactiveEgress},
	})
	expectFlow(t, snapshot, flow("203.0.113.1", pod.Status.PodIP, 6, 80), false)
	expectFlow(t, snapshot, flow(pod.Status.PodIP, "203.0.113.1", 6, 80), false)
}

func TestContentIDsSurviveUnrelatedResourceChurn(t *testing.T) {
	server := testPod("a", "server", "10.0.0.1", map[string]string{"role": "server"})
	peer := testPod("a", "peer", "10.0.0.2", map[string]string{"role": "peer"})
	declarePort(server, "http", corev1.ProtocolTCP, 8080)
	p := testPolicy("a", "ingress", selector("role", "server"))
	p.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{
		From:  []networkingv1.NetworkPolicyPeer{{PodSelector: selector("role", "peer")}},
		Ports: []networkingv1.NetworkPolicyPort{namedPort("", "http")},
	}}
	resources := Resources{Pods: []*corev1.Pod{server, peer}, Policies: []*networkingv1.NetworkPolicy{p}}
	first := buildTest(t, resources)
	extra := testPod("0-extra", "earlier", "10.0.0.3", map[string]string{"role": "extra"})
	declarePort(extra, "aaa", corev1.ProtocolTCP, 8081)
	q := testPolicy("0-extra", "earlier", selector("role", "extra"), networkingv1.PolicyTypeEgress)
	q.Spec.Egress = []networkingv1.NetworkPolicyEgressRule{{
		To:    []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "192.0.2.0/24"}}},
		Ports: []networkingv1.NetworkPolicyPort{namedPort("", "aaa")},
	}}
	resources.Pods = append(resources.Pods, extra)
	resources.Policies = append(resources.Policies, q)
	second := buildTest(t, resources)
	for _, pod := range []*corev1.Pod{server, peer} {
		if !reflect.DeepEqual(first.Pods[pod.UID], second.Pods[pod.UID]) {
			t.Fatal("unrelated resource churn changed endpoint identity/class IDs")
		}
	}
	classID := first.Pods[server.UID].ClassID
	if !reflect.DeepEqual(first.Classes[classID], second.Classes[classID]) {
		t.Fatal("unrelated churn changed group or class content IDs")
	}
	for key, port := range first.NamedPorts {
		if second.NamedPorts[key] != port {
			t.Fatal("adding a lexically earlier port name renumbered existing names")
		}
	}
}
