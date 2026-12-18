package policy

import (
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestGroupAndClassIDsSurviveMatchingIdentityChurn(t *testing.T) {
	server := testPod("a", "server", "10.0.0.1", map[string]string{"role": "server"})
	peer := testPod("a", "peer", "10.0.0.2", map[string]string{"role": "peer", "version": "v1"})
	other := testPod("a", "other", "10.0.0.3", map[string]string{"role": "peer", "version": "v2"})
	p := testPolicy("a", "allow-peer", selector("role", "server"))
	p.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{
		From:  []networkingv1.NetworkPolicyPeer{{PodSelector: selector("role", "peer")}},
		Ports: []networkingv1.NetworkPolicyPort{numericPort("", 80, 0)},
	}}
	versionReference := testPolicy("elsewhere", "version-reference", selector("version", "v1"))
	resources := Resources{Pods: []*corev1.Pod{server}, Policies: []*networkingv1.NetworkPolicy{p, versionReference}}
	first := buildTest(t, resources)
	classID := first.Pods[server.UID].ClassID
	groupID := first.Classes[classID].Ingress[0].GroupID
	if len(first.Groups[groupID].Identities) != 0 {
		t.Fatal("initial peer group must be empty")
	}
	expectFlow(t, first, flow(peer.Status.PodIP, server.Status.PodIP, 6, 80), false)
	for _, added := range []*corev1.Pod{peer, other} {
		resources.Pods = append(resources.Pods, added)
		next := buildTest(t, resources)
		if next.Pods[server.UID].ClassID != classID || next.Classes[classID].Ingress[0].GroupID != groupID {
			t.Fatal("adding a matching identity renamed a logical group or endpoint class")
		}
		expectFlow(t, next, flow(added.Status.PodIP, server.Status.PodIP, 6, 80), true)
	}
	full := buildTest(t, resources)
	if len(full.Groups[groupID].Identities) != 2 {
		t.Fatal("distinct matching peer identities were not added to the shared group")
	}
	peer.Labels["role"] = testOtherValue
	removed := buildTest(t, resources)
	if removed.Pods[server.UID].ClassID != classID || len(removed.Groups[groupID].Identities) != 1 {
		t.Fatal("removing a matching identity renamed the group or class")
	}
	if len(first.Groups[groupID].Identities) != 0 || len(full.Groups[groupID].Identities) != 2 {
		t.Fatal("membership updates mutated a published snapshot")
	}
}

func TestGroupIDSurvivesNamespaceLabelChurn(t *testing.T) {
	server := testPod("a", "server", "10.0.0.1", map[string]string{"role": "server"})
	peer := testPod("b", "peer", "10.0.0.2", map[string]string{"role": "peer"})
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "b", Labels: map[string]string{"team": "other"}}}
	p := testPolicy("a", "namespaces", selector("role", "server"))
	p.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{From: []networkingv1.NetworkPolicyPeer{{
		NamespaceSelector: selector("team", "trusted"), PodSelector: selector("role", "peer"),
	}}}}
	resources := Resources{Pods: []*corev1.Pod{server, peer}, Namespaces: []*corev1.Namespace{ns}, Policies: []*networkingv1.NetworkPolicy{p}}
	first := buildTest(t, resources)
	classID := first.Pods[server.UID].ClassID
	groupID := first.Classes[classID].Ingress[0].GroupID
	ns.Labels["team"] = "trusted"
	second := buildTest(t, resources)
	if second.Pods[server.UID].ClassID != classID || second.Classes[classID].Ingress[0].GroupID != groupID ||
		len(second.Groups[groupID].Identities) != 1 {
		t.Fatal("namespace label membership changes must not rename logical groups")
	}
	expectFlow(t, first, flow(peer.Status.PodIP, server.Status.PodIP, 6, 80), false)
	expectFlow(t, second, flow(peer.Status.PodIP, server.Status.PodIP, 6, 80), true)
}

func TestDifferentDefinitionsDoNotAliasCoincidentMembership(t *testing.T) {
	server := testPod("a", "server", "10.0.0.1", map[string]string{"role": "server"})
	p := testPolicy("a", "definitions", selector("role", "server"))
	p.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{
		{From: []networkingv1.NetworkPolicyPeer{{PodSelector: selector("role", "server")}}},
		{From: []networkingv1.NetworkPolicyPeer{{PodSelector: selector()}}},
	}
	resources := Resources{Pods: []*corev1.Pod{server}, Policies: []*networkingv1.NetworkPolicy{p}}
	first := buildTest(t, resources)
	classID := first.Pods[server.UID].ClassID
	rules := first.Classes[classID].Ingress
	if len(first.Groups) != 3 || len(rules) != 2 || rules[0].GroupID == rules[1].GroupID {
		t.Fatal("different selectors must not alias merely because current members coincide")
	}
	other := testPod("a", "other", "10.0.0.2", map[string]string{"role": "other"})
	resources.Pods = append(resources.Pods, other)
	second := buildTest(t, resources)
	if second.Pods[server.UID].ClassID != classID || !slices.Equal(rules, second.Classes[classID].Ingress) {
		t.Fatal("a formerly coincident member set split and renamed an existing definition")
	}
}
