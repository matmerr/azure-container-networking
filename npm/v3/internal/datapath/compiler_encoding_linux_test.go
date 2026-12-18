//go:build linux

package datapath

import (
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

func TestEncodeRealCompilerUniversalGroupMarker(t *testing.T) {
	const uid types.UID = "compiled-pod"
	snapshot, err := policy.Build(policy.Resources{
		NodeName:   "node",
		Namespaces: []*corev1.Namespace{{ObjectMeta: metav1.ObjectMeta{Name: "ns"}}},
		Pods: []*corev1.Pod{{
			ObjectMeta: metav1.ObjectMeta{UID: uid, Namespace: "ns", Name: "pod"},
			Spec:       corev1.PodSpec{NodeName: "node"},
			Status:     corev1.PodStatus{PodIP: "10.0.0.2"},
		}},
		Policies: []*networkingv1.NetworkPolicy{{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "allow-any"},
			Spec: networkingv1.NetworkPolicySpec{
				PodSelector: metav1.LabelSelector{},
				PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress},
				Ingress:     []networkingv1.NetworkPolicyIngressRule{{}},
				Egress:      []networkingv1.NetworkPolicyEgressRule{{}},
			},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	marker, exists := snapshot.Groups[0]
	if !exists || len(marker.Identities) != 0 || len(marker.Prefixes) != 0 {
		t.Fatal("compiler did not emit the empty universal group marker")
	}
	data, err := encode(snapshot, map[types.UID]uint64{uid: 1}, map[[32]byte]boundEndpoint{
		uidKey(uid): {CgroupID: 1, Binding: binding{UID: uidKey(uid), Token: 100}},
	}, nil)
	if err != nil {
		t.Fatalf("encode real compiler output: %v", err)
	}
	if data["endpoints"].count != 1 || data["rules"].count != 2 {
		t.Fatalf("compiled endpoint/rules missing: endpoints=%d rules=%d", data["endpoints"].count, data["rules"].count)
	}
	if data["members"].count != 0 || data["prefixes"].count != 0 {
		t.Fatal("universal marker must not allocate peer membership or prefixes")
	}
	for _, rule := range data["rules"].values.([]ruleValue) {
		if rule.Group != 0 {
			t.Fatalf("compiled any-peer rule lost universal group: %+v", rule)
		}
	}
}
