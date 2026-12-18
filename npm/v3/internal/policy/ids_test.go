package policy

import (
	"fmt"
	"math"
	"reflect"
	"slices"
	"strconv"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func collisionResources() Resources {
	client := testPod("a", "client", "10.0.0.1", map[string]string{"role": "client"})
	a := testPod("a", "a", "10.0.0.2", map[string]string{"role": "server"})
	b := testPod("a", "b", "10.0.0.3", map[string]string{"role": "server"})
	declarePort(a, "http", corev1.ProtocolTCP, 8080)
	declarePort(a, "admin", corev1.ProtocolTCP, 8443)
	declarePort(b, "http", corev1.ProtocolTCP, 9090)
	declarePort(b, "admin", corev1.ProtocolTCP, 9443)
	in := testPolicy("a", "in", selector("role", "server"))
	in.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{
		{From: []networkingv1.NetworkPolicyPeer{{PodSelector: selector("role", "client")}}, Ports: []networkingv1.NetworkPolicyPort{namedPort("", "http")}},
		{From: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "203.0.113.0/24"}}}, Ports: []networkingv1.NetworkPolicyPort{numericPort("", 443, 0)}},
	}
	out := testPolicy("a", "out", selector("role", "client"), networkingv1.PolicyTypeEgress)
	out.Spec.Egress = []networkingv1.NetworkPolicyEgressRule{
		{To: []networkingv1.NetworkPolicyPeer{{PodSelector: selector("role", "server")}}, Ports: []networkingv1.NetworkPolicyPort{namedPort("", "http")}},
		{To: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "198.51.100.0/24"}}}, Ports: []networkingv1.NetworkPolicyPort{namedPort("", "admin")}},
	}
	return Resources{Pods: []*corev1.Pod{client, a, b}, Policies: []*networkingv1.NetworkPolicy{in, out}}
}

func TestInjectedCollisionsResolveAcrossEveryIDDomain(t *testing.T) {
	for _, start := range []uint32{0, math.MaxUint32} {
		t.Run(strconv.FormatUint(uint64(start), 10), func(t *testing.T) {
			resources := collisionResources()
			hash := func(string, string) uint32 { return start }
			snapshot, err := buildWithHash(resources, hash)
			if err != nil {
				t.Fatal(err)
			}
			expectFlow(t, snapshot, flow("10.0.0.1", "10.0.0.2", 6, 8080), true)
			expectFlow(t, snapshot, flow("10.0.0.1", "10.0.0.2", 6, 9090), false)
			expectFlow(t, snapshot, flow("10.0.0.1", "10.0.0.3", 6, 9090), true)
			expectFlow(t, snapshot, flow("203.0.113.1", "10.0.0.2", 6, 443), true)
			expectFlow(t, snapshot, flow("203.0.113.1", "10.0.0.2", 6, 8080), false)
			if size := measureSnapshot(snapshot); size.identities != 3 || size.groups != 5 ||
				size.classes != 4 || size.namedPorts != 4 {
				t.Fatalf("colliding content silently aliased: %+v", size)
			}
			for _, id := range snapshot.Addresses {
				if id == 0 {
					t.Fatal("regular pod was assigned reserved identity zero")
				}
			}
			for key := range snapshot.NamedPorts {
				if key.IdentityID == 0 || key.NameID == 0 {
					t.Fatal("named-port resolution used reserved ID zero")
				}
			}
			slices.Reverse(resources.Pods)
			slices.Reverse(resources.Policies)
			for _, policy := range resources.Policies {
				slices.Reverse(policy.Spec.Ingress)
				slices.Reverse(policy.Spec.Egress)
			}
			reordered, err := buildWithHash(resources, hash)
			if err != nil || !reflect.DeepEqual(snapshot, reordered) {
				t.Fatalf("collision resolution depends on input order: %v", err)
			}
		})
	}
}

func TestManyDistinctIdentitiesWithOneInjectedHash(t *testing.T) {
	resources := Resources{}
	for i := 0; i < 2000; i++ {
		resources.Pods = append(resources.Pods, testPod("a", strconv.Itoa(i),
			fmt.Sprintf("10.0.%d.%d", (i+1)>>8, (i+1)&255), map[string]string{"id": strconv.Itoa(i)}))
	}
	p := testPolicy("a", "all", &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{
		Key: "id", Operator: metav1.LabelSelectorOpExists,
	}}}, networkingv1.PolicyTypeEgress)
	p.Spec.Egress = []networkingv1.NetworkPolicyEgressRule{{Ports: []networkingv1.NetworkPolicyPort{numericPort("", 80, 0)}}}
	resources.Policies = []*networkingv1.NetworkPolicy{p}
	snapshot, err := buildWithHash(resources, func(string, string) uint32 { return 1 })
	if err != nil {
		t.Fatal(err)
	}
	if size := measureSnapshot(snapshot); size.identities != len(resources.Pods) || size.classes != 2 {
		t.Fatalf("forced collisions lost distinct identities or class sharing: %+v", size)
	}
}

func TestRealNamedPortHashCollisionDoesNotRejectSnapshot(t *testing.T) {
	p := testPolicy("a", "collision", selector(), networkingv1.PolicyTypeEgress)
	p.Spec.Egress = []networkingv1.NetworkPolicyEgressRule{{Ports: []networkingv1.NetworkPolicyPort{
		namedPort("", "p5593f92d"), namedPort("", "p680c1fc2"),
	}}}
	pod := testPod("a", "pod", "10.0.0.1", nil)
	snapshot := buildTest(t, Resources{Pods: []*corev1.Pod{pod}, Policies: []*networkingv1.NetworkPolicy{p}})
	rules := snapshot.Classes[snapshot.Pods[pod.UID].ClassID].Egress
	if len(rules) != 2 || rules[0].NamedPortID == rules[1].NamedPortID {
		t.Fatalf("distinct colliding names did not receive distinct IDs: %v", rules)
	}
}

func TestIDAllocatorWrapAndExhaustion(t *testing.T) {
	allocator := idAllocator{next: make(map[uint32]uint32), limit: 3}
	for _, want := range []uint32{3, 1, 2} {
		if got, err := allocator.claim(3); err != nil || got != want {
			t.Fatalf("claim: got %d, %v; want %d", got, err, want)
		}
	}
	if _, err := allocator.claim(1); err == nil {
		t.Fatal("an exhausted ID space must fail explicitly")
	}
}
