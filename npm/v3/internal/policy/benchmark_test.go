package policy

import (
	"fmt"
	"net/netip"
	"strconv"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func replicaResources(replicas int) Resources {
	result := Resources{
		NodeName: "local",
		Namespaces: []*corev1.Namespace{
			{ObjectMeta: metav1.ObjectMeta{Name: "app", Labels: map[string]string{"team": "app"}}},
			{ObjectMeta: metav1.ObjectMeta{Name: testOtherValue, Labels: map[string]string{"team": "app"}}},
		},
	}
	unusedPort := int32(1000)
	for i := 0; i < replicas; i++ {
		role, namespace := "client", "app"
		if i%2 == 0 {
			role = "server"
		}
		if i%10 < 2 {
			namespace = testOtherValue
		}
		pod := testPod(namespace, fmt.Sprintf("replica-%05d", i),
			fmt.Sprintf("10.%d.%d.%d", (i+1)>>16, ((i+1)>>8)&255, (i+1)&255),
			map[string]string{"role": role})
		for key := 0; key < 12; key++ {
			pod.Labels[fmt.Sprintf("irrelevant.example/key-%d", key)] = fmt.Sprintf("unique-%d-%d", i, key)
		}
		declarePort(pod, "unused", corev1.ProtocolTCP, unusedPort)
		unusedPort++
		if unusedPort == 61000 {
			unusedPort = 1000
		}
		if role == "server" {
			declarePort(pod, "service", corev1.ProtocolTCP, 8080)
		}
		if i%4 < 2 {
			pod.Spec.NodeName = testRemoteNode
		}
		result.Pods = append(result.Pods, pod)
	}
	// Syntactically different/repeated selectors and policies must share their
	// identity groups, endpoint classes, and normalized rules.
	for i := 0; i < 24; i++ {
		in := testPolicy("app", fmt.Sprintf("in-%02d", i), selector("role", "server"))
		in.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{
			From: []networkingv1.NetworkPolicyPeer{
				{NamespaceSelector: selector("team", "app"), PodSelector: selector("role", "client")},
			},
			Ports: []networkingv1.NetworkPolicyPort{namedPort("", "service")},
		}}
		out := testPolicy("app", fmt.Sprintf("out-%02d", i), selector("role", "client"), networkingv1.PolicyTypeEgress)
		out.Spec.Egress = []networkingv1.NetworkPolicyEgressRule{{
			To: []networkingv1.NetworkPolicyPeer{
				{NamespaceSelector: selector("team", "app"), PodSelector: selector("role", "server")},
			},
			Ports: []networkingv1.NetworkPolicyPort{namedPort("", "service")},
		}}
		result.Policies = append(result.Policies, in, out)
	}
	return result
}

type snapshotSize struct {
	identities, classes, groups, members, prefixes, rules, namedPorts int
}

func measureSnapshot(snapshot *Snapshot) snapshotSize {
	ids := make(map[uint32]bool)
	for _, id := range snapshot.Addresses {
		ids[id] = true
	}
	result := snapshotSize{
		identities: len(ids), classes: len(snapshot.Classes), groups: len(snapshot.Groups), namedPorts: len(snapshot.NamedPorts),
	}
	for _, group := range snapshot.Groups {
		result.members += len(group.Identities)
		result.prefixes += len(group.Prefixes)
	}
	for _, class := range snapshot.Classes {
		result.rules += len(class.Ingress) + len(class.Egress)
	}
	return result
}

func assertReplicaSize(t testing.TB, snapshot *Snapshot, replicas int) snapshotSize {
	t.Helper()
	size := measureSnapshot(snapshot)
	if len(snapshot.Addresses) != replicas || len(snapshot.Pods) != replicas/2 {
		t.Fatalf("missing endpoint/peer addresses: pods=%d addresses=%d", len(snapshot.Pods), len(snapshot.Addresses))
	}
	if size.identities != 4 || size.classes != 3 || size.groups != 3 ||
		size.members != 4 || size.prefixes != 0 || size.rules != 2 || size.namedPorts != 2 {
		t.Fatalf("replica-proportional or quadratic policy expansion: %+v", size)
	}
	return size
}

func TestReplicaScaling(t *testing.T) {
	var previous snapshotSize
	for _, replicas := range []int{1000, 10000} {
		t.Run(strconv.Itoa(replicas), func(t *testing.T) {
			snapshot := buildTest(t, replicaResources(replicas))
			size := assertReplicaSize(t, snapshot, replicas)
			if previous != (snapshotSize{}) && size != previous {
				t.Fatalf("10x replicas changed policy structure: before=%+v after=%+v", previous, size)
			}
			previous = size
		})
	}
}

// Run with: go test ./internal/policy -run '^$' -bench BenchmarkBuildReplicas -benchmem
func BenchmarkBuildReplicas(b *testing.B) {
	for _, replicas := range []int{1000, 10000} {
		b.Run(strconv.Itoa(replicas), func(b *testing.B) {
			resources := replicaResources(replicas)
			snapshot := buildTest(b, resources)
			size := assertReplicaSize(b, snapshot, replicas)
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				var err error
				snapshot, err = Build(resources)
				if err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			b.ReportMetric(float64(size.identities), "identities")
			b.ReportMetric(float64(size.classes), "classes")
			b.ReportMetric(float64(size.groups), "groups")
			b.ReportMetric(float64(size.members), "members")
			b.ReportMetric(float64(len(snapshot.Addresses)), "addresses")
		})
	}
}

func BenchmarkEvaluateNewFlow(b *testing.B) {
	snapshot := buildTest(b, replicaResources(10000))
	var source, destination netip.Addr
	uid := snapshot.Pods["app/replica-00002"].UID
	for _, pod := range snapshot.Pods {
		if pod.UID == uid {
			destination = pod.Addresses[0]
		}
		if pod.UID == "app/replica-00003" {
			source = pod.Addresses[0]
		}
	}
	f := Flow{source, destination, 6, 8080}
	if !snapshot.AllowsDirection(uid, Ingress, f) {
		b.Fatal("benchmark flow is not allowed")
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if !snapshot.AllowsDirection(uid, Ingress, f) {
			b.Fatal("flow unexpectedly denied")
		}
	}
}
