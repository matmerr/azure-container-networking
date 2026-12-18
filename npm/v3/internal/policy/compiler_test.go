package policy

import (
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
)

const (
	testOtherValue = "other"
	testRemoteNode = "remote"
)

func testPod(namespace, name, ip string, podLabels map[string]string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			UID: types.UID(namespace + "/" + name), Namespace: namespace, Name: name, Labels: podLabels,
		},
		Spec:   corev1.PodSpec{NodeName: "local"},
		Status: corev1.PodStatus{PodIP: ip},
	}
}

func selector(pairs ...string) *metav1.LabelSelector {
	result := &metav1.LabelSelector{MatchLabels: make(map[string]string)}
	for i := 0; i < len(pairs); i += 2 {
		result.MatchLabels[pairs[i]] = pairs[i+1]
	}
	return result
}

func testPolicy(namespace, name string, target *metav1.LabelSelector, directions ...networkingv1.PolicyType) *networkingv1.NetworkPolicy {
	return &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
		Spec:       networkingv1.NetworkPolicySpec{PodSelector: *target, PolicyTypes: directions},
	}
}

func numericPort(protocol corev1.Protocol, first, last int32) networkingv1.NetworkPolicyPort {
	port := intstr.FromInt32(first)
	result := networkingv1.NetworkPolicyPort{Port: &port}
	if protocol != "" {
		result.Protocol = &protocol
	}
	if last != 0 {
		result.EndPort = &last
	}
	return result
}

func namedPort(protocol corev1.Protocol, name string) networkingv1.NetworkPolicyPort {
	port := intstr.FromString(name)
	result := networkingv1.NetworkPolicyPort{Port: &port}
	if protocol != "" {
		result.Protocol = &protocol
	}
	return result
}

func declarePort(pod *corev1.Pod, name string, protocol corev1.Protocol, port int32) {
	pod.Spec.Containers = append(pod.Spec.Containers, corev1.Container{
		Name: fmt.Sprintf("container-%d", len(pod.Spec.Containers)),
		Ports: []corev1.ContainerPort{{
			Name: name, Protocol: protocol, ContainerPort: port,
		}},
	})
}

func buildTest(t testing.TB, resources Resources) *Snapshot {
	t.Helper()
	snapshot, err := Build(resources)
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func flow(source, destination string, protocol uint8, port uint16) Flow {
	return Flow{netip.MustParseAddr(source), netip.MustParseAddr(destination), protocol, port}
}

func expectFlow(t *testing.T, snapshot *Snapshot, f Flow, want bool) {
	t.Helper()
	if got := snapshot.Allows(f); got != want {
		t.Errorf("flow %+v: got %v, want %v", f, got, want)
	}
}

func TestDefaultsTargetSelectionAndIsolation(t *testing.T) {
	client := testPod("a", "client", "10.0.0.1", map[string]string{"role": "client"})
	server := testPod("a", "server", "10.0.0.2", map[string]string{"role": "server"})
	otherNamespace := testPod("b", "server", "10.0.0.3", map[string]string{"role": "server"})
	resources := Resources{Pods: []*corev1.Pod{client, server, otherNamespace}}
	f := flow(client.Status.PodIP, server.Status.PodIP, 6, 80)
	expectFlow(t, buildTest(t, resources), f, true)

	denyIngress := testPolicy("a", "deny-ingress", selector("role", "server"))
	resources.Policies = []*networkingv1.NetworkPolicy{denyIngress}
	snapshot := buildTest(t, resources)
	class := snapshot.Classes[snapshot.Pods[server.UID].ClassID]
	if !class.IngressIsolated || class.EgressIsolated {
		t.Fatalf("omitted types must default to ingress only: %+v", class)
	}
	expectFlow(t, snapshot, f, false)
	expectFlow(t, snapshot, flow(server.Status.PodIP, client.Status.PodIP, 6, 80), true)
	expectFlow(t, snapshot, flow(client.Status.PodIP, otherNamespace.Status.PodIP, 6, 80), true)

	allowIngress := testPolicy("a", "allow-ingress", selector("role", "server"))
	allowIngress.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{}}
	resources.Policies = append(resources.Policies, allowIngress)
	expectFlow(t, buildTest(t, resources), f, true)

	denyEgress := testPolicy("a", "deny-egress", selector("role", "client"), networkingv1.PolicyTypeEgress)
	resources.Policies = append(resources.Policies, denyEgress)
	snapshot = buildTest(t, resources)
	expectFlow(t, snapshot, f, false)
	if !snapshot.AllowsDirection(server.UID, Ingress, f) {
		t.Fatal("ingress allowance must not be changed by source egress isolation")
	}

	allowEgress := testPolicy("a", "allow-egress", selector("role", "client"))
	allowEgress.Spec.Egress = []networkingv1.NetworkPolicyEgressRule{{}}
	resources.Policies = append(resources.Policies, allowEgress)
	snapshot = buildTest(t, resources)
	expectFlow(t, snapshot, f, true)
	class = snapshot.Classes[snapshot.Pods[client.UID].ClassID]
	if !class.IngressIsolated || !class.EgressIsolated {
		t.Fatalf("omitted types with egress must default to both directions: %+v", class)
	}
	expectFlow(t, snapshot, flow(server.Status.PodIP, client.Status.PodIP, 6, 80), false)
}

func TestPeerSelectorsANDAndOR(t *testing.T) {
	target := testPod("app", "target", "10.0.0.1", map[string]string{"role": "server"})
	localClient := testPod("app", "local-client", "10.0.0.2", map[string]string{"role": "client"})
	blueClient := testPod("blue", "client", "10.0.1.1", map[string]string{"role": "client"})
	blueServer := testPod("blue", "server", "10.0.1.2", map[string]string{"role": "server"})
	redClient := testPod("red", "client", "10.0.2.1", map[string]string{"role": "client"})
	resources := Resources{
		Pods: []*corev1.Pod{target, localClient, blueClient, blueServer, redClient},
		Namespaces: []*corev1.Namespace{
			{ObjectMeta: metav1.ObjectMeta{Name: "app"}},
			{ObjectMeta: metav1.ObjectMeta{Name: "blue", Labels: map[string]string{"team": "blue"}}},
			{ObjectMeta: metav1.ObjectMeta{Name: "red", Labels: map[string]string{"team": "red"}}},
		},
	}
	tests := []struct {
		name  string
		peers []networkingv1.NetworkPolicyPeer
		want  []bool // local client, blue client, blue server, red client, external
	}{
		{"same namespace pod selector", []networkingv1.NetworkPolicyPeer{{PodSelector: selector("role", "client")}}, []bool{true, false, false, false, false}},
		{"namespace and pod", []networkingv1.NetworkPolicyPeer{{PodSelector: selector("role", "client"), NamespaceSelector: selector("team", "blue")}}, []bool{false, true, false, false, false}},
		{"peer list union", []networkingv1.NetworkPolicyPeer{{PodSelector: selector("role", "client")}, {NamespaceSelector: selector("team", "blue")}}, []bool{true, true, true, false, false}},
		{"empty namespace selector", []networkingv1.NetworkPolicyPeer{{NamespaceSelector: selector()}}, []bool{true, true, true, true, false}},
		{"empty pod selector", []networkingv1.NetworkPolicyPeer{{PodSelector: selector()}}, []bool{true, false, false, false, false}},
		{"empty peers", nil, []bool{true, true, true, true, true}},
		{"namespace name", []networkingv1.NetworkPolicyPeer{{NamespaceSelector: selector(corev1.LabelMetadataName, "blue")}}, []bool{false, true, true, false, false}},
		{"no matches", []networkingv1.NetworkPolicyPeer{{PodSelector: selector("missing", "value")}}, []bool{false, false, false, false, false}},
	}
	sources := []string{localClient.Status.PodIP, blueClient.Status.PodIP, blueServer.Status.PodIP, redClient.Status.PodIP, "203.0.113.1"}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := testPolicy("app", "test", selector("role", "server"))
			p.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{From: tt.peers}}
			resources.Policies = []*networkingv1.NetworkPolicy{p}
			snapshot := buildTest(t, resources)
			for i, source := range sources {
				expectFlow(t, snapshot, flow(source, target.Status.PodIP, 6, 80), tt.want[i])
			}
		})
	}
}

func TestSelectorExpressionsAndMissingLabel(t *testing.T) {
	target := testPod("a", "target", "10.0.0.1", map[string]string{"role": "server"})
	peer := testPod("a", "peer", "10.0.0.2", map[string]string{"role": "client", "present": "", "tier": "frontend"})
	p := testPolicy("a", "expressions", &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{
		Key: "role", Operator: metav1.LabelSelectorOpIn, Values: []string{"server"},
	}}})
	p.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{From: []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{
		MatchExpressions: []metav1.LabelSelectorRequirement{
			{Key: "present", Operator: metav1.LabelSelectorOpExists},
			{Key: "absent", Operator: metav1.LabelSelectorOpDoesNotExist},
			{Key: "tier", Operator: metav1.LabelSelectorOpIn, Values: []string{"frontend", "worker"}},
			{Key: "blocked", Operator: metav1.LabelSelectorOpNotIn, Values: []string{"true"}},
		},
	}}}}}
	resources := Resources{Pods: []*corev1.Pod{target, peer}, Policies: []*networkingv1.NetworkPolicy{p}}
	expectFlow(t, buildTest(t, resources), flow(peer.Status.PodIP, target.Status.PodIP, 6, 80), true)
	delete(peer.Labels, "present")
	expectFlow(t, buildTest(t, resources), flow(peer.Status.PodIP, target.Status.PodIP, 6, 80), false)
}

func TestPortsAndRuleUnionDoNotCrossProduct(t *testing.T) {
	target := testPod("a", "target", "10.0.0.1", map[string]string{"role": "server"})
	a := testPod("a", "a", "10.0.0.2", map[string]string{"peer": "a"})
	b := testPod("a", "b", "10.0.0.3", map[string]string{"peer": "b"})
	p := testPolicy("a", "ports", selector("role", "server"))
	p.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{
		{From: []networkingv1.NetworkPolicyPeer{{PodSelector: selector("peer", "a")}}, Ports: []networkingv1.NetworkPolicyPort{numericPort("", 80, 82)}},
		{
			From:  []networkingv1.NetworkPolicyPeer{{PodSelector: selector("peer", "b")}},
			Ports: []networkingv1.NetworkPolicyPort{numericPort(corev1.ProtocolUDP, 53, 0), numericPort(corev1.ProtocolSCTP, 9000, 0)},
		},
	}
	snapshot := buildTest(t, Resources{Pods: []*corev1.Pod{target, a, b}, Policies: []*networkingv1.NetworkPolicy{p}})
	for _, tt := range []struct {
		source string
		proto  uint8
		port   uint16
		want   bool
	}{
		{a.Status.PodIP, 6, 79, false},
		{a.Status.PodIP, 6, 80, true},
		{a.Status.PodIP, 6, 81, true},
		{a.Status.PodIP, 6, 82, true},
		{a.Status.PodIP, 6, 83, false},
		{a.Status.PodIP, 17, 80, false},
		{a.Status.PodIP, 17, 53, false},
		{b.Status.PodIP, 17, 53, true},
		{b.Status.PodIP, 6, 80, false},
		{b.Status.PodIP, 132, 9000, true},
		{b.Status.PodIP, 6, 9000, false},
	} {
		expectFlow(t, snapshot, flow(tt.source, target.Status.PodIP, tt.proto, tt.port), tt.want)
	}
	p.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{Ports: []networkingv1.NetworkPolicyPort{{}}}}
	snapshot = buildTest(t, Resources{Pods: []*corev1.Pod{target}, Policies: []*networkingv1.NetworkPolicy{p}})
	expectFlow(t, snapshot, flow("203.0.113.1", target.Status.PodIP, 6, 65535), true)
	expectFlow(t, snapshot, flow("203.0.113.1", target.Status.PodIP, 17, 53), false)
	p.Spec.Ingress[0].Ports = nil
	snapshot = buildTest(t, Resources{Pods: []*corev1.Pod{target}, Policies: []*networkingv1.NetworkPolicy{p}})
	expectFlow(t, snapshot, flow("203.0.113.1", target.Status.PodIP, 1, 0), true)
}

func TestEgressSelectorsCIDRsAndNumericPorts(t *testing.T) {
	client := testPod("a", "client", "10.0.0.1", map[string]string{"role": "client"})
	server := testPod("b", "server", "10.0.0.2", map[string]string{"role": "server"})
	other := testPod("b", "other", "10.0.0.3", map[string]string{"role": "other"})
	p := testPolicy("a", "egress", selector("role", "client"), networkingv1.PolicyTypeEgress)
	p.Spec.Egress = []networkingv1.NetworkPolicyEgressRule{
		{
			To: []networkingv1.NetworkPolicyPeer{{
				NamespaceSelector: selector(corev1.LabelMetadataName, "b"),
				PodSelector:       selector("role", "server"),
			}},
			Ports: []networkingv1.NetworkPolicyPort{numericPort("", 80, 81)},
		},
		{
			To:    []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "203.0.113.0/24", Except: []string{"203.0.113.128/25"}}}},
			Ports: []networkingv1.NetworkPolicyPort{numericPort(corev1.ProtocolUDP, 53, 0)},
		},
	}
	snapshot := buildTest(t, Resources{Pods: []*corev1.Pod{client, server, other}, Policies: []*networkingv1.NetworkPolicy{p}})
	for _, tt := range []struct {
		destination string
		protocol    uint8
		port        uint16
		want        bool
	}{
		{server.Status.PodIP, 6, 80, true},
		{server.Status.PodIP, 6, 81, true},
		{server.Status.PodIP, 6, 82, false},
		{server.Status.PodIP, 17, 53, false},
		{other.Status.PodIP, 6, 80, false},
		{"203.0.113.1", 17, 53, true},
		{"203.0.113.128", 17, 53, false},
		{"203.0.113.1", 6, 80, false},
	} {
		expectFlow(t, snapshot, flow(client.Status.PodIP, tt.destination, tt.protocol, tt.port), tt.want)
	}
	expectFlow(t, snapshot, flow(server.Status.PodIP, client.Status.PodIP, 6, 80), true)
}

func TestCIDRSubtractionDualStack(t *testing.T) {
	target := testPod("a", "target", "10.0.0.1", nil)
	target.Status.PodIPs = []corev1.PodIP{{IP: target.Status.PodIP}, {IP: "fd00::1"}}
	p := testPolicy("a", "cidrs", selector())
	p.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{From: []networkingv1.NetworkPolicyPeer{
		{IPBlock: &networkingv1.IPBlock{CIDR: "192.0.2.0/24", Except: []string{"192.0.2.64/26", "192.0.2.80/28", "192.0.2.255/32"}}},
		{IPBlock: &networkingv1.IPBlock{CIDR: "2001:db8::/32", Except: []string{"2001:db8:1::/48", "2001:db8::2/128"}}},
	}}}
	snapshot := buildTest(t, Resources{Pods: []*corev1.Pod{target}, Policies: []*networkingv1.NetworkPolicy{p}})
	for _, tt := range []struct {
		source, destination string
		want                bool
	}{
		{"192.0.2.0", "10.0.0.1", true},
		{"192.0.2.63", "10.0.0.1", true},
		{"192.0.2.64", "10.0.0.1", false},
		{"192.0.2.100", "10.0.0.1", false},
		{"192.0.2.127", "10.0.0.1", false},
		{"192.0.2.128", "10.0.0.1", true},
		{"192.0.2.254", "10.0.0.1", true},
		{"192.0.2.255", "10.0.0.1", false},
		{"192.0.3.1", "10.0.0.1", false},
		{"2001:db8::1", "fd00::1", true},
		{"2001:db8::2", "fd00::1", false},
		{"2001:db8:1::1", "fd00::1", false},
		{"2001:db8:2::1", "fd00::1", true},
		{"2001:db9::1", "fd00::1", false},
	} {
		expectFlow(t, snapshot, flow(tt.source, tt.destination, 6, 80), tt.want)
	}
	for _, group := range snapshot.Groups {
		for _, prefix := range group.Prefixes {
			for _, excluded := range []string{"192.0.2.64", "192.0.2.255", "2001:db8::2", "2001:db8:1::1"} {
				if prefix.Contains(netip.MustParseAddr(excluded)) {
					t.Errorf("exception %s leaked into compiled prefix %s", excluded, prefix)
				}
			}
		}
	}
	p.Spec.Ingress[0].From = []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{
		CIDR: "0.0.0.0/0", Except: []string{"0.0.0.0/1", "128.0.0.0/1"},
	}}}
	snapshot = buildTest(t, Resources{Pods: []*corev1.Pod{target}, Policies: []*networkingv1.NetworkPolicy{p}})
	expectFlow(t, snapshot, flow("203.0.113.1", target.Status.PodIP, 6, 80), false)
}

func TestNamedPortsPerDestinationAndProtocol(t *testing.T) {
	client := testPod("a", "client", "10.0.0.1", map[string]string{"role": "client"})
	serverA := testPod("a", "a", "10.0.0.2", map[string]string{"role": "server"})
	serverB := testPod("a", "b", "10.0.0.3", map[string]string{"role": "server"})
	noPort := testPod("a", "none", "10.0.0.4", map[string]string{"role": "server"})
	declarePort(serverA, "service", "", 8080)
	declarePort(serverB, "service", corev1.ProtocolTCP, 9090)
	declarePort(serverA, "service", corev1.ProtocolUDP, 5353)
	declarePort(serverB, "service", corev1.ProtocolSCTP, 7777)
	in := testPolicy("a", "in", selector("role", "server"))
	in.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{Ports: []networkingv1.NetworkPolicyPort{
		namedPort("", "service"), namedPort(corev1.ProtocolUDP, "service"), namedPort(corev1.ProtocolSCTP, "service"),
	}}}
	out := testPolicy("a", "out", selector("role", "client"), networkingv1.PolicyTypeEgress)
	out.Spec.Egress = []networkingv1.NetworkPolicyEgressRule{{Ports: slices.Clone(in.Spec.Ingress[0].Ports)}}
	snapshot := buildTest(t, Resources{
		Pods: []*corev1.Pod{client, serverA, serverB, noPort}, Policies: []*networkingv1.NetworkPolicy{in, out},
	})
	for _, tt := range []struct {
		destination string
		protocol    uint8
		port        uint16
		want        bool
	}{
		{serverA.Status.PodIP, 6, 8080, true},
		{serverA.Status.PodIP, 6, 9090, false},
		{serverB.Status.PodIP, 6, 9090, true},
		{serverB.Status.PodIP, 6, 8080, false},
		{serverA.Status.PodIP, 17, 5353, true},
		{serverA.Status.PodIP, 6, 5353, false},
		{serverB.Status.PodIP, 132, 7777, true},
		{serverB.Status.PodIP, 17, 7777, false},
		{noPort.Status.PodIP, 6, 8080, false},
		{"203.0.113.1", 6, 8080, false},
	} {
		expectFlow(t, snapshot, flow(client.Status.PodIP, tt.destination, tt.protocol, tt.port), tt.want)
	}
	egress := snapshot.Classes[snapshot.Pods[client.UID].ClassID].Egress
	if len(egress) != 3 {
		t.Fatalf("named egress must stay symbolic, not expand by destination: %+v", egress)
	}
	for _, rule := range egress {
		if rule.NamedPortID == 0 || rule.FirstPort != 0 || rule.LastPort != 0 {
			t.Errorf("egress named port was expanded: %+v", rule)
		}
	}
	for _, server := range []*corev1.Pod{serverA, serverB} {
		for _, rule := range snapshot.Classes[snapshot.Pods[server.UID].ClassID].Ingress {
			if rule.NamedPortID != 0 || rule.FirstPort == 0 || rule.LastPort != rule.FirstPort {
				t.Errorf("ingress named port must resolve to local numeric port: %+v", rule)
			}
		}
	}
}

func TestNodeScopeAndWorkloadAddressLifecycle(t *testing.T) {
	local := testPod("a", "local", "10.0.0.1", map[string]string{"role": "local"})
	remote := testPod("a", "remote", "10.0.0.2", map[string]string{"role": "remote"})
	remote.Spec.NodeName = testRemoteNode
	p := testPolicy("a", "peers", selector("role", "local"))
	p.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{From: []networkingv1.NetworkPolicyPeer{{PodSelector: selector("role", "remote")}}}}
	replacement := netip.MustParseAddr("10.0.0.3")
	resources := Resources{
		NodeName: "local", Pods: []*corev1.Pod{local, remote}, Policies: []*networkingv1.NetworkPolicy{p},
		WorkloadAddresses: map[types.UID][]netip.Addr{local.UID: {replacement}},
	}
	first := buildTest(t, resources)
	if _, found := first.Pods[remote.UID]; found || len(first.Pods) != 1 {
		t.Fatal("remote peers must not acquire local endpoint classes")
	}
	if first.Addresses[netip.MustParseAddr(remote.Status.PodIP)] == 0 {
		t.Fatal("remote pod lost its peer identity")
	}
	if _, found := first.Addresses[netip.MustParseAddr(local.Status.PodIP)]; found {
		t.Fatal("workload address override must remove stale sandbox IP")
	}
	f := flow(remote.Status.PodIP, replacement.String(), 6, 80)
	expectFlow(t, first, f, true)
	local.Status.PodIP = ""
	local.Status.Phase = corev1.PodPending
	expectFlow(t, buildTest(t, resources), f, true)

	resources.WorkloadAddresses[local.UID][0] = netip.MustParseAddr("10.0.0.4")
	second := buildTest(t, resources)
	if _, found := second.Addresses[replacement]; found {
		t.Fatal("replaced workload address remained in snapshot")
	}
	if first.Pods[local.UID].Addresses[0] != replacement {
		t.Fatal("snapshot retained workload address slice")
	}
	resources.WorkloadAddresses[local.UID] = nil
	empty := buildTest(t, resources)
	if len(empty.Pods[local.UID].Addresses) != 0 {
		t.Fatal("present but empty workload override must not fall back to status")
	}
	remote.Spec.HostNetwork = true
	local.Status.Phase = corev1.PodSucceeded
	excluded := buildTest(t, resources)
	if len(excluded.Pods) != 0 || len(excluded.Addresses) != 0 {
		t.Fatal("host-network and terminal pods must not be regular endpoint identities")
	}
}

func TestLifecycleRebuildAndSnapshotOwnership(t *testing.T) {
	client := testPod("clients", "client", "10.0.0.1", map[string]string{"role": "client"})
	server := testPod("app", "server", "10.0.0.2", map[string]string{"role": "server"})
	declarePort(server, "http", corev1.ProtocolTCP, 8080)
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "clients", Labels: map[string]string{"team": "trusted"}}}
	p := testPolicy("app", "allow", selector("role", "server"))
	p.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{
		From:  []networkingv1.NetworkPolicyPeer{{NamespaceSelector: selector("team", "trusted"), PodSelector: selector("role", "client")}},
		Ports: []networkingv1.NetworkPolicyPort{namedPort("", "http")},
	}}
	resources := Resources{Pods: []*corev1.Pod{client, server}, Namespaces: []*corev1.Namespace{ns}, Policies: []*networkingv1.NetworkPolicy{p}}
	first := buildTest(t, resources)
	f := flow(client.Status.PodIP, server.Status.PodIP, 6, 8080)
	expectFlow(t, first, f, true)
	ns.Labels["team"] = "untrusted"
	expectFlow(t, buildTest(t, resources), f, false)
	expectFlow(t, first, f, true)
	ns.Labels["team"] = "trusted"
	client.Labels["role"] = testOtherValue
	expectFlow(t, buildTest(t, resources), f, false)
	client.Labels["role"] = "client"
	server.Spec.Containers[0].Ports[0].ContainerPort = 9090
	second := buildTest(t, resources)
	expectFlow(t, second, f, false)
	expectFlow(t, second, flow(client.Status.PodIP, server.Status.PodIP, 6, 9090), true)
	expectFlow(t, first, f, true)
	resources.Pods = []*corev1.Pod{server}
	expectFlow(t, buildTest(t, resources), f, false)
	resources.Pods = []*corev1.Pod{client, server}
	p.Spec.Ingress = nil
	expectFlow(t, buildTest(t, resources), f, false)
	expectFlow(t, first, f, true)
	resources.Policies = nil
	expectFlow(t, buildTest(t, resources), f, true)
}

func TestNamedEgressPeerLifecycle(t *testing.T) {
	client := testPod("a", "client", "10.0.0.1", map[string]string{"role": "client"})
	peer := testPod("b", "peer", "10.0.0.2", nil)
	peer.Spec.NodeName = testRemoteNode
	declarePort(peer, "http", corev1.ProtocolTCP, 8080)
	p := testPolicy("a", "out", selector(), networkingv1.PolicyTypeEgress)
	p.Spec.Egress = []networkingv1.NetworkPolicyEgressRule{{Ports: []networkingv1.NetworkPolicyPort{namedPort("", "http")}}}
	resources := Resources{NodeName: "local", Pods: []*corev1.Pod{client, peer}, Policies: []*networkingv1.NetworkPolicy{p}}
	old := buildTest(t, resources)
	f := flow(client.Status.PodIP, peer.Status.PodIP, 6, 8080)
	expectFlow(t, old, f, true)
	peer.Spec.Containers[0].Ports[0].ContainerPort = 9090
	next := buildTest(t, resources)
	expectFlow(t, next, f, false)
	expectFlow(t, next, flow(client.Status.PodIP, peer.Status.PodIP, 6, 9090), true)
	expectFlow(t, old, f, true)
	peer.Spec.Containers = nil
	expectFlow(t, buildTest(t, resources), f, false)
	resources.Pods = []*corev1.Pod{client}
	expectFlow(t, buildTest(t, resources), f, false)
}

func TestRestartableInitContainerNamedPorts(t *testing.T) {
	pod := testPod("a", "server", "10.0.0.1", nil)
	always := corev1.ContainerRestartPolicyAlways
	pod.Spec.InitContainers = []corev1.Container{
		{Name: "sidecar", RestartPolicy: &always, Ports: []corev1.ContainerPort{{Name: "http", ContainerPort: 8080}}},
		{Name: "setup", Ports: []corev1.ContainerPort{{Name: "http", ContainerPort: 9090}}},
	}
	p := testPolicy("a", "sidecar", selector())
	p.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{Ports: []networkingv1.NetworkPolicyPort{namedPort("", "http")}}}
	snapshot := buildTest(t, Resources{Pods: []*corev1.Pod{pod}, Policies: []*networkingv1.NetworkPolicy{p}})
	expectFlow(t, snapshot, flow("203.0.113.1", pod.Status.PodIP, 6, 8080), true)
	expectFlow(t, snapshot, flow("203.0.113.1", pod.Status.PodIP, 6, 9090), false)
}

func TestPendingSidecarNamedPortIsolationBeforeStatus(t *testing.T) {
	client := testPod("a", "client", "10.0.0.1", map[string]string{"role": "client"})
	server := testPod("a", "server", "", map[string]string{"role": "server"})
	server.Status.Phase = corev1.PodPending
	always := corev1.ContainerRestartPolicyAlways
	server.Spec.InitContainers = []corev1.Container{
		{
			Name: "sidecar", RestartPolicy: &always,
			Ports: []corev1.ContainerPort{{Name: "http", ContainerPort: 8080}},
			Env:   []corev1.EnvVar{{Name: "IRRELEVANT", Value: "not-an-identity-component"}},
		},
		{Name: "setup", Ports: []corev1.ContainerPort{{Name: "http", ContainerPort: 9090}}},
	}
	in := testPolicy("a", "sidecar-in", selector("role", "server"))
	in.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{
		From:  []networkingv1.NetworkPolicyPeer{{PodSelector: selector("role", "client")}},
		Ports: []networkingv1.NetworkPolicyPort{namedPort("", "http")},
	}}
	out := testPolicy("a", "startup-deny-egress", selector("role", "server"), networkingv1.PolicyTypeEgress)
	resources := Resources{
		Pods: []*corev1.Pod{client, server}, Policies: []*networkingv1.NetworkPolicy{in, out},
		WorkloadAddresses: map[types.UID][]netip.Addr{server.UID: {netip.MustParseAddr("10.0.0.2")}},
	}
	first := buildTest(t, resources)
	expectFlow(t, first, flow(client.Status.PodIP, "10.0.0.2", 6, 8080), true)
	expectFlow(t, first, flow(client.Status.PodIP, "10.0.0.2", 6, 9090), false)
	expectFlow(t, first, flow("203.0.113.1", "10.0.0.2", 6, 8080), false)
	expectFlow(t, first, flow("10.0.0.2", client.Status.PodIP, 6, 80), false)
	server.Spec.InitContainers[0].Env[0].Value = "changed"
	if next := buildTest(t, resources); !reflect.DeepEqual(first, next) {
		t.Fatal("sidecar environment must not affect identities or policy snapshots")
	}
	server.Spec.InitContainers[0].RestartPolicy = nil
	expectFlow(t, buildTest(t, resources), flow(client.Status.PodIP, "10.0.0.2", 6, 8080), false)
	expectFlow(t, first, flow(client.Status.PodIP, "10.0.0.2", 6, 8080), true)
}

func TestAddressScratchOwnershipAcrossLocalAndRemotePods(t *testing.T) {
	a := testPod("a", "a", "10.0.0.1", nil)
	a.Status.PodIPs = []corev1.PodIP{{IP: a.Status.PodIP}, {IP: "fd00::1"}}
	b := testPod("a", "b", "stale-status-ignored", nil)
	c := testPod("a", "c", "", nil)
	remote := testPod("a", "d", "10.0.0.4", nil)
	remote.Spec.NodeName = testRemoteNode
	resources := Resources{
		NodeName: "local", Pods: []*corev1.Pod{remote, c, b, a},
		WorkloadAddresses: map[types.UID][]netip.Addr{b.UID: {
			netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("fd00::2"), netip.MustParseAddr("10.0.0.2"),
		}},
	}
	snapshot := buildTest(t, resources)
	wantA := []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("fd00::1")}
	wantB := []netip.Addr{netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("fd00::2")}
	if !slices.Equal(snapshot.Pods[a.UID].Addresses, wantA) || !slices.Equal(snapshot.Pods[b.UID].Addresses, wantB) {
		t.Fatalf("endpoint addresses aliased reusable scratch: %+v", snapshot.Pods)
	}
	for _, pod := range snapshot.Pods {
		if len(pod.Addresses) != cap(pod.Addresses) {
			t.Fatal("endpoint slice must not expose another endpoint's backing storage")
		}
	}
	a.Status.PodIPs[1].IP = "fd00::99"
	resources.WorkloadAddresses[b.UID][0] = netip.MustParseAddr("10.0.0.99")
	buildTest(t, resources)
	if !slices.Equal(snapshot.Pods[a.UID].Addresses, wantA) || !slices.Equal(snapshot.Pods[b.UID].Addresses, wantB) {
		t.Fatal("rebuilding after input changes mutated a published snapshot")
	}
	if snapshot.Addresses[netip.MustParseAddr(remote.Status.PodIP)] == 0 || len(snapshot.Pods[c.UID].Addresses) != 0 {
		t.Fatal("remote/addressless endpoint handling changed")
	}
}

func TestCanonicalGroupsClassesAndNamespaceIdentity(t *testing.T) {
	a := testPod("a", "a", "10.0.0.1", map[string]string{"role": "same", "irrelevant": "a"})
	b := testPod("a", "b", "10.0.0.2", map[string]string{"role": "same", "irrelevant": "b"})
	c := testPod("b", "c", "10.0.0.3", map[string]string{"role": "same", "irrelevant": "c"})
	declarePort(a, "unused", corev1.ProtocolTCP, 1000)
	declarePort(b, "unused", corev1.ProtocolTCP, 2000)
	p := testPolicy("a", "canonical", selector("role", "same"))
	p.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{
		{From: []networkingv1.NetworkPolicyPeer{{PodSelector: selector("role", "same")}}},
		{From: []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{
			MatchExpressions: []metav1.LabelSelectorRequirement{{
				Key: "role", Operator: metav1.LabelSelectorOpIn, Values: []string{"same"},
			}},
		}}}},
	}
	snapshot := buildTest(t, Resources{Pods: []*corev1.Pod{a, b, c}, Policies: []*networkingv1.NetworkPolicy{p}})
	if snapshot.Pods[a.UID].IdentityID != snapshot.Pods[b.UID].IdentityID {
		t.Fatal("irrelevant labels or named-port definitions split an identity")
	}
	if snapshot.Pods[a.UID].IdentityID == snapshot.Pods[c.UID].IdentityID {
		t.Fatal("namespace identity must be retained")
	}
	if snapshot.Pods[a.UID].ClassID != snapshot.Pods[b.UID].ClassID {
		t.Fatal("equivalent endpoints must share a class")
	}
	if len(snapshot.Groups) != 2 || len(snapshot.NamedPorts) != 0 {
		t.Fatalf("equivalent selector groups must canonicalize: groups=%v ports=%v", snapshot.Groups, snapshot.NamedPorts)
	}
	class := snapshot.Classes[snapshot.Pods[a.UID].ClassID]
	if len(class.Ingress) != 1 {
		t.Fatalf("equivalent rules must deduplicate: %+v", class)
	}
	p.Spec.Ingress[0].Ports = []networkingv1.NetworkPolicyPort{namedPort("", "unused")}
	p.Spec.Ingress[1].Ports = slices.Clone(p.Spec.Ingress[0].Ports)
	next := buildTest(t, Resources{Pods: []*corev1.Pod{a, b, c}, Policies: []*networkingv1.NetworkPolicy{p}})
	if next.Pods[a.UID].IdentityID == next.Pods[b.UID].IdentityID ||
		next.Pods[a.UID].ClassID == next.Pods[b.UID].ClassID {
		t.Fatal("referenced destination port definitions must split identities and ingress classes")
	}
}

func TestPresenceAndReferencedPortProtocolIdentity(t *testing.T) {
	empty := testPod("a", "empty", "10.0.0.1", map[string]string{"present": ""})
	missing := testPod("a", "missing", "10.0.0.2", nil)
	twin := testPod("a", "twin", "10.0.0.3", map[string]string{"present": ""})
	declarePort(empty, "service", corev1.ProtocolTCP, 8080)
	declarePort(empty, "service", corev1.ProtocolUDP, 5353)
	declarePort(twin, "service", corev1.ProtocolTCP, 8080)
	declarePort(twin, "service", corev1.ProtocolUDP, 9999)
	p := testPolicy("a", "presence", selector("present", ""))
	p.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{Ports: []networkingv1.NetworkPolicyPort{namedPort("", "service")}}}
	snapshot := buildTest(t, Resources{Pods: []*corev1.Pod{empty, missing, twin}, Policies: []*networkingv1.NetworkPolicy{p}})
	if snapshot.Pods[empty.UID].IdentityID == snapshot.Pods[missing.UID].IdentityID {
		t.Fatal("an empty label value is not a missing label")
	}
	if snapshot.Pods[empty.UID].IdentityID != snapshot.Pods[twin.UID].IdentityID {
		t.Fatal("an unreferenced protocol's named port must not split identities")
	}
	expectFlow(t, snapshot, flow("203.0.113.1", empty.Status.PodIP, 6, 80), false)
	expectFlow(t, snapshot, flow("203.0.113.1", missing.Status.PodIP, 6, 80), true)
}

func TestResourceOrderingAndPrefixGroupCanonicalization(t *testing.T) {
	a := testPod("a", "a", "10.0.0.1", map[string]string{"role": "same"})
	b := testPod("a", "b", "10.0.0.2", map[string]string{"role": "same"})
	p := testPolicy("a", "a", selector("role", "same"))
	p.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{
		{From: []networkingv1.NetworkPolicyPeer{
			{IPBlock: &networkingv1.IPBlock{CIDR: "192.0.2.0/25"}},
			{IPBlock: &networkingv1.IPBlock{CIDR: "192.0.2.128/25"}},
		}},
		{From: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "192.0.2.0/24"}}}},
	}
	q := testPolicy("a", "b", selector(), networkingv1.PolicyTypeEgress)
	resources := Resources{Pods: []*corev1.Pod{a, b}, Policies: []*networkingv1.NetworkPolicy{p, q}}
	first := buildTest(t, resources)
	slices.Reverse(resources.Pods)
	slices.Reverse(resources.Policies)
	second := buildTest(t, resources)
	if !reflect.DeepEqual(first, second) {
		t.Fatal("informer iteration order changed the snapshot")
	}
	if len(first.Groups) != 2 || len(first.Classes[first.Pods[a.UID].ClassID].Ingress) != 1 {
		t.Fatal("equivalent CIDR unions did not share their group and rule")
	}
}

func TestCanonicalPrefixes(t *testing.T) {
	raw := []string{"10.0.0.128/25", "10.0.0.0/26", "10.0.0.64/26", "10.0.0.1/32", "::/1", "8000::/1"}
	prefixes := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		prefixes = append(prefixes, netip.MustParsePrefix(s))
	}
	want := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24"), netip.MustParsePrefix("::/0")}
	if got := canonicalPrefixes(prefixes); !reflect.DeepEqual(got, want) {
		t.Fatalf("canonical prefixes: got %v, want %v", got, want)
	}
}

func TestValidation(t *testing.T) {
	tests := []struct {
		name   string
		change func(*Resources)
		want   string
	}{
		{"nil policy", func(r *Resources) { r.Policies[0] = nil }, "nonnil"},
		{"unsupported version", func(r *Resources) { r.Policies[0].APIVersion = "networking.k8s.io/v1beta1" }, "unsupported policy"},
		{"unknown policy type", func(r *Resources) { r.Policies[0].Spec.PolicyTypes = []networkingv1.PolicyType{"Unknown"} }, "unsupported policy type"},
		{"too many policy types", func(r *Resources) {
			r.Policies[0].Spec.PolicyTypes = []networkingv1.PolicyType{"Ingress", "Ingress", "Egress"}
		}, "at most two policy types"},
		{"invalid selector", func(r *Resources) {
			r.Policies[0].Spec.PodSelector.MatchExpressions = []metav1.LabelSelectorRequirement{{Key: "role", Operator: "Unknown"}}
		}, "invalid selector"},
		{"invalid namespace selector", func(r *Resources) {
			r.Policies[0].Spec.Ingress[0].From = []networkingv1.NetworkPolicyPeer{{NamespaceSelector: &metav1.LabelSelector{
				MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "role", Operator: metav1.LabelSelectorOpIn}},
			}}}
		}, "invalid selector"},
		{"unknown protocol", func(r *Resources) {
			proto := corev1.Protocol("ICMP")
			r.Policies[0].Spec.Ingress[0].Ports[0].Protocol = &proto
		}, "unsupported protocol"},
		{"empty protocol", func(r *Resources) {
			proto := corev1.Protocol("")
			r.Policies[0].Spec.Ingress[0].Ports[0].Protocol = &proto
		}, "must not be empty"},
		{"zero port", func(r *Resources) { r.Policies[0].Spec.Ingress[0].Ports[0] = numericPort("", 0, 0) }, "outside"},
		{"large port", func(r *Resources) { r.Policies[0].Spec.Ingress[0].Ports[0] = numericPort("", 65536, 0) }, "outside"},
		{"reversed range", func(r *Resources) { r.Policies[0].Spec.Ingress[0].Ports[0] = numericPort("", 100, 99) }, "invalid endPort"},
		{"large range", func(r *Resources) { r.Policies[0].Spec.Ingress[0].Ports[0] = numericPort("", 100, 65536) }, "invalid endPort"},
		{"range without start", func(r *Resources) {
			r.Policies[0].Spec.Ingress[0].Ports[0].Port = nil
			r.Policies[0].Spec.Ingress[0].Ports[0].EndPort = int32Pointer(90)
		}, "requires a numeric"},
		{"range with name", func(r *Resources) {
			r.Policies[0].Spec.Ingress[0].Ports[0] = namedPort("", "http")
			r.Policies[0].Spec.Ingress[0].Ports[0].EndPort = int32Pointer(90)
		}, "named port"},
		{"invalid name", func(r *Resources) { r.Policies[0].Spec.Ingress[0].Ports[0] = namedPort("", "80") }, "invalid port name"},
		{"unknown port type", func(r *Resources) { r.Policies[0].Spec.Ingress[0].Ports[0].Port.Type = 2 }, "unsupported port type"},
		{"mixed peer", func(r *Resources) {
			r.Policies[0].Spec.Ingress[0].From = []networkingv1.NetworkPolicyPeer{{PodSelector: selector(), IPBlock: &networkingv1.IPBlock{CIDR: "10.0.0.0/8"}}}
		}, "cannot be combined"},
		{"empty peer object", func(r *Resources) {
			r.Policies[0].Spec.Ingress[0].From = []networkingv1.NetworkPolicyPeer{{}}
		}, "must specify a peer"},
		{"invalid CIDR", func(r *Resources) { setTestBlock(r, "invalid", nil) }, "invalid CIDR"},
		{"mapped CIDR", func(r *Resources) { setTestBlock(r, "::ffff:10.0.0.0/104", nil) }, "unsupported"},
		{"outside exception", func(r *Resources) { setTestBlock(r, "10.0.0.0/8", []string{"192.0.2.0/24"}) }, "strict subnet"},
		{"equal exception", func(r *Resources) { setTestBlock(r, "10.0.0.0/8", []string{"10.0.0.0/8"}) }, "strict subnet"},
		{"different family exception", func(r *Resources) { setTestBlock(r, "10.0.0.0/8", []string{"fd00::/64"}) }, "strict subnet"},
		{"bad exception", func(r *Resources) { setTestBlock(r, "10.0.0.0/8", []string{"bad"}) }, "invalid CIDR"},
		{"nil pod", func(r *Resources) { r.Pods[0] = nil }, "nonnil"},
		{"missing UID", func(r *Resources) { r.Pods[0].UID = "" }, "UID"},
		{"duplicate pod", func(r *Resources) { r.Pods = append(r.Pods, r.Pods[0]) }, "duplicate pod"},
		{"duplicate UID with distinct name", func(r *Resources) {
			pod := testPod("b", "other", "10.0.0.2", nil)
			pod.UID = r.Pods[0].UID
			r.Pods = append(r.Pods, pod)
		}, "duplicate pod"},
		{"invalid IP", func(r *Resources) { r.Pods[0].Status.PodIP = "not-an-address" }, "invalid pod IP"},
		{"empty PodIPs entry", func(r *Resources) {
			r.Pods[0].Status.PodIP = ""
			r.Pods[0].Status.PodIPs = []corev1.PodIP{{}}
		}, "invalid pod IP"},
		{"mapped IP", func(r *Resources) { r.Pods[0].Status.PodIP = "::ffff:10.0.0.1" }, "unsupported"},
		{"invalid address override", func(r *Resources) { r.WorkloadAddresses = map[types.UID][]netip.Addr{r.Pods[0].UID: {{}}} }, "address override"},
		{"nil namespace", func(r *Resources) { r.Namespaces = []*corev1.Namespace{nil} }, "nonnil"},
		{"duplicate namespace", func(r *Resources) {
			ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "a"}}
			r.Namespaces = []*corev1.Namespace{ns, ns}
		}, "duplicate namespace"},
		{"duplicate policy", func(r *Resources) { r.Policies = append(r.Policies, r.Policies[0]) }, "duplicate policy"},
		{"invalid referenced named port number", func(r *Resources) {
			r.Policies[0].Spec.Ingress[0].Ports = []networkingv1.NetworkPolicyPort{namedPort("", "http")}
			declarePort(r.Pods[0], "http", corev1.ProtocolTCP, 65536)
		}, "outside"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := testPolicy("a", "test", selector())
			p.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{Ports: []networkingv1.NetworkPolicyPort{numericPort("", 80, 0)}}}
			resources := Resources{Pods: []*corev1.Pod{testPod("a", "pod", "10.0.0.1", nil)}, Policies: []*networkingv1.NetworkPolicy{p}}
			tt.change(&resources)
			if _, err := Build(resources); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("expected error containing %q, got %v", tt.want, err)
			}
		})
	}
}

func int32Pointer(value int32) *int32 { return &value }

func setTestBlock(resources *Resources, cidr string, except []string) {
	resources.Policies[0].Spec.Ingress[0].From = []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: cidr, Except: except}}}
}

func TestEvaluatorFailsClosedAndDoesNotMutate(t *testing.T) {
	pod := testPod("a", "pod", "10.0.0.1", nil)
	snapshot := buildTest(t, Resources{Pods: []*corev1.Pod{pod}})
	f := flow("203.0.113.1", pod.Status.PodIP, 6, 80)
	if snapshot.AllowsDirection("unknown", Ingress, f) || snapshot.AllowsDirection(pod.UID, Direction(10), f) {
		t.Fatal("unknown endpoint or direction did not fail closed")
	}
	if snapshot.AllowsDirection(pod.UID, Egress, f) {
		t.Fatal("hook must verify that the endpoint owns the local flow address")
	}
	f.Source = netip.Addr{}
	if snapshot.Allows(f) || snapshot.AllowsDirection(pod.UID, Ingress, f) {
		t.Fatal("invalid address did not fail closed")
	}
	f.Source = netip.MustParseAddr("2001:db8::1")
	if snapshot.Allows(f) {
		t.Fatal("mixed address families did not fail closed")
	}
	var missing *Snapshot
	if missing.Allows(f) || missing.AllowsDirection(pod.UID, Ingress, f) {
		t.Fatal("nil snapshot did not fail closed")
	}
}
