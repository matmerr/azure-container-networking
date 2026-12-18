package networkpolicy

import (
	"net/netip"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func testObjects() (*networkingv1.NetworkPolicy, *corev1.Pod) {
	return &networkingv1.NetworkPolicy{
			TypeMeta:   metav1.TypeMeta{APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicy"},
			ObjectMeta: metav1.ObjectMeta{Name: "ingress", Namespace: "test"},
			Spec: networkingv1.NetworkPolicySpec{
				PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "server"}},
				PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
			},
		}, &corev1.Pod{
			TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
			ObjectMeta: metav1.ObjectMeta{Name: "server", Namespace: "test", Labels: map[string]string{"app": "server"}},
			Status:     corev1.PodStatus{PodIP: "10.244.0.10"},
		}
}

func TestCompileDefaultDenyAndAllowAll(t *testing.T) {
	policy, pod := testObjects()
	compiled, err := Compile(policy, pod)
	if err != nil {
		t.Fatal(err)
	}
	if len(compiled.rules) != 0 {
		t.Fatalf("default deny: rules=%v", compiled.rules)
	}
	policy.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{}}
	compiled, err = Compile(policy, pod)
	if err != nil {
		t.Fatal(err)
	}
	if len(compiled.rules) != 1 || compiled.rules[0].source != netip.MustParsePrefix("0.0.0.0/0") || compiled.rules[0].protocol != 0 {
		t.Fatalf("allow all: rules=%v", compiled.rules)
	}
}

func TestCompileCIDRExceptAndPortRange(t *testing.T) {
	policy, pod := testObjects()
	port := intstr.FromInt32(8000)
	end := int32(8080)
	udp := corev1.ProtocolUDP
	policy.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{
		From: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{
			CIDR: "192.168.0.0/16", Except: []string{"192.168.1.0/24"},
		}}},
		Ports: []networkingv1.NetworkPolicyPort{{Protocol: &udp, Port: &port, EndPort: &end}},
	}}
	compiled, err := Compile(policy, pod)
	if err != nil {
		t.Fatal(err)
	}
	rules := compiled.rules
	if len(rules) != 1 || rules[0].protocol != 17 || rules[0].first != 8000 || rules[0].last != 8080 ||
		len(rules[0].except) != 1 || rules[0].except[0] != netip.MustParsePrefix("192.168.1.0/24") {
		t.Fatalf("unexpected translation: %+v", rules)
	}
}

func TestCompileRejectsUnsupportedInputs(t *testing.T) {
	tests := []struct {
		name   string
		change func(*networkingv1.NetworkPolicy, *corev1.Pod)
		want   string
	}{
		{"wrong target", func(_ *networkingv1.NetworkPolicy, p *corev1.Pod) { p.Labels["app"] = "other" }, "does not select"},
		{"wrong namespace", func(_ *networkingv1.NetworkPolicy, p *corev1.Pod) { p.Namespace = "other" }, "namespace"},
		{"host network", func(_ *networkingv1.NetworkPolicy, p *corev1.Pod) { p.Spec.HostNetwork = true }, "host-network"},
		{"IPv6", func(_ *networkingv1.NetworkPolicy, p *corev1.Pod) { p.Status.PodIP = "fd00::1" }, "IPv4"},
		{"egress", func(p *networkingv1.NetworkPolicy, _ *corev1.Pod) {
			p.Spec.PolicyTypes = []networkingv1.PolicyType{networkingv1.PolicyTypeEgress}
		}, "only ingress"},
		{"peer selector", func(p *networkingv1.NetworkPolicy, _ *corev1.Pod) {
			p.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{From: []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{}}}}}
		}, "only ipBlock"},
		{"named port", func(p *networkingv1.NetworkPolicy, _ *corev1.Pod) {
			port := intstr.FromString("http")
			p.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{Ports: []networkingv1.NetworkPolicyPort{{Port: &port}}}}
		}, "numeric"},
		{"invalid exception", func(p *networkingv1.NetworkPolicy, _ *corev1.Pod) {
			p.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{From: []networkingv1.NetworkPolicyPeer{{
				IPBlock: &networkingv1.IPBlock{CIDR: "10.0.0.0/8", Except: []string{"192.168.0.0/16"}},
			}}}}
		}, "strict subnet"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy, pod := testObjects()
			tt.change(policy, pod)
			if _, err := Compile(policy, pod); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("expected error containing %q, got %v", tt.want, err)
			}
		})
	}
}

func TestCompileRejectsNilInputs(t *testing.T) {
	policy, pod := testObjects()
	if _, err := Compile(nil, pod); err == nil {
		t.Fatal("expected an error for a nil policy")
	}
	if _, err := Compile(policy, nil); err == nil {
		t.Fatal("expected an error for a nil pod")
	}
}
