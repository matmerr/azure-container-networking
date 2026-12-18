package conformance

import (
	"context"
	"net/netip"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func gapPorts(protocol corev1.Protocol, values ...int32) []networkingv1.NetworkPolicyPort {
	ports := make([]networkingv1.NetworkPolicyPort, 0, len(values))
	for _, value := range values {
		port := intstr.FromInt32(value)
		ports = append(ports, networkingv1.NetworkPolicyPort{Protocol: &protocol, Port: &port})
	}
	return ports
}

func gapNamedPort() []networkingv1.NetworkPolicyPort {
	name, protocol := intstr.FromString("api"), corev1.ProtocolTCP
	return []networkingv1.NetworkPolicyPort{{Protocol: &protocol, Port: &name}}
}

func gapTargetPeer() networkingv1.NetworkPolicyPeer {
	return networkingv1.NetworkPolicyPeer{
		NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{gapRoleLabel: gapTargetApp}},
		PodSelector:       &metav1.LabelSelector{MatchLabels: map[string]string{"app": gapTargetApp, "allowed": "true"}},
	}
}

func (g *gapFixture) clientEgress(ctx context.Context, name string, peers []networkingv1.NetworkPolicyPeer, ports []networkingv1.NetworkPolicyPort) error {
	return g.policy(ctx, name, g.clientNS, map[string]string{"app": gapClient},
		[]networkingv1.PolicyType{networkingv1.PolicyTypeEgress}, nil,
		[]networkingv1.NetworkPolicyEgressRule{{To: peers, Ports: ports}})
}

func (g *gapFixture) isolate(ctx context.Context, namespace, app string, kinds ...networkingv1.PolicyType) error {
	return g.policy(ctx, "isolate", namespace, map[string]string{"app": app}, kinds, nil, nil)
}

// An explicit fixture allow keeps controls useful without granting the test client a bypass.
func (g *gapFixture) allowControls(ctx context.Context, namespace, app string) error {
	peer := networkingv1.NetworkPolicyPeer{
		NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{gapRoleLabel: gapClient}},
		PodSelector:       &metav1.LabelSelector{MatchLabels: map[string]string{"app": gapControl}},
	}
	return g.policy(ctx, "allow-controls", namespace, map[string]string{"app": app},
		[]networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
		[]networkingv1.NetworkPolicyIngressRule{{From: []networkingv1.NetworkPolicyPeer{peer}}}, nil)
}

func (g *gapFixture) targetIngress(ctx context.Context, name string, port int32) error {
	peer := networkingv1.NetworkPolicyPeer{
		NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{gapRoleLabel: gapClient}},
		PodSelector:       &metav1.LabelSelector{MatchLabels: map[string]string{"app": gapClient}},
	}
	return g.policy(ctx, name, g.targetNS, map[string]string{"app": gapTargetApp},
		[]networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
		[]networkingv1.NetworkPolicyIngressRule{{From: []networkingv1.NetworkPolicyPeer{peer}, Ports: gapPorts(corev1.ProtocolTCP, port)}}, nil)
}

func (g *gapFixture) targetCIDR(key string) (string, error) {
	address, err := g.address(g.pods[key])
	if err != nil {
		return "", gapWrap("parse peer CIDR address", err)
	}
	ip, err := netip.ParseAddr(address)
	if err != nil {
		return "", gapWrap("parse target CIDR", err)
	}
	bits := 128
	if ip.Is4() {
		bits = 32
	}
	return netip.PrefixFrom(ip, bits).String(), nil
}
