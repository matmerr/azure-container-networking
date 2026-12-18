package conformance

import (
	"context"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func gapHandlers() map[string]func(context.Context, *gapFixture) error {
	return map[string]func(context.Context, *gapFixture) error{
		"loopback-under-isolation":           gapLoopback,
		"directional-isolation-and-deletion": gapDirections,
		"service-selected-backend":           gapServiceBackend,
		"selector-scope-and-updates":         gapSelectors,
		"port-ranges-and-default-tcp":        gapPortRange,
		"policy-union-and-removal":           gapPolicyUnion,
		"policy-recreation-same-name":        gapPolicyRecreation,
		"named-port-pod-rollout":             gapNamedRollout,
	}
}

func gapLoopback(ctx context.Context, g *gapFixture) error {
	if err := g.tcp(ctx, "baseline", gapRemote, gapLocal, 8080, true); err != nil {
		return err
	}
	if err := g.isolate(ctx, g.targetNS, gapTargetApp, networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress); err != nil {
		return err
	}
	if err := g.allowControls(ctx, g.targetNS, gapTargetApp); err != nil {
		return err
	}
	if err := g.tcp(ctx, "isolated-external-denied", gapRemote, gapLocal, 8080, false); err != nil {
		return err
	}
	target := gapTarget{address: g.loopback(), port: 8080, pod: gapRemote, listenerPort: 8080, protocol: corev1.ProtocolTCP}
	if err := g.check(ctx, "loopback", gapRemote, target, true); err != nil {
		return err
	}
	return g.tcp(ctx, "pod-self-ip", gapRemote, gapRemote, 8080, true)
}

func gapDirections(ctx context.Context, g *gapFixture) error {
	if err := g.tcp(ctx, "baseline-tcp", gapClient, gapRemote, 8080, true); err != nil {
		return err
	}
	if err := g.udp8080(ctx, "baseline-udp", gapClient, gapRemote, true); err != nil {
		return err
	}
	if err := g.isolate(ctx, g.clientNS, gapClient, networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress); err != nil {
		return err
	}
	if err := g.allowControls(ctx, g.clientNS, gapClient); err != nil {
		return err
	}
	ports := append(gapPorts(corev1.ProtocolTCP, 8080), gapPorts(corev1.ProtocolUDP, 8080)...)
	if err := g.clientEgress(ctx, "allow-egress", []networkingv1.NetworkPolicyPeer{gapTargetPeer()}, ports); err != nil {
		return err
	}
	return gapDirectionsTraffic(ctx, g)
}

func gapDirectionsTraffic(ctx context.Context, g *gapFixture) error {
	if err := g.tcp(ctx, "unlisted-egress-denied", gapClient, gapRemote, 8081, false); err != nil {
		return err
	}
	if err := g.tcp(ctx, "allowed-tcp-reply", gapClient, gapRemote, 8080, true); err != nil {
		return err
	}
	if err := g.udp8080(ctx, "allowed-udp-reply", gapClient, gapRemote, true); err != nil {
		return err
	}
	if err := g.tcp(ctx, "reverse-tcp-denied", gapRemote, gapClient, 8080, false); err != nil {
		return err
	}
	if err := g.udp8080(ctx, "reverse-udp-denied", gapRemote, gapClient, false); err != nil {
		return err
	}
	if err := g.deletePolicy(ctx, g.clientNS, "allow-egress"); err != nil {
		return err
	}
	if err := g.tcp(ctx, "revoked-denied", gapClient, gapRemote, 8080, false); err != nil {
		return err
	}
	if err := g.deletePolicy(ctx, g.clientNS, "isolate"); err != nil {
		return err
	}
	if err := g.deletePolicy(ctx, g.clientNS, "allow-controls"); err != nil {
		return err
	}
	if err := g.tcp(ctx, "after-delete-egress-allowed", gapClient, gapRemote, 8080, true); err != nil {
		return err
	}
	return g.tcp(ctx, "after-delete-ingress-allowed", gapRemote, gapClient, 8080, true)
}

func gapServiceBackend(ctx context.Context, g *gapFixture) error {
	if err := g.serviceCheck(ctx, "baseline", gapClient, true); err != nil {
		return err
	}
	if err := g.clientEgress(ctx, "allow-named", []networkingv1.NetworkPolicyPeer{gapTargetPeer()}, gapNamedPort()); err != nil {
		return err
	}
	if err := g.tcp(ctx, "unlisted-egress-denied", gapClient, gapLocal, 8081, false); err != nil {
		return err
	}
	if err := g.serviceCheck(ctx, "named-local", gapClient, true); err != nil {
		return err
	}
	if err := g.selectBackend(ctx, gapRemote); err != nil {
		return err
	}
	if err := g.serviceCheck(ctx, "named-remote", gapClient, true); err != nil {
		return err
	}
	if err := g.serviceCheck(ctx, "service-hairpin", gapRemote, true); err != nil {
		return err
	}
	if err := g.peerAllowed(ctx, gapRemote, "false"); err != nil {
		return err
	}
	if err := g.serviceCheck(ctx, "selected-peer-denied", gapClient, false); err != nil {
		return err
	}
	if err := g.peerAllowed(ctx, gapRemote, "true"); err != nil {
		return err
	}
	return g.serviceCheck(ctx, "restored-peer", gapClient, true)
}

func gapSelectors(ctx context.Context, g *gapFixture) error {
	if err := g.tcp(ctx, "baseline", gapClient, gapRemote, 8080, true); err != nil {
		return err
	}
	same := gapTargetPeer()
	same.NamespaceSelector = nil
	if err := g.clientEgress(ctx, "select", []networkingv1.NetworkPolicyPeer{same}, gapPorts(corev1.ProtocolTCP, 8080)); err != nil {
		return err
	}
	if err := g.tcp(ctx, "same-namespace-denied", gapClient, gapRemote, 8080, false); err != nil {
		return err
	}
	same.NamespaceSelector = &metav1.LabelSelector{}
	if err := g.clientEgress(ctx, "select", []networkingv1.NetworkPolicyPeer{same}, gapPorts(corev1.ProtocolTCP, 8080)); err != nil {
		return err
	}
	if err := g.tcp(ctx, "all-namespaces-allowed", gapClient, gapRemote, 8080, true); err != nil {
		return err
	}
	if err := g.clientEgress(ctx, "select", []networkingv1.NetworkPolicyPeer{gapTargetPeer()}, gapPorts(corev1.ProtocolTCP, 8080)); err != nil {
		return err
	}
	return gapSelectorUpdates(ctx, g)
}

func gapSelectorUpdates(ctx context.Context, g *gapFixture) error {
	if err := g.peerAllowed(ctx, gapRemote, "false"); err != nil {
		return err
	}
	if err := g.tcp(ctx, "pod-label-denied", gapClient, gapRemote, 8080, false); err != nil {
		return err
	}
	if err := g.peerAllowed(ctx, gapRemote, "true"); err != nil {
		return err
	}
	if err := g.tcp(ctx, "pod-restored", gapClient, gapRemote, 8080, true); err != nil {
		return err
	}
	if err := g.namespaceRole(ctx, g.targetNS, "other"); err != nil {
		return err
	}
	if err := g.tcp(ctx, "namespace-label-denied", gapClient, gapRemote, 8080, false); err != nil {
		return err
	}
	cidr, err := g.targetCIDR(gapRemote)
	if err != nil {
		return err
	}
	peers := []networkingv1.NetworkPolicyPeer{gapTargetPeer(), {IPBlock: &networkingv1.IPBlock{CIDR: cidr}}}
	if err := g.clientEgress(ctx, "select", peers, gapPorts(corev1.ProtocolTCP, 8080)); err != nil {
		return err
	}
	return g.tcp(ctx, "peer-or-allowed", gapClient, gapRemote, 8080, true)
}

func gapPortRange(ctx context.Context, g *gapFixture) error {
	if err := g.tcp(ctx, "baseline-outside", gapClient, gapRemote, 8080, true); err != nil {
		return err
	}
	if err := g.udp8080(ctx, "baseline-udp", gapClient, gapRemote, true); err != nil {
		return err
	}
	ports, end := gapPorts(corev1.ProtocolTCP, 8081), int32(8082)
	ports[0].EndPort = &end
	if err := g.clientEgress(ctx, "ports", []networkingv1.NetworkPolicyPeer{gapTargetPeer()}, ports); err != nil {
		return err
	}
	if err := g.tcp(ctx, "range-below-denied", gapClient, gapRemote, 8080, false); err != nil {
		return err
	}
	if err := g.tcp(ctx, "range-above-denied", gapClient, gapRemote, 8083, false); err != nil {
		return err
	}
	if err := g.tcp(ctx, "range-low", gapClient, gapRemote, 8081, true); err != nil {
		return err
	}
	if err := g.tcp(ctx, "range-high", gapClient, gapRemote, 8082, true); err != nil {
		return err
	}
	port := intstr.FromInt32(8080)
	defaulted := append([]networkingv1.NetworkPolicyPort{{Port: &port}}, gapPorts(corev1.ProtocolUDP, 8081)...)
	if err := g.clientEgress(ctx, "ports", []networkingv1.NetworkPolicyPeer{gapTargetPeer()}, defaulted); err != nil {
		return err
	}
	if err := gapStoredDefaultProtocol(g.policies[len(g.policies)-1]); err != nil {
		return err
	}
	if err := g.tcp(ctx, "default-tcp-allowed", gapClient, gapRemote, 8080, true); err != nil {
		return err
	}
	target, err := g.direct(gapRemote, 8080, corev1.ProtocolUDP)
	if err != nil {
		return err
	}
	return g.check(ctx, "default-udp-denied", gapClient, target, false)
}

func gapPolicyUnion(ctx context.Context, g *gapFixture) error {
	if err := g.tcp(ctx, "baseline", gapClient, gapRemote, 8080, true); err != nil {
		return err
	}
	if err := g.allowControls(ctx, g.targetNS, gapTargetApp); err != nil {
		return err
	}
	if err := g.targetIngress(ctx, "first", 8080); err != nil {
		return err
	}
	if err := g.targetIngress(ctx, "second", 8082); err != nil {
		return err
	}
	if err := g.tcp(ctx, "unlisted-port-denied", gapClient, gapRemote, 8081, false); err != nil {
		return err
	}
	if err := g.tcp(ctx, "first-allowed", gapClient, gapRemote, 8080, true); err != nil {
		return err
	}
	if err := g.tcp(ctx, "second-allowed", gapClient, gapRemote, 8082, true); err != nil {
		return err
	}
	if err := g.deletePolicy(ctx, g.targetNS, "first"); err != nil {
		return err
	}
	if err := g.tcp(ctx, "removed-port-denied", gapClient, gapRemote, 8080, false); err != nil {
		return err
	}
	if err := g.tcp(ctx, "remaining-port-allowed", gapClient, gapRemote, 8082, true); err != nil {
		return err
	}
	return gapPolicyUnionReordered(ctx, g)
}

func gapPolicyUnionReordered(ctx context.Context, g *gapFixture) error {
	if err := g.deletePolicy(ctx, g.targetNS, "second"); err != nil {
		return err
	}
	if err := g.targetIngress(ctx, "second", 8082); err != nil {
		return err
	}
	if err := g.targetIngress(ctx, "first", 8080); err != nil {
		return err
	}
	if err := g.tcp(ctx, "reordered-first", gapClient, gapRemote, 8080, true); err != nil {
		return err
	}
	return g.tcp(ctx, "reordered-second", gapClient, gapRemote, 8082, true)
}

func gapPolicyRecreation(ctx context.Context, g *gapFixture) error {
	if err := g.tcp(ctx, "baseline", gapClient, gapRemote, 8080, true); err != nil {
		return err
	}
	if err := g.clientEgress(ctx, "replace", []networkingv1.NetworkPolicyPeer{gapTargetPeer()}, gapPorts(corev1.ProtocolTCP, 8080)); err != nil {
		return err
	}
	old := g.policies[len(g.policies)-1].UID
	if err := g.tcp(ctx, "other-port-denied", gapClient, gapRemote, 8082, false); err != nil {
		return err
	}
	if err := g.tcp(ctx, "old-port-allowed", gapClient, gapRemote, 8080, true); err != nil {
		return err
	}
	if err := g.deletePolicy(ctx, g.clientNS, "replace"); err != nil {
		return err
	}
	if err := g.tcp(ctx, "after-delete-allowed", gapClient, gapRemote, 8082, true); err != nil {
		return err
	}
	if err := g.clientEgress(ctx, "replace", []networkingv1.NetworkPolicyPeer{gapTargetPeer()}, gapPorts(corev1.ProtocolTCP, 8082)); err != nil {
		return err
	}
	if g.policies[len(g.policies)-1].UID == old {
		return fmt.Errorf("%w: recreated policy UID did not change", ErrGapCoverage)
	}
	if err := g.tcp(ctx, "old-port-denied", gapClient, gapRemote, 8080, false); err != nil {
		return err
	}
	return g.tcp(ctx, "new-port-allowed", gapClient, gapRemote, 8082, true)
}

func gapNamedRollout(ctx context.Context, g *gapFixture) error {
	if err := g.selectBackend(ctx, gapRemote); err != nil {
		return err
	}
	if err := g.serviceCheck(ctx, "baseline-service", gapClient, true); err != nil {
		return err
	}
	if err := g.clientEgress(ctx, "named", []networkingv1.NetworkPolicyPeer{gapTargetPeer()}, gapNamedPort()); err != nil {
		return err
	}
	if err := g.tcp(ctx, "pre-rollout-other-port-denied", gapClient, gapRemote, 8082, false); err != nil {
		return err
	}
	if err := g.tcp(ctx, "old-port-allowed", gapClient, gapRemote, 8080, true); err != nil {
		return err
	}
	if err := g.recreateRemote(ctx); err != nil {
		return err
	}
	if err := g.tcp(ctx, "old-port-denied", gapClient, gapRemote, 8080, false); err != nil {
		return err
	}
	if err := g.serviceCheck(ctx, "rolled-service", gapClient, true); err != nil {
		return err
	}
	if err := g.tcp(ctx, "new-port-allowed", gapClient, gapRemote, 8082, true); err != nil {
		return err
	}
	return nil
}

func gapStoredDefaultProtocol(policy networkingv1.NetworkPolicy) error {
	tcp, udp := false, false
	for _, port := range policy.Spec.Egress[0].Ports {
		if port.Port != nil && port.Port.IntVal == 8080 && port.Protocol != nil && *port.Protocol == corev1.ProtocolTCP {
			tcp = true
		}
		if port.Port != nil && port.Port.IntVal == 8081 && port.Protocol != nil && *port.Protocol == corev1.ProtocolUDP {
			udp = true
		}
	}
	if tcp && udp {
		return nil
	}
	return fmt.Errorf("%w: API server did not default the 8080 port to TCP", ErrGapCoverage)
}

func validateGapInventory() error {
	handlers := gapHandlers()
	if len(handlers) != len(GapInventory()) {
		return fmt.Errorf("%w: gap handlers/inventory differ", ErrGapCoverage)
	}
	seen := make(map[string]bool)
	for _, scenario := range GapInventory() {
		if handlers[scenario.ID] == nil || seen[scenario.ID] {
			return fmt.Errorf("%w: missing gap handler %s", ErrGapCoverage, scenario.ID)
		}
		seen[scenario.ID] = true
		assertions := make(map[string]bool)
		for _, assertion := range scenario.Assertions {
			if assertion.ID == "" || assertions[assertion.ID] {
				return fmt.Errorf("%w: invalid assertion registry for %s", ErrGapCoverage, scenario.ID)
			}
			assertions[assertion.ID] = true
		}
	}
	return nil
}
