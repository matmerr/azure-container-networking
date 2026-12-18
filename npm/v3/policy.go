package networkpolicy

import (
	"errors"
	"fmt"
	"net/netip"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/intstr"
)

var (
	errInputs      = errors.New("policy and pod are required")
	errPolicyKind  = errors.New("expected a networking.k8s.io/v1 NetworkPolicy")
	errPodKind     = errors.New("expected a v1 Pod")
	errNamespace   = errors.New("policy namespace")
	errHostPod     = errors.New("host-network pods are not supported")
	errPodIPv4     = errors.New("pod must have an IPv4 address")
	errDualStack   = errors.New("dual-stack and IPv6 pods are not supported")
	errUnselected  = errors.New("policy does not select pod")
	errEgress      = errors.New("egress policies are not supported")
	errDirection   = errors.New("only ingress policies are supported")
	errPeer        = errors.New("only ipBlock ingress peers are supported")
	errException   = errors.New("exception")
	errProtocol    = errors.New("unsupported protocol")
	errNumericPort = errors.New("ports must be numeric and between 1 and 65535")
	errPortRange   = errors.New("endPort requires a valid numeric port range")
	errRuleLimit   = errors.New("prototype supports at most 128 expanded rules")
	errIPv4Prefix  = errors.New("expected IPv4 CIDR")
)

type rule struct {
	source   netip.Prefix
	except   []netip.Prefix
	protocol uint8
	first    uint16
	last     uint16
}

// Policy is a compiled ingress policy. Its zero value denies all IP traffic;
// ARP remains allowed. Compile validates a policy against a target pod.
type Policy struct {
	rules []rule
}

// RuleCount returns the number of expanded allow rules.
func (p *Policy) RuleCount() int { return len(p.rules) }

// Compile validates the supported policy subset and target pod without loading
// BPF programs or changing networking. It retains neither input object.
func Compile(policy *networkingv1.NetworkPolicy, pod *corev1.Pod) (*Policy, error) {
	if policy == nil || pod == nil {
		return nil, errInputs
	}
	if err := validateTarget(policy, pod); err != nil {
		return nil, err
	}
	var rules []rule
	for _, ingress := range policy.Spec.Ingress {
		expanded, err := compileIngress(ingress)
		if err != nil {
			return nil, err
		}
		rules = append(rules, expanded...)
	}
	if len(rules) > 128 {
		return nil, errRuleLimit
	}
	return &Policy{rules: rules}, nil
}

func validateTarget(policy *networkingv1.NetworkPolicy, pod *corev1.Pod) error {
	if policy.APIVersion != "networking.k8s.io/v1" || policy.Kind != "NetworkPolicy" {
		return errPolicyKind
	}
	if pod.APIVersion != "v1" || pod.Kind != "Pod" {
		return errPodKind
	}
	if policy.Namespace != pod.Namespace {
		return fmt.Errorf("%w %q differs from pod namespace %q", errNamespace, policy.Namespace, pod.Namespace)
	}
	if err := validatePodAddresses(pod); err != nil {
		return err
	}
	selector, err := metav1.LabelSelectorAsSelector(&policy.Spec.PodSelector)
	if err != nil {
		return fmt.Errorf("parse pod selector: %w", err)
	}
	if !selector.Matches(labels.Set(pod.Labels)) {
		return fmt.Errorf("%w %s/%s", errUnselected, pod.Namespace, pod.Name)
	}
	return validateDirection(policy.Spec)
}

func validatePodAddresses(pod *corev1.Pod) error {
	if pod.Spec.HostNetwork {
		return errHostPod
	}
	ip, err := netip.ParseAddr(pod.Status.PodIP)
	if err != nil || !ip.Is4() {
		return fmt.Errorf("%w, got %q", errPodIPv4, pod.Status.PodIP)
	}
	for _, address := range pod.Status.PodIPs {
		addr, parseErr := netip.ParseAddr(address.IP)
		if parseErr != nil || !addr.Is4() {
			return errDualStack
		}
	}
	return nil
}

func validateDirection(spec networkingv1.NetworkPolicySpec) error {
	if len(spec.Egress) != 0 {
		return errEgress
	}
	if len(spec.PolicyTypes) > 1 || (len(spec.PolicyTypes) == 1 && spec.PolicyTypes[0] != networkingv1.PolicyTypeIngress) {
		return errDirection
	}
	return nil
}

func compileIngress(ingress networkingv1.NetworkPolicyIngressRule) ([]rule, error) {
	sources, err := compileSources(ingress.From)
	if err != nil {
		return nil, err
	}
	if len(ingress.Ports) == 0 {
		return sources, nil
	}
	rules := make([]rule, 0, len(sources)*len(ingress.Ports))
	for _, source := range sources {
		for _, port := range ingress.Ports {
			compiled, err := compilePort(source, port)
			if err != nil {
				return nil, err
			}
			rules = append(rules, compiled)
		}
	}
	return rules, nil
}

func compileSources(peers []networkingv1.NetworkPolicyPeer) ([]rule, error) {
	if len(peers) == 0 {
		return []rule{{source: netip.MustParsePrefix("0.0.0.0/0")}}, nil
	}
	sources := make([]rule, 0, len(peers))
	for _, peer := range peers {
		source, err := compileSource(peer)
		if err != nil {
			return nil, err
		}
		sources = append(sources, source)
	}
	return sources, nil
}

func compileSource(peer networkingv1.NetworkPolicyPeer) (rule, error) {
	if peer.PodSelector != nil || peer.NamespaceSelector != nil || peer.IPBlock == nil {
		return rule{}, errPeer
	}
	source, err := ipv4Prefix(peer.IPBlock.CIDR)
	if err != nil {
		return rule{}, err
	}
	result := rule{source: source}
	for _, cidr := range peer.IPBlock.Except {
		exception, err := ipv4Prefix(cidr)
		if err != nil {
			return rule{}, err
		}
		if exception.Bits() <= source.Bits() || !source.Contains(exception.Addr()) {
			return rule{}, fmt.Errorf("%w %s must be a strict subnet of %s", errException, exception, source)
		}
		result.except = append(result.except, exception)
	}
	return result, nil
}

func compilePort(source rule, port networkingv1.NetworkPolicyPort) (rule, error) {
	protocol := corev1.ProtocolTCP
	if port.Protocol != nil {
		protocol = *port.Protocol
	}
	switch protocol {
	case corev1.ProtocolTCP:
		source.protocol = 6
	case corev1.ProtocolUDP:
		source.protocol = 17
	case corev1.ProtocolSCTP:
		// The manual TCX prototype remains TCP/UDP-only, unlike the node-agent backends.
		return rule{}, fmt.Errorf("%w %q", errProtocol, protocol)
	default:
		return rule{}, fmt.Errorf("%w %q", errProtocol, protocol)
	}
	first, last, err := portBounds(port)
	if err != nil {
		return rule{}, err
	}
	source.first, source.last = first, last
	return source, nil
}

func portBounds(port networkingv1.NetworkPolicyPort) (first, last uint16, err error) {
	if port.Port != nil {
		value := port.Port.IntVal
		if port.Port.Type != intstr.Int || value < 1 || value > 65535 {
			return 0, 0, errNumericPort
		}
		first = uint16(value)
	}
	if port.EndPort == nil {
		return first, first, nil
	}
	end := *port.EndPort
	if port.Port == nil || end < 1 || end < int32(first) || end > 65535 {
		return 0, 0, errPortRange
	}
	return first, uint16(end), nil
}

func ipv4Prefix(cidr string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil || !prefix.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("%w, got %q", errIPv4Prefix, cidr)
	}
	return prefix.Masked(), nil
}
