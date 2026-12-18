package conformance

import (
	"context"
	"errors"
	"fmt"
	"slices"

	networkpolicy "github.com/Azure/azure-container-networking/npm/v3"
	flow "github.com/Azure/go-workflow"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/sets"
	"sigs.k8s.io/network-policy-api/conformance/utils/suite"
)

var ErrReassess = errors.New("provider or upstream changed; review and regenerate the capability assessment")

type Capability struct {
	ID       string   `json:"id"`
	Status   string   `json:"status"`
	Detail   string   `json:"detail"`
	Evidence []string `json:"evidence"`
}

type CompileProbe struct {
	Name      string `json:"name"`
	Outcome   string `json:"outcome"`
	Reason    string `json:"reason,omitempty"`
	RuleCount int    `json:"rule_count"`
}

type ScenarioAssessment struct {
	Scenario
	Status              string   `json:"execution"`
	SubtestExecution    string   `json:"all_declared_subtests_execution"`
	Blockers            []string `json:"implementation_blockers"`
	PartialRequirements []string `json:"partial_or_unverified_requirements"`
}

type Assessment struct {
	Scope                string               `json:"scope"`
	UpstreamVersion      string               `json:"upstream_version"`
	UpstreamRevision     string               `json:"upstream_revision"`
	Scenarios            []ScenarioAssessment `json:"scenarios"`
	DeclaredSubtests     int                  `json:"declared_subtest_count"`
	UnexercisedFeatures  []string             `json:"features_without_registered_scenarios"`
	CompileProbes        []CompileProbe       `json:"compile_probes"`
	CoreNetworkPolicy    []Capability         `json:"core_network_policy_gaps"`
	ClusterNetworkPolicy []Capability         `json:"cluster_network_policy_gaps"`
}

// Assess evaluates only the legacy manual TCX API, not the informer-driven agent.
// Compile acceptance is compiler evidence, never a packet-level conformance pass.
func Assess(ctx context.Context) (*Assessment, error) {
	report := &Assessment{
		Scope: "LEGACY MANUAL TCX API only (networkpolicy.Compile and Policy.Apply); excludes the current informer-driven agent; " +
			"offline assessment; no live tests executed; not a conformance certification",
		UpstreamVersion: UpstreamVersion, UpstreamRevision: UpstreamRevision,
	}
	var scenarios []Scenario
	inventory := flow.Func("inventory-upstream", func(ctx context.Context) error {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("inventory canceled: %w", err)
		}
		var err error
		scenarios, err = Inventory()
		return err
	})
	probes := flow.Func("probe-provider-compiler", func(ctx context.Context) error {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("compiler probes canceled: %w", err)
		}
		var err error
		report.CompileProbes, err = compilerProbes()
		return err
	})
	assess := flow.Func("assess-every-scenario", func(ctx context.Context) error {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("scenario assessment canceled: %w", err)
		}
		return assessScenarios(report, scenarios)
	})
	workflow := &flow.Workflow{SkipAsError: true, DontPanic: true}
	workflow.Add(flow.Steps(inventory, probes), flow.Step(assess).DependsOn(inventory, probes))
	if err := workflow.Do(ctx); err != nil {
		return nil, fmt.Errorf("assessment workflow: %w", err)
	}
	for _, step := range []flow.Steper{inventory, probes, assess} {
		if status := workflow.StateOf(step).GetStatus(); status != flow.Succeeded {
			return nil, fmt.Errorf("%w: assessment step %s did not succeed: %s", ErrReassess, step, status)
		}
	}
	return report, nil
}

func assessScenarios(report *Assessment, scenarios []Scenario) error {
	report.CoreNetworkPolicy = coreCapabilities()
	report.ClusterNetworkPolicy = cnpCapabilities()
	capabilities := make(map[string]Capability)
	for _, capability := range append(coreCapabilities(), cnpCapabilities()...) {
		capabilities[capability.ID] = capability
	}
	exercised := sets.New[string]()
	for i := range scenarios {
		item, err := assessScenario(&scenarios[i], capabilities)
		if err != nil {
			return err
		}
		report.Scenarios = append(report.Scenarios, item)
		report.DeclaredSubtests += len(item.Subtests)
		exercised.Insert(item.Features...)
	}
	for feature := range suite.AllFeatures {
		if !exercised.Has(string(feature)) {
			report.UnexercisedFeatures = append(report.UnexercisedFeatures, string(feature))
		}
	}
	slices.Sort(report.UnexercisedFeatures)
	return nil
}

func assessScenario(scenario *Scenario, capabilities map[string]Capability) (ScenarioAssessment, error) {
	item := ScenarioAssessment{Scenario: *scenario, Status: "blocked", SubtestExecution: "not_run"}
	for _, requirement := range scenario.Requirements {
		capability, ok := capabilities[requirement]
		if !ok {
			return ScenarioAssessment{}, fmt.Errorf("%w: unassessed requirement %q in %s", ErrReassess, requirement, scenario.Name)
		}
		if capability.Status == "missing" {
			item.Blockers = append(item.Blockers, requirement)
		} else {
			item.PartialRequirements = append(item.PartialRequirements, requirement)
		}
	}
	if len(item.Blockers) == 0 {
		return ScenarioAssessment{}, fmt.Errorf("%w: %s has no remaining implementation blocker; assess live readiness", ErrReassess, scenario.Name)
	}
	return item, nil
}

func coreCapabilities() []Capability {
	return []Capability{
		{
			"api.network-policy", "partial",
			"Legacy Compile accepts typed NetworkPolicy snapshots; this manual API does not watch API objects or enforce automatically.",
			[]string{"../../policy.go:Compile"},
		},
		{
			"automatic-reconciliation", "missing",
			"Legacy Compile/Apply are snapshot calls; this API provides no policy/pod/namespace lifecycle controller or stale-link cleanup.",
			[]string{"../../policy.go:Compile", "../../attach_linux.go:Policy.Apply"},
		},
		{
			"direction.ingress", "partial",
			"Single manually attached IPv4 ingress policy only; acceptance does not verify end-to-end semantics.",
			[]string{"../../policy.go:Compile", "../../attach_linux.go:Policy.Apply"},
		},
		{
			"direction.egress", "missing",
			"Egress policy rules and egress-only isolation are rejected.",
			[]string{"../../policy.go:Compile", "probe:egress-default-deny"},
		},
		{
			"peer.pod-selector", "missing",
			"Peer pod selectors, same-namespace semantics, empty peer {}, and label-driven membership are not implemented.",
			[]string{"../../policy.go:Compile", "probe:pod-peer", "probe:empty-peer"},
		},
		{
			"peer.namespace-selector", "missing",
			"Namespace selectors, namespace+pod AND, and multiple-peer OR over dynamic identities are not implemented.",
			[]string{"../../policy.go:Compile", "probe:namespace-peer", "probe:combined-peer"},
		},
		{
			"peer.cidr", "partial",
			"IPv4 ipBlock/except compile; IPv6, NAT-sensitive and cross-node behavior require further coverage.",
			[]string{"../../policy.go:Compile", "probe:ipv4-exception"},
		},
		{
			"protocol.tcp", "partial",
			"Numeric TCP ingress compiles and has local kernel tests; no complete live conformance coverage.",
			[]string{"../../bpf_linux_test.go", "probe:tcp"},
		},
		{
			"protocol.udp", "partial",
			"Numeric UDP ingress compiles and has local kernel tests; no complete live conformance coverage.",
			[]string{"../../bpf_linux_test.go", "probe:udp"},
		},
		{
			"protocol.sctp", "conditional",
			"SCTP port rules are rejected. Kubernetes SCTP support is conditional on platform support; upstream CNP SCTP scenarios remain blocked.",
			[]string{"../../policy.go:Compile", "probe:sctp"},
		},
		{
			"port.range", "partial",
			"Inclusive numeric TCP/UDP ingress ranges compile; no selector/egress/live suite coverage.",
			[]string{"../../policy.go:Compile", "probe:port-range"},
		},
		{
			"port.named", "missing",
			"Named port resolution per destination pod/protocol is rejected.",
			[]string{"../../policy.go:Compile", "probe:named-port"},
		},
		{
			"isolation-and-defaults", "partial",
			"Empty ingress and omitted/empty ports or from compile. This manual API has no controller for nonselection/default-allow and independent direction isolation.",
			[]string{"probe:ingress-default-deny", "probe:allow-all-ingress", "probe:all-tcp-ports", "../../policy.go:Compile"},
		},
		{
			"additive-policy-union", "missing",
			"Multiple policies must union without order dependence, including overlapping selectors; applying a second legacy policy replaces the first.",
			[]string{"../../attach_linux.go:Policy.Apply"},
		},
		{
			"ingress-egress-intersection", "missing",
			"Allowed connections need both source egress and destination ingress permission.",
			[]string{"../../policy.go:Compile"},
		},
		{
			"stateful-replies", "missing",
			"No conntrack/reply exemption for permitted outbound-initiated flows into an ingress-isolated pod.",
			[]string{"../../bpf_linux.go:programSpec"},
		},
		{
			"node-and-self-traffic", "missing",
			"Required owning-node exceptions and self-traffic behavior are not implemented/verified.",
			[]string{"../../bpf_linux.go:programSpec"},
		},
		{
			"startup-isolation", "missing",
			"Manual post-start attachment cannot isolate selected pods before containers/init containers run after policy handling.",
			[]string{"../../attach_linux.go:Policy.Apply"},
		},
		{
			"ipv6-and-dual-stack", "conditional",
			"IPv6/dual-stack pods are rejected; any compliance statement must explicitly declare IPv4-only platform scope.",
			[]string{"../../policy.go:Compile", "probe:ipv6-target"},
		},
		{
			"cross-node-and-services", "not_verified",
			"Need same-node and cross-node new-flow TCP/UDP probes and documented service/DNAT behavior; NAT ordering is implementation-dependent.",
			[]string{"../../examples/kind/kind.yaml"},
		},
		{
			"api-defaulting", "partial",
			"Omitted policyTypes/default TCP work for ingress snapshots; Compile unnecessarily requires TypeMeta on concrete typed objects.",
			[]string{"../../policy.go:Compile", "probe:default-policy-types", "probe:typed-without-typemeta"},
		},
		{
			"implementation-defined", "undefined",
			"ICMP/ARP policy semantics, hostNetwork selection, established-flow policy changes and service/NAT ordering " +
				"must be documented, not scored as universal requirements.",
			[]string{"https://kubernetes.io/docs/concepts/services-networking/network-policies/"},
		},
	}
}

func cnpCapabilities() []Capability {
	return []Capability{
		{
			"api.cluster-network-policy", "missing",
			"The legacy manual API has no policy.networking.k8s.io/v1beta1 ClusterNetworkPolicy consumer. This is not a Cilium CRD.",
			[]string{"../../policy.go:Compile"},
		},
		{"cnp.tier.admin", "missing", "Admin tier precedence is not implemented.", []string{"../../policy.go:Compile"}},
		{"cnp.tier.baseline", "missing", "Baseline tier fallback is not implemented.", []string{"../../policy.go:Compile"}},
		{"cnp.priority", "missing", "Priority ordering and same-priority conflict semantics are not implemented.", []string{"../../policy.go:Compile"}},
		{"cnp.ordered-rules", "missing", "First-match ordered CNP rules are not equivalent to additive NetworkPolicy allows.", []string{"../../policy.go:Compile"}},
		{"cnp.action.accept", "missing", "Tier-aware Accept is not implemented.", []string{"../../policy.go:Compile"}},
		{"cnp.action.deny", "missing", "Explicit tier-aware Deny is not implemented.", []string{"../../policy.go:Compile"}},
		{"cnp.action.pass", "missing", "Pass to subsequent policy evaluation is not implemented.", []string{"../../policy.go:Compile"}},
		{"cnp.network-policy-interaction", "missing", "Admin/NetworkPolicy/Baseline precedence and delegation are not implemented.", []string{"../../policy.go:Compile"}},
		{"peer.node-selector", "missing", "Node selectors and host-network peers are not implemented.", []string{"../../policy.go:Compile"}},
		{
			"cnp.protocol.sctp", "missing",
			"The all-features CNP suite requires SCTP scenarios; the legacy compiler rejects SCTP port rules. " +
				"The core NetworkPolicy platform caveat does not exempt these suite cases.",
			[]string{"../../policy.go:Compile", "probe:sctp"},
		},
	}
}

func compilerProbes() ([]CompileProbe, error) {
	type probe struct {
		name   string
		accept bool
		change func(*networkingv1.NetworkPolicy, *corev1.Pod)
	}
	cases := []probe{
		{"ingress-default-deny", true, func(p *networkingv1.NetworkPolicy, _ *corev1.Pod) { p.Spec.Ingress = nil }},
		{"allow-all-ingress", true, func(p *networkingv1.NetworkPolicy, _ *corev1.Pod) {
			p.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{}}
		}},
		{"tcp", true, func(*networkingv1.NetworkPolicy, *corev1.Pod) {}},
		{"udp", true, func(p *networkingv1.NetworkPolicy, _ *corev1.Pod) {
			*p.Spec.Ingress[0].Ports[0].Protocol = corev1.ProtocolUDP
		}},
		{"sctp", false, func(p *networkingv1.NetworkPolicy, _ *corev1.Pod) {
			*p.Spec.Ingress[0].Ports[0].Protocol = corev1.ProtocolSCTP
		}},
		{"port-range", true, func(p *networkingv1.NetworkPolicy, _ *corev1.Pod) {
			p.Spec.Ingress[0].Ports[0].EndPort = new(int32(90))
		}},
		{"all-tcp-ports", true, func(p *networkingv1.NetworkPolicy, _ *corev1.Pod) { p.Spec.Ingress[0].Ports[0].Port = nil }},
		{"named-port", false, func(p *networkingv1.NetworkPolicy, _ *corev1.Pod) {
			p.Spec.Ingress[0].Ports[0].Port = new(intstr.FromString("http"))
		}},
		{"ipv4-exception", true, func(p *networkingv1.NetworkPolicy, _ *corev1.Pod) {
			p.Spec.Ingress[0].From[0].IPBlock.Except = []string{"10.0.0.0/25"}
		}},
		{"pod-peer", false, func(p *networkingv1.NetworkPolicy, _ *corev1.Pod) {
			p.Spec.Ingress[0].From = []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{}}}
		}},
		{"namespace-peer", false, func(p *networkingv1.NetworkPolicy, _ *corev1.Pod) {
			p.Spec.Ingress[0].From = []networkingv1.NetworkPolicyPeer{{NamespaceSelector: &metav1.LabelSelector{}}}
		}},
		{"combined-peer", false, func(p *networkingv1.NetworkPolicy, _ *corev1.Pod) {
			p.Spec.Ingress[0].From = []networkingv1.NetworkPolicyPeer{{NamespaceSelector: &metav1.LabelSelector{}, PodSelector: &metav1.LabelSelector{}}}
		}},
		{"empty-peer", false, func(p *networkingv1.NetworkPolicy, _ *corev1.Pod) {
			p.Spec.Ingress[0].From = []networkingv1.NetworkPolicyPeer{{}}
		}},
		{"egress-default-deny", false, func(p *networkingv1.NetworkPolicy, _ *corev1.Pod) {
			p.Spec.PolicyTypes = []networkingv1.PolicyType{networkingv1.PolicyTypeEgress}
			p.Spec.Ingress = nil
		}},
		{"default-policy-types", true, func(p *networkingv1.NetworkPolicy, _ *corev1.Pod) {
			p.Spec.PolicyTypes = nil
			p.Spec.Ingress[0].Ports[0].Protocol = nil
		}},
		{"typed-without-typemeta", false, func(p *networkingv1.NetworkPolicy, pod *corev1.Pod) {
			p.TypeMeta = metav1.TypeMeta{}
			pod.TypeMeta = metav1.TypeMeta{}
		}},
		{"ipv6-target", false, func(_ *networkingv1.NetworkPolicy, pod *corev1.Pod) { pod.Status.PodIP = "fd00::1" }},
	}
	results := make([]CompileProbe, 0, len(cases))
	for _, test := range cases {
		policy := &networkingv1.NetworkPolicy{
			TypeMeta:   metav1.TypeMeta{APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicy"},
			ObjectMeta: metav1.ObjectMeta{Name: "probe", Namespace: "probe"},
			Spec: networkingv1.NetworkPolicySpec{
				PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
				Ingress: []networkingv1.NetworkPolicyIngressRule{{
					From:  []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "10.0.0.0/24"}}},
					Ports: []networkingv1.NetworkPolicyPort{{Protocol: new(corev1.ProtocolTCP), Port: new(intstr.FromInt32(80))}},
				}},
			},
		}
		pod := &corev1.Pod{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"}, ObjectMeta: metav1.ObjectMeta{Name: "probe", Namespace: "probe"}, Status: corev1.PodStatus{PodIP: "10.0.0.2"}}
		test.change(policy, pod)
		compiled, err := networkpolicy.Compile(policy, pod)
		if (err == nil) != test.accept {
			if err != nil {
				return nil, fmt.Errorf("%w: compiler probe %s wanted accepted=%t: %w", ErrReassess, test.name, test.accept, err)
			}
			return nil, fmt.Errorf("%w: compiler probe %s unexpectedly accepted", ErrReassess, test.name)
		}
		result := CompileProbe{Name: test.name, Outcome: "accepted"}
		if err != nil {
			result.Outcome, result.Reason = "rejected", err.Error()
		} else {
			result.RuleCount = compiled.RuleCount()
		}
		results = append(results, result)
	}
	return results, nil
}
