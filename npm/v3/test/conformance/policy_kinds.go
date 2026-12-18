package conformance

import "fmt"

const (
	policyKindSource = "https://github.com/kubernetes-sigs/network-policy-api/blob/" + UpstreamRevision + "/"
	policyKindScope  = "Current informer-driven npm-v3-agent with eBPF or native nftables; excludes the legacy manual TCX API and vendor CRDs, " +
		"including Cilium. Offline inventory only: no packets or live cases executed; API discovery, CRD presence and compiler acceptance are not conformance."
	policyKindNotRun           = "not_run"
	policyKindPlanned          = "planned_contract"
	policyKindNetwork          = "NetworkPolicy"
	policyKindCluster          = "ClusterNetworkPolicy"
	policyKindAdmin            = "AdminNetworkPolicy"
	policyKindBaseline         = "BaselineAdminNetworkPolicy"
	policyKindEvidenceSource   = "implemented_source"
	policyKindEvidenceContract = "explicit_provider_contract"
)

// PolicyKindSupport describes API implementation, not packet-level conformance.
type PolicyKindSupport string

const (
	PolicyKindSupported   PolicyKindSupport = "supported"
	PolicyKindUnsupported PolicyKindSupport = "unsupported"
)

// PolicyKindRequirement is a planned semantic contract, never an executed upstream case.
type PolicyKindRequirement struct {
	ID        string   `json:"id"`
	Origin    string   `json:"origin"`
	Execution string   `json:"execution"`
	Fields    []string `json:"fields"`
	Detail    string   `json:"detail"`
	Sources   []string `json:"sources"`
}

// PolicyKindAssessment keeps current-agent support separate from legacy Assess reports.
type PolicyKindAssessment struct {
	APIVersion                   string                       `json:"api_version"`
	Kind                         string                       `json:"kind"`
	Lifecycle                    string                       `json:"lifecycle"`
	Scope                        string                       `json:"scope"`
	ProviderSupport              PolicyKindSupport            `json:"provider_support"`
	Execution                    string                       `json:"execution"`
	Summary                      string                       `json:"summary"`
	Migration                    string                       `json:"migration,omitempty"`
	Tiers                        []string                     `json:"tiers,omitempty"`
	Sources                      []string                     `json:"sources"`
	ProviderEvidence             []PolicyKindProviderEvidence `json:"provider_evidence"`
	Requirements                 []PolicyKindRequirement      `json:"planned_semantic_contracts"`
	UpstreamVersion              string                       `json:"upstream_version"`
	UpstreamRevision             string                       `json:"upstream_revision"`
	UpstreamScenarioCount        int                          `json:"upstream_scenario_count"`
	UpstreamDeclaredSubtestCount int                          `json:"upstream_declared_subtest_count"`
	UpstreamScenarios            []Scenario                   `json:"upstream_scenarios"`
}

// PolicyKindProviderEvidence distinguishes observed intake source from declared unsupported-kind limits.
type PolicyKindProviderEvidence struct {
	Basis     string `json:"basis"`
	Reference string `json:"reference"`
	Detail    string `json:"detail"`
}

// PolicyKindInventory describes a bounded API-kind matrix without running tests or installing CRDs.
// Only CNP has registered cases in the pinned network-policy-api suite; planned contracts are separate.
func PolicyKindInventory() ([]PolicyKindAssessment, error) {
	scenarios, err := Inventory()
	if err != nil {
		return nil, fmt.Errorf("policy-kind upstream inventory: %w", err)
	}
	kinds := []PolicyKindAssessment{
		corePolicyKind(), clusterPolicyKind(scenarios), adminPolicyKind(), baselinePolicyKind(),
	}
	for index := range kinds {
		item := &kinds[index]
		item.Scope = policyKindScope
		item.Execution = policyKindNotRun
		item.UpstreamVersion = UpstreamVersion
		item.UpstreamRevision = UpstreamRevision
		if item.UpstreamScenarios == nil {
			item.UpstreamScenarios = []Scenario{}
		}
	}
	return kinds, nil
}

func policyKindContract(id, detail, source string, fields ...string) PolicyKindRequirement {
	return PolicyKindRequirement{
		ID: id, Origin: policyKindPlanned, Execution: policyKindNotRun,
		Fields: fields, Detail: detail, Sources: []string{source},
	}
}

func corePolicyKind() PolicyKindAssessment {
	source := "https://github.com/kubernetes/kubernetes/blob/" + CoreVersion + "/staging/src/k8s.io/api/networking/v1/types.go#L61"
	return PolicyKindAssessment{
		APIVersion: "networking.k8s.io/v1", Kind: policyKindNetwork, Lifecycle: "built_in",
		ProviderSupport: PolicyKindSupported,
		Summary: "The current agent watches and compiles built-in namespaced NetworkPolicy for both backends. " +
			"Supported means implemented API intake, not complete semantics or conformance. " +
			"Core Kubernetes live coverage is separate; CNP scenarios containing NetworkPolicy do not certify this kind.",
		Sources: []string{source},
		ProviderEvidence: []PolicyKindProviderEvidence{
			{
				Basis: policyKindEvidenceSource, Reference: "../../internal/controller/cache_linux.go#L57",
				Detail: "NewInformerSource registers the current networking/v1.NetworkPolicies informer; intake evidence only, not a live semantic result.",
			},
			{
				Basis: policyKindEvidenceSource, Reference: "../../internal/policy/compiler.go#L70",
				Detail: "The current policy.Build compiles built-in NetworkPolicy into backend-independent snapshots; not the legacy manual TCX compiler.",
			},
		},
		Requirements: []PolicyKindRequirement{
			policyKindContract("network-policy.subject",
				"Select only pods in metadata.namespace; empty podSelector selects all pods in that namespace. Reconcile label, pod and namespace changes.",
				source, "metadata.namespace", "spec.podSelector"),
			policyKindContract("network-policy.direction-isolation",
				"Honor policyTypes defaulting, ingress-only and egress-only isolation, empty deny lists, and simultaneous ingress/egress requirements.",
				source, "spec.policyTypes", "spec.ingress", "spec.egress"),
			policyKindContract("network-policy.additive",
				"Combine permits additively across applicable policies and rules; NetworkPolicy has no priority, tier, Deny or Pass action.",
				source, "spec.ingress", "spec.egress"),
			policyKindContract("network-policy.peers",
				"Check namespace/pod selectors, same-namespace pod peers, combined-selector AND, peer-list OR, empty peers, and ipBlock exceptions.",
				source, "spec.ingress[].from", "spec.egress[].to"),
			policyKindContract("network-policy.ports",
				"Check TCP/UDP and conditional SCTP, protocol defaults, numeric/named destination ports, inclusive endPort and unrestricted omitted ports.",
				source, "spec.ingress[].ports", "spec.egress[].ports"),
			policyKindContract("network-policy.lifecycle-path",
				"Verify automatic add/update/delete, same-node/cross-node IPv4/IPv6 paths, replies and Service translation with independently attributed packet evidence.",
				source, "spec.podSelector", "spec.ingress", "spec.egress"),
		},
	}
}

func clusterPolicyKind(scenarios []Scenario) PolicyKindAssessment {
	source := policyKindSource + "apis/v1beta1/clusternetworkpolicy_types.go#L62"
	subtests := 0
	for index := range scenarios {
		subtests += len(scenarios[index].Subtests)
	}
	return PolicyKindAssessment{
		APIVersion: "policy.networking.k8s.io/v1beta1", Kind: policyKindCluster, Lifecycle: "current",
		ProviderSupport: PolicyKindUnsupported,
		Summary: "The current-agent provider contract explicitly declares ClusterNetworkPolicy unsupported on both backends. " +
			"Every registered upstream scenario and literal subtest is inventoried, not_run and blocked by unsupported API semantics.",
		Migration: "v0.3.0 made v1beta1 the storage version; identical-schema v1alpha2 remains served and its deprecation is deferred. " +
			"v0.3.1 changes no API fields and removes the cnp short name. Use the full ClusterNetworkPolicy resource name.",
		Tiers:   []string{"Admin", "Baseline"},
		Sources: []string{policyKindSource + "CHANGELOG.md#L131", source, policyKindSource + "npeps/npep-285-combine-crds.md#L19"},
		ProviderEvidence: []PolicyKindProviderEvidence{{
			Basis: policyKindEvidenceContract, Reference: "policy_kinds.go:clusterPolicyKind",
			Detail: "This current-agent matrix declares policy.networking.k8s.io/v1beta1 ClusterNetworkPolicy unsupported. " +
				"It is a stated provider limitation, not a source-absence proof, API discovery result or live rejection test.",
		}},
		Requirements: append(clusterOrderingContracts(source), clusterMatchingContracts(source)...),
		// The registry belongs to the CNP kind as a whole, not independently to each tier.
		UpstreamScenarios: scenarios, UpstreamScenarioCount: len(scenarios), UpstreamDeclaredSubtestCount: subtests,
	}
}

func clusterOrderingContracts(source string) []PolicyKindRequirement {
	return []PolicyKindRequirement{
		policyKindContract("cnp.tier-precedence",
			"Evaluate Admin before namespaced NetworkPolicy before Baseline before default allow; priority is compared only within a tier, never across tiers.",
			source, "spec.tier", "spec.priority"),
		policyKindContract("cnp.priority",
			"Within each tier, lower numeric priority (0..1000) wins. Multiple Baseline policies are valid. "+
				"Equal-priority conflicts permit any matching policy; never require a deterministic winner.",
			source, "spec.tier", "spec.priority"),
		policyKindContract("cnp.rule-order",
			"Evaluate ingress and egress independently, in list order with first matching rule taking precedence; an absent direction or unmatched rule does not isolate traffic.",
			source, "spec.ingress", "spec.egress"),
		policyKindContract("cnp.accept-deny",
			"Accept and Deny are final for that policy direction; Admin decisions cannot be overridden by NetworkPolicy or Baseline. "+
				"The v1beta1 action is Accept, not the historical Allow.",
			source, "spec.ingress[].action", "spec.egress[].action"),
		policyKindContract("cnp.pass",
			"Pass skips every remaining rule and policy in the current tier, not just the current object. "+
				"Admin Pass delegates to NetworkPolicy; Baseline Pass leaves Baseline for default allow, never back to NetworkPolicy.",
			source, "spec.ingress[].action", "spec.egress[].action"),
		policyKindContract("cnp.network-policy-interaction",
			"An applicable NetworkPolicy in the evaluated direction makes a final additive allow/default-deny decision. "+
				"A NetworkPolicy rule miss must not fall through to Baseline; only nonisolated directions reach Baseline.",
			source, "spec.tier", "spec.subject", "spec.ingress[].action", "spec.egress[].action"),
	}
}

func clusterMatchingContracts(source string) []PolicyKindRequirement {
	return []PolicyKindRequirement{
		policyKindContract("cnp.subject",
			"Exactly one of namespaces or pods selects subjects; pods combines namespaceSelector AND podSelector. "+
				"Empty selectors match all in their scope; host-networked pods are excluded; label changes must reconcile.",
			source, "spec.subject.namespaces", "spec.subject.pods.namespaceSelector", "spec.subject.pods.podSelector"),
		policyKindContract("cnp.peers",
			"Ingress from supports namespaces or pods; egress to also supports networks and experimental nodes/domainNames. "+
				"Each peer has exactly one variant; peer lists are OR. DomainNames is Accept-only.",
			source, "spec.ingress[].from", "spec.egress[].to"),
		policyKindContract("cnp.protocols",
			"Use protocols with exactly one tcp/udp/sctp/destinationNamedPort per entry; destinationPort uses number or inclusive range. "+
				"Omitted protocols do not constrain protocol attributes. Historical ports is not a v1beta1 field.",
			source, "spec.ingress[].protocols[].tcp.destinationPort.number",
			"spec.egress[].protocols[].udp.destinationPort.range.start", "spec.egress[].protocols[].sctp.destinationPort.range.end"),
		policyKindContract("cnp.experimental",
			"Keep experimental node/domain-name peers and destinationNamedPort distinct from standard-channel support. "+
				"Named ports cannot target peers without pod named ports; verify SCTP only with the required platform support.",
			source, "spec.egress[].to[].nodes", "spec.egress[].to[].domainNames", "spec.egress[].protocols[].destinationNamedPort"),
		policyKindContract("cnp.fail-closed",
			"An unrecognized empty peer must fail closed: Accept matches nothing; Deny or Pass denies all. "+
				"Validate tier, priority bounds, subject unions, canonical CIDRs and the 25-rule/peer bounds without calling validation a packet pass.",
			source, "spec.subject", "spec.priority", "spec.ingress[].from", "spec.egress[].to"),
		policyKindContract("cnp.lifecycle",
			"Verify add/update/delete and subject/peer membership changes across both directions and tiers with live packet evidence; CRD installation alone proves nothing.",
			source, "spec.subject", "spec.ingress", "spec.egress"),
	}
}

func adminPolicyKind() PolicyKindAssessment {
	source := policyKindSource + "apis/v1alpha1/adminnetworkpolicy_types.go#L58"
	shared := policyKindSource + "apis/v1alpha1/shared_types.go#L27"
	return PolicyKindAssessment{
		APIVersion: "policy.networking.k8s.io/v1alpha1", Kind: policyKindAdmin, Lifecycle: "legacy_replaced",
		ProviderSupport: PolicyKindUnsupported,
		Summary: "Historical ANP is unsupported by the current agent and has no registered cases in the v0.3.1 CNP suite. " +
			"Retained historical Go types are not evidence of provider support or current CRD serving.",
		Migration: "The v0.2.0 release replaced ANP/BANP with CNP. Treat ANP as legacy/deprecated for new coverage, " +
			"not as an alias of v1beta1: migrate to CNP tier Admin, Allow to Accept, and ports to protocols. " +
			"This is a resource/schema migration, not the identical-schema v1alpha2-to-v1beta1 CNP version transition.",
		Sources: []string{policyKindSource + "CHANGELOG.md#L68", source, shared},
		ProviderEvidence: []PolicyKindProviderEvidence{{
			Basis: policyKindEvidenceContract, Reference: "policy_kinds.go:adminPolicyKind",
			Detail: "This current-agent matrix declares policy.networking.k8s.io/v1alpha1 AdminNetworkPolicy unsupported on both backends. " +
				"Neither historical type availability nor the legacy manual TCX compiler establishes current-agent support.",
		}},
		Requirements: []PolicyKindRequirement{
			policyKindContract("anp.priority-order",
				"Check priority 0..1000, lower values first, unspecified equal-priority winner, and ordered first-match ingress/egress rules; no spec.tier field.",
				source, "spec.priority", "spec.ingress", "spec.egress"),
			policyKindContract("anp.allow-deny",
				"Historical Allow and Deny are final and override NetworkPolicy/BANP; the historical action is Allow, not Accept.",
				source, "spec.ingress[].action", "spec.egress[].action"),
			policyKindContract("anp.pass-network-policy",
				"Pass skips all remaining ANPs and delegates to applicable NetworkPolicy; an isolated direction never falls through a rule miss to BANP.",
				source, "spec.ingress[].action", "spec.egress[].action"),
			policyKindContract("anp.subject-peers",
				"Check namespace or namespace-AND-pod subject/peer selectors, host-network exclusions, dynamic membership, and ANP-only experimental egress domainNames.",
				shared, "spec.subject", "spec.ingress[].from", "spec.egress[].to"),
			policyKindContract("anp.ports-migration",
				"Historical ports entries use portNumber (protocol/port), portRange (protocol/start/end), or experimental namedPort; "+
					"migrate explicitly to CNP protocols and enforce the changed rule/peer bounds.",
				shared, "spec.ingress[].ports[].portNumber.protocol", "spec.ingress[].ports[].portNumber.port",
				"spec.egress[].ports[].portRange.start", "spec.egress[].ports[].portRange.end", "spec.egress[].ports[].namedPort"),
		},
	}
}

func baselinePolicyKind() PolicyKindAssessment {
	source := policyKindSource + "apis/v1alpha1/baselineadminnetworkpolicy_types.go#L56"
	shared := policyKindSource + "apis/v1alpha1/shared_types.go#L27"
	return PolicyKindAssessment{
		APIVersion: "policy.networking.k8s.io/v1alpha1", Kind: policyKindBaseline, Lifecycle: "legacy_replaced",
		ProviderSupport: PolicyKindUnsupported,
		Summary: "Historical BANP is unsupported by the current agent and has no registered cases in the v0.3.1 CNP suite. " +
			"Do not infer BANP coverage from CNP Baseline scenarios.",
		Migration: "The v0.2.0 release replaced BANP with CNP tier Baseline. Migrate Allow to Accept and ports to protocols, " +
			"and assign explicit priority: CNP Baseline permits multiple policies and Pass, unlike historical BANP. " +
			"Legacy/deprecated for new coverage; no automatic resource conversion is claimed.",
		Sources: []string{policyKindSource + "CHANGELOG.md#L68", source, shared},
		ProviderEvidence: []PolicyKindProviderEvidence{{
			Basis: policyKindEvidenceContract, Reference: "policy_kinds.go:baselinePolicyKind",
			Detail: "This current-agent matrix declares policy.networking.k8s.io/v1alpha1 BaselineAdminNetworkPolicy unsupported on both backends. " +
				"CNP Baseline scenarios and historical singleton types are not evidence of this provider implementing BANP.",
		}},
		Requirements: []PolicyKindRequirement{
			policyKindContract("banp.singleton",
				"Historical BANP is a singleton with metadata.name default and no spec.priority or spec.tier; do not impose these old constraints on CNP Baseline.",
				source, "metadata.name", "spec.subject"),
			policyKindContract("banp.allow-deny-order",
				"Check ordered first-match Allow/Deny in independent ingress and egress directions. Historical BANP supports neither Pass nor Accept.",
				source, "spec.ingress[].action", "spec.egress[].action"),
			policyKindContract("banp.network-policy-interaction",
				"Apply BANP only when no higher-precedence ANP decision or applicable NetworkPolicy isolation decides that direction; "+
					"NetworkPolicy default-deny overrides BANP Allow, and NetworkPolicy allow overrides BANP Deny.",
				source, "spec.ingress", "spec.egress"),
			policyKindContract("banp.subject-peers",
				"Check namespace or namespace-AND-pod selectors and host-network exclusions; historical BANP egress has no domainNames peer.",
				shared, "spec.subject", "spec.ingress[].from", "spec.egress[].to"),
			policyKindContract("banp.ports-migration",
				"Historical BANP reuses ANP ports (portNumber/portRange/experimental namedPort), not CNP protocols; verify explicit migration and membership changes.",
				shared, "spec.ingress[].ports[].portNumber.protocol", "spec.ingress[].ports[].portNumber.port",
				"spec.egress[].ports[].portRange.start", "spec.egress[].ports[].portRange.end", "spec.egress[].ports[].namedPort"),
		},
	}
}
