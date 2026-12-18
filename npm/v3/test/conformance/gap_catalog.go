package conformance

import "slices"

const (
	gapPolicyAPI   = "networking.k8s.io/v1/NetworkPolicy"
	gapIPv4        = "ipv4"
	gapIPv6        = "ipv6"
	gapAllowed     = "allowed"
	gapDenied      = "denied"
	gapAdminDenied = "administrative_denial"
	gapTCP         = "tcp"
	gapUDP         = "udp"
	gapTimeout     = "timeout"
	gapUDPBefore   = "same-source-udp-before"
	gapUDPAfter    = "same-source-udp-after"
)

type GapScenario struct {
	ID                    string             `json:"id"`
	Description           string             `json:"description"`
	Category              string             `json:"category"`
	PolicyAPI             string             `json:"policy_api"`
	Assertions            []GapAssertionSpec `json:"required_assertions"`
	AdministrativeDenials []GapAdminContract `json:"administrative_denials,omitempty"`
}

type GapAdminContract struct {
	Assertion  string `json:"assertion"`
	Source     string `json:"source_pod_key"`
	Target     string `json:"target_pod_key"`
	Port       int    `json:"port"`
	CanaryPort int    `json:"allowed_udp_canary_port"`
}

type GapAssertionSpec struct {
	ID      string `json:"id"`
	Allowed bool   `json:"allowed"`
}

func gapAdminContract(caseID, assertionID string) (GapAdminContract, bool) {
	for _, scenario := range GapInventory() {
		if scenario.ID != caseID {
			continue
		}
		for _, contract := range scenario.AdministrativeDenials {
			if contract.Assertion == assertionID {
				return contract, true
			}
		}
	}
	return GapAdminContract{}, false
}

// GapInventory defines additional traffic contracts, not offline conformance passes.
func GapInventory() []GapScenario {
	scenarios := []GapScenario{
		{
			"loopback-under-isolation", "Localhost remains reachable while external traffic is isolated.",
			"node-self-regression", gapPolicyAPI,
			[]GapAssertionSpec{{"baseline", true}, {"isolated-external-denied", false}, {"loopback", true}, {"pod-self-ip", true}},
			nil,
		},
		{
			"directional-isolation-and-deletion", "Independent ingress isolation permits replies; deleting the final selecting policy restores new flows.",
			"core-lifecycle", gapPolicyAPI,
			[]GapAssertionSpec{
				{"baseline-tcp", true},
				{"baseline-udp", true},
				{"unlisted-egress-denied", false},
				{"allowed-tcp-reply", true},
				{"allowed-udp-reply", true},
				{"reverse-tcp-denied", false},
				{"reverse-udp-denied", false},
				{"revoked-denied", false},
				{"after-delete-egress-allowed", true},
				{"after-delete-ingress-allowed", true},
			},
			nil,
		},
		{
			"service-selected-backend", "Named target ports follow the actually selected same/cross-node backend and live peer labels.",
			"nat-platform-profile", gapPolicyAPI,
			[]GapAssertionSpec{
				{"baseline", true},
				{"unlisted-egress-denied", false},
				{"named-local", true},
				{"named-remote", true},
				{"service-hairpin", true},
				{"selected-peer-denied", false},
				{"restored-peer", true},
			},
			nil,
		},
		{
			"selector-scope-and-updates", "Empty namespace selectors, namespace+pod AND, peer OR, and label updates change new-flow permission.",
			"core-lifecycle", gapPolicyAPI,
			[]GapAssertionSpec{
				{"baseline", true},
				{"same-namespace-denied", false},
				{"all-namespaces-allowed", true},
				{"pod-label-denied", false},
				{"pod-restored", true},
				{"namespace-label-denied", false},
				{"peer-or-allowed", true},
			},
			nil,
		},
		{
			"port-ranges-and-default-tcp", "Inclusive range boundaries and omitted-protocol TCP default differ from UDP on a positively controlled listener.",
			"core-semantics", gapPolicyAPI,
			[]GapAssertionSpec{
				{"baseline-outside", true},
				{"baseline-udp", true},
				{"range-below-denied", false},
				{"range-above-denied", false},
				{"range-low", true},
				{"range-high", true},
				{"default-tcp-allowed", true},
				{"default-udp-denied", false},
			},
			[]GapAdminContract{{"default-udp-denied", gapClient, gapRemote, 8080, 8081}},
		},
		{
			"policy-union-and-removal", "Allow policies union independently of insertion order and deleting one preserves the other's permission.",
			"core-lifecycle", gapPolicyAPI,
			[]GapAssertionSpec{
				{"baseline", true},
				{"unlisted-port-denied", false},
				{"first-allowed", true},
				{"second-allowed", true},
				{"removed-port-denied", false},
				{"remaining-port-allowed", true},
				{"reordered-first", true},
				{"reordered-second", true},
			},
			nil,
		},
		{
			"policy-recreation-same-name", "Recreating a policy with the same name but a new UID replaces its previous port permissions.",
			"core-lifecycle", gapPolicyAPI,
			[]GapAssertionSpec{
				{"baseline", true},
				{"other-port-denied", false},
				{"old-port-allowed", true},
				{"after-delete-allowed", true},
				{"old-port-denied", false},
				{"new-port-allowed", true},
			},
			nil,
		},
		{
			"named-port-pod-rollout", "A new pod incarnation changes named target-port resolution without retaining the old numeric permission.",
			"nat-lifecycle-profile", gapPolicyAPI,
			[]GapAssertionSpec{
				{"baseline-service", true},
				{"pre-rollout-other-port-denied", false},
				{"old-port-allowed", true},
				{"old-port-denied", false},
				{"rolled-service", true},
				{"new-port-allowed", true},
			},
			nil,
		},
	}
	for index := range scenarios {
		scenarios[index].Assertions = slices.Clone(scenarios[index].Assertions)
		scenarios[index].AdministrativeDenials = slices.Clone(scenarios[index].AdministrativeDenials)
	}
	return scenarios
}
