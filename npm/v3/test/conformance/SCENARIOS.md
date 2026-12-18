# Legacy manual TCX API assessment

LEGACY MANUAL TCX API only (networkpolicy.Compile and Policy.Apply); excludes the current informer-driven agent; offline assessment; no live tests executed; not a conformance certification.

Upstream: [`v0.3.1`](https://github.com/kubernetes-sigs/network-policy-api/tree/v0.3.1), revision `7d2fd5c7173fa191f4f36082e6b394b010ee0b28`.

**30 scenarios, 112 named subtest declarations; all blocked/not run.** Counts are source declarations, not packet probes.

This report assesses **only the legacy manual `networkpolicy.Compile` / `Policy.Apply` TCX API**. It does **not** assess the current informer-driven agent or its backends; separate core runner results must be evaluated independently.

This upstream suite covers **ClusterNetworkPolicy**, not comprehensive built-in Kubernetes NetworkPolicy compliance. Every scenario needs a CNP consumer and automatic reconciliation, which the legacy manual API lacks. An installed CRD alone would not fix this.

## Built-in NetworkPolicy gaps (legacy manual API only)

Status is implementation assessment, not live conformance. `partial` means a subset exists; `conditional` and `undefined` are not universal spec failures.

| Requirement | Assessment | Evidence and gap |
| --- | --- | --- |
| api.network-policy | partial | Legacy Compile accepts typed NetworkPolicy snapshots; this manual API does not watch API objects or enforce automatically. (../../policy.go:Compile) |
| automatic-reconciliation | missing | Legacy Compile/Apply are snapshot calls; this API provides no policy/pod/namespace lifecycle controller or stale-link cleanup. (../../policy.go:Compile, ../../attach_linux.go:Policy.Apply) |
| direction.ingress | partial | Single manually attached IPv4 ingress policy only; acceptance does not verify end-to-end semantics. (../../policy.go:Compile, ../../attach_linux.go:Policy.Apply) |
| direction.egress | missing | Egress policy rules and egress-only isolation are rejected. (../../policy.go:Compile, probe:egress-default-deny) |
| peer.pod-selector | missing | Peer pod selectors, same-namespace semantics, empty peer {}, and label-driven membership are not implemented. (../../policy.go:Compile, probe:pod-peer, probe:empty-peer) |
| peer.namespace-selector | missing | Namespace selectors, namespace+pod AND, and multiple-peer OR over dynamic identities are not implemented. (../../policy.go:Compile, probe:namespace-peer, probe:combined-peer) |
| peer.cidr | partial | IPv4 ipBlock/except compile; IPv6, NAT-sensitive and cross-node behavior require further coverage. (../../policy.go:Compile, probe:ipv4-exception) |
| protocol.tcp | partial | Numeric TCP ingress compiles and has local kernel tests; no complete live conformance coverage. (../../bpf_linux_test.go, probe:tcp) |
| protocol.udp | partial | Numeric UDP ingress compiles and has local kernel tests; no complete live conformance coverage. (../../bpf_linux_test.go, probe:udp) |
| protocol.sctp | conditional | SCTP port rules are rejected. Kubernetes SCTP support is conditional on platform support; upstream CNP SCTP scenarios remain blocked. (../../policy.go:Compile, probe:sctp) |
| port.range | partial | Inclusive numeric TCP/UDP ingress ranges compile; no selector/egress/live suite coverage. (../../policy.go:Compile, probe:port-range) |
| port.named | missing | Named port resolution per destination pod/protocol is rejected. (../../policy.go:Compile, probe:named-port) |
| isolation-and-defaults | partial | Empty ingress and omitted/empty ports or from compile. This manual API has no controller for nonselection/default-allow and independent direction isolation. (probe:ingress-default-deny, probe:allow-all-ingress, probe:all-tcp-ports, ../../policy.go:Compile) |
| additive-policy-union | missing | Multiple policies must union without order dependence, including overlapping selectors; applying a second legacy policy replaces the first. (../../attach_linux.go:Policy.Apply) |
| ingress-egress-intersection | missing | Allowed connections need both source egress and destination ingress permission. (../../policy.go:Compile) |
| stateful-replies | missing | No conntrack/reply exemption for permitted outbound-initiated flows into an ingress-isolated pod. (../../bpf_linux.go:programSpec) |
| node-and-self-traffic | missing | Required owning-node exceptions and self-traffic behavior are not implemented/verified. (../../bpf_linux.go:programSpec) |
| startup-isolation | missing | Manual post-start attachment cannot isolate selected pods before containers/init containers run after policy handling. (../../attach_linux.go:Policy.Apply) |
| ipv6-and-dual-stack | conditional | IPv6/dual-stack pods are rejected; any compliance statement must explicitly declare IPv4-only platform scope. (../../policy.go:Compile, probe:ipv6-target) |
| cross-node-and-services | not_verified | Need same-node and cross-node new-flow TCP/UDP probes and documented service/DNAT behavior; NAT ordering is implementation-dependent. (../../examples/kind/kind.yaml) |
| api-defaulting | partial | Omitted policyTypes/default TCP work for ingress snapshots; Compile unnecessarily requires TypeMeta on concrete typed objects. (../../policy.go:Compile, probe:default-policy-types, probe:typed-without-typemeta) |
| implementation-defined | undefined | ICMP/ARP policy semantics, hostNetwork selection, established-flow policy changes and service/NAT ordering must be documented, not scored as universal requirements. (https://kubernetes.io/docs/concepts/services-networking/network-policies/) |

## ClusterNetworkPolicy gaps (legacy manual API only)

| Requirement | Assessment | Evidence and gap |
| --- | --- | --- |
| api.cluster-network-policy | missing | The legacy manual API has no policy.networking.k8s.io/v1beta1 ClusterNetworkPolicy consumer. This is not a Cilium CRD. (../../policy.go:Compile) |
| cnp.tier.admin | missing | Admin tier precedence is not implemented. (../../policy.go:Compile) |
| cnp.tier.baseline | missing | Baseline tier fallback is not implemented. (../../policy.go:Compile) |
| cnp.priority | missing | Priority ordering and same-priority conflict semantics are not implemented. (../../policy.go:Compile) |
| cnp.ordered-rules | missing | First-match ordered CNP rules are not equivalent to additive NetworkPolicy allows. (../../policy.go:Compile) |
| cnp.action.accept | missing | Tier-aware Accept is not implemented. (../../policy.go:Compile) |
| cnp.action.deny | missing | Explicit tier-aware Deny is not implemented. (../../policy.go:Compile) |
| cnp.action.pass | missing | Pass to subsequent policy evaluation is not implemented. (../../policy.go:Compile) |
| cnp.network-policy-interaction | missing | Admin/NetworkPolicy/Baseline precedence and delegation are not implemented. (../../policy.go:Compile) |
| peer.node-selector | missing | Node selectors and host-network peers are not implemented. (../../policy.go:Compile) |
| cnp.protocol.sctp | missing | The all-features CNP suite requires SCTP scenarios; the legacy compiler rejects SCTP port rules. The core NetworkPolicy platform caveat does not exempt these suite cases. (../../policy.go:Compile, probe:sctp) |

## Compiler probes (not datapath passes)

| Probe | Compiler outcome | Detail |
| --- | --- | --- |
| ingress-default-deny | accepted | 0 expanded rules |
| allow-all-ingress | accepted | 1 expanded rules |
| tcp | accepted | 1 expanded rules |
| udp | accepted | 1 expanded rules |
| sctp | rejected | unsupported protocol "SCTP" |
| port-range | accepted | 1 expanded rules |
| all-tcp-ports | accepted | 1 expanded rules |
| named-port | rejected | ports must be numeric and between 1 and 65535 |
| ipv4-exception | accepted | 1 expanded rules |
| pod-peer | rejected | only ipBlock ingress peers are supported |
| namespace-peer | rejected | only ipBlock ingress peers are supported |
| combined-peer | rejected | only ipBlock ingress peers are supported |
| empty-peer | rejected | only ipBlock ingress peers are supported |
| egress-default-deny | rejected | only ingress policies are supported |
| default-policy-types | accepted | 1 expanded rules |
| typed-without-typemeta | rejected | expected a networking.k8s.io/v1 NetworkPolicy |
| ipv6-target | rejected | pod must have an IPv4 address, got "fd00::1" |

## Every upstream scenario

Requirements are a lower bound from manifests and feature declarations; runtime patches and packet assertions can impose additional requirements. Subtests inherit their parent's legacy manual API blockers. Source links identify the complete assertions.

### CNPAdminTierEgressInlineCIDRPeers

Tests support for egress traffic to CIDR peers using cluster network policy API based on a server and client model

[Source](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-egress-inline-cidr-rules.go#L42); standard channel; features: ClusterNetworkPolicy.

**Execution: blocked; every declared subtest: not_run.**

Missing: api.cluster-network-policy, automatic-reconciliation, cnp.action.accept, cnp.action.deny, cnp.ordered-rules, cnp.priority, cnp.tier.admin, direction.egress, peer.namespace-selector, peer.pod-selector.

Partial/unverified: peer.cidr.

- **not_run** [Should support a 'deny-egress' rule policy for egress-cidr-peer](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-egress-inline-cidr-rules.go#L44)
- **not_run** [Should support an 'allow-egress' rule policy for egress-cidr-peer](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-egress-inline-cidr-rules.go#L112)

### CNPAdminTierEgressNamedPort

Tests support for egress traffic on a named port using cluster network policy API based on a server and client model

[Source](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-experimental-egress-rules.go#L42); experimental channel; features: ClusterNetworkPolicy, ClusterNetworkPolicyNamedPorts.

**Execution: blocked; every declared subtest: not_run.**

Missing: api.cluster-network-policy, automatic-reconciliation, cnp.action.accept, cnp.action.deny, cnp.action.pass, cnp.ordered-rules, cnp.priority, cnp.tier.admin, direction.egress, peer.namespace-selector, port.named.

Partial/unverified: protocol.tcp.

- **not_run** [Should support an 'allow-egress' policy for named port](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-experimental-egress-rules.go#L44)

### CNPAdminTierEgressNodePeers

Tests support for egress traffic to node peers using cluster network policy API based on a server and client model

[Source](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-experimental-egress-rules.go#L81); experimental channel; features: ClusterNetworkPolicy, ClusterNetworkPolicyEgressNodePeers.

**Execution: blocked; every declared subtest: not_run.**

Missing: api.cluster-network-policy, automatic-reconciliation, cnp.action.accept, cnp.action.deny, cnp.action.pass, cnp.ordered-rules, cnp.priority, cnp.tier.admin, direction.egress, peer.namespace-selector, peer.node-selector, peer.pod-selector.

Partial/unverified: peer.cidr, protocol.tcp, protocol.udp.

- **not_run** [Should support an 'allow-egress' rule policy for egress-node-peer](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-experimental-egress-rules.go#L85)
- **not_run** [Should support a 'pass-egress' rule policy for egress-node-peer](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-experimental-egress-rules.go#L92)
- **not_run** [Should support a 'deny-egress' rule policy for egress-node-peer](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-experimental-egress-rules.go#L99)

### CNPAdminTierEgressSCTP

Tests support for egress traffic (SCTP protocol) using cluster network policy API based on a server and client model

[Source](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-egress-sctp-rules.go#L39); standard channel; features: ClusterNetworkPolicy.

**Execution: blocked; every declared subtest: not_run.**

Missing: api.cluster-network-policy, automatic-reconciliation, cnp.action.accept, cnp.action.deny, cnp.action.pass, cnp.ordered-rules, cnp.priority, cnp.protocol.sctp, cnp.tier.admin, direction.egress, peer.namespace-selector.

Partial/unverified: protocol.sctp.

- **not_run** [Should support an 'allow-egress' policy for SCTP protocol; ensure rule ordering is respected](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-egress-sctp-rules.go#L41)
- **not_run** [Should support an 'allow-egress' policy for SCTP protocol at the specified port](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-egress-sctp-rules.go#L55)
- **not_run** [Should support an 'deny-egress' policy for SCTP protocol; ensure rule ordering is respected](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-egress-sctp-rules.go#L69)
- **not_run** [Should support a 'deny-egress' policy for SCTP protocol at the specified port](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-egress-sctp-rules.go#L90)
- **not_run** [Should support an 'pass-egress' policy for SCTP protocol; ensure rule ordering is respected](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-egress-sctp-rules.go#L104)
- **not_run** [Should support a 'pass-egress' policy for SCTP protocol at the specified port](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-egress-sctp-rules.go#L125)

### CNPAdminTierEgressTCP

Tests support for egress traffic (TCP protocol) using cluster network policy API based on a server and client model

[Source](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-egress-tcp-rules.go#L39); standard channel; features: ClusterNetworkPolicy.

**Execution: blocked; every declared subtest: not_run.**

Missing: api.cluster-network-policy, automatic-reconciliation, cnp.action.accept, cnp.action.deny, cnp.action.pass, cnp.ordered-rules, cnp.priority, cnp.tier.admin, direction.egress, peer.namespace-selector.

Partial/unverified: protocol.tcp.

- **not_run** [Should support an 'allow-egress' policy for TCP protocol; ensure rule ordering is respected](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-egress-tcp-rules.go#L41)
- **not_run** [Should support an 'allow-egress' policy for TCP protocol at the specified port](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-egress-tcp-rules.go#L54)
- **not_run** [Should not affect ingress traffic when only egress rules are specified](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-egress-tcp-rules.go#L68)
- **not_run** [Should support an 'deny-egress' policy for TCP protocol; ensure rule ordering is respected](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-egress-tcp-rules.go#L89)
- **not_run** [Should support a 'deny-egress' policy for TCP protocol at the specified port](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-egress-tcp-rules.go#L110)
- **not_run** [Should support an 'pass-egress' policy for TCP protocol; ensure rule ordering is respected](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-egress-tcp-rules.go#L124)
- **not_run** [Should support a 'pass-egress' policy for TCP protocol at the specified port](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-egress-tcp-rules.go#L145)

### CNPAdminTierEgressUDP

Tests support for egress traffic (UDP protocol) using cluster network policy API based on a server and client model

[Source](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-egress-udp-rules.go#L39); standard channel; features: ClusterNetworkPolicy.

**Execution: blocked; every declared subtest: not_run.**

Missing: api.cluster-network-policy, automatic-reconciliation, cnp.action.accept, cnp.action.deny, cnp.action.pass, cnp.ordered-rules, cnp.priority, cnp.tier.admin, direction.egress, peer.namespace-selector.

Partial/unverified: protocol.udp.

- **not_run** [Should support an 'allow-egress' policy for UDP protocol; ensure rule ordering is respected](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-egress-udp-rules.go#L41)
- **not_run** [Should support an 'allow-egress' policy for UDP protocol at the specified port](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-egress-udp-rules.go#L55)
- **not_run** [Should support an 'deny-egress' policy for UDP protocol; ensure rule ordering is respected](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-egress-udp-rules.go#L69)
- **not_run** [Should support a 'deny-egress' policy for UDP protocol at the specified port](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-egress-udp-rules.go#L90)
- **not_run** [Should support an 'pass-egress' policy for UDP protocol; ensure rule ordering is respected](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-egress-udp-rules.go#L104)
- **not_run** [Should support a 'pass-egress' policy for UDP protocol at the specified port](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-egress-udp-rules.go#L125)

### CNPAdminTierGress

Tests support for combined ingress and egress traffic rules in the cluster network policy API based on a server and client model

[Source](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-gress-rules.go#L39); standard channel; features: ClusterNetworkPolicy.

**Execution: blocked; every declared subtest: not_run.**

Missing: api.cluster-network-policy, automatic-reconciliation, cnp.action.accept, cnp.action.deny, cnp.action.pass, cnp.ordered-rules, cnp.priority, cnp.protocol.sctp, cnp.tier.admin, direction.egress, peer.namespace-selector.

Partial/unverified: direction.ingress, protocol.sctp, protocol.tcp, protocol.udp.

- **not_run** [Should support an 'allow-gress' policy across different protocols](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-gress-rules.go#L41)
- **not_run** [Should support an 'allow-gress' policy across different protocols at the specified ports](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-gress-rules.go#L71)
- **not_run** [Should support an 'deny-gress' policy across different protocols](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-gress-rules.go#L131)
- **not_run** [Should support a 'deny-gress' policy across different protocols at the specified ports](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-gress-rules.go#L171)
- **not_run** [Should support an 'pass-gress' policy across different protocols](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-gress-rules.go#L231)
- **not_run** [Should support a 'pass-gress' policy across different protocols at the specified ports](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-gress-rules.go#L279)

### CNPAdminTierIngressNamedPort

Tests support for ingress traffic on a named port using cluster network policy API based on a server and client model

[Source](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-experimental-ingress-rules.go#L35); experimental channel; features: ClusterNetworkPolicy, ClusterNetworkPolicyNamedPorts.

**Execution: blocked; every declared subtest: not_run.**

Missing: api.cluster-network-policy, automatic-reconciliation, cnp.action.accept, cnp.action.deny, cnp.action.pass, cnp.ordered-rules, cnp.priority, cnp.tier.admin, peer.namespace-selector, port.named.

Partial/unverified: direction.ingress, protocol.udp.

- **not_run** [Should support an 'allow-ingress' policy for named port](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-experimental-ingress-rules.go#L37)

### CNPAdminTierIngressSCTP

Tests support for ingress traffic (SCTP protocol) using cluster network policy API based on a server and client model

[Source](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-ingress-sctp-rules.go#L39); standard channel; features: ClusterNetworkPolicy.

**Execution: blocked; every declared subtest: not_run.**

Missing: api.cluster-network-policy, automatic-reconciliation, cnp.action.accept, cnp.action.deny, cnp.action.pass, cnp.ordered-rules, cnp.priority, cnp.protocol.sctp, cnp.tier.admin, peer.namespace-selector.

Partial/unverified: direction.ingress, protocol.sctp.

- **not_run** [Should support an 'allow-ingress' policy for SCTP protocol; ensure rule ordering is respected](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-ingress-sctp-rules.go#L41)
- **not_run** [Should support an 'allow-ingress' policy for SCTP protocol at the specified port](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-ingress-sctp-rules.go#L54)
- **not_run** [Should support an 'deny-ingress' policy for SCTP protocol; ensure rule ordering is respected](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-ingress-sctp-rules.go#L68)
- **not_run** [Should support a 'deny-ingress' policy for SCTP protocol at the specified port](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-ingress-sctp-rules.go#L89)
- **not_run** [Should support an 'pass-ingress' policy for SCTP protocol; ensure rule ordering is respected](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-ingress-sctp-rules.go#L103)
- **not_run** [Should support a 'pass-ingress' policy for SCTP protocol at the specified port](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-ingress-sctp-rules.go#L124)

### CNPAdminTierIngressTCP

Tests support for ingress traffic (TCP protocol) using cluster network policy API based on a server and client model

[Source](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-ingress-tcp-rules.go#L39); standard channel; features: ClusterNetworkPolicy.

**Execution: blocked; every declared subtest: not_run.**

Missing: api.cluster-network-policy, automatic-reconciliation, cnp.action.accept, cnp.action.deny, cnp.action.pass, cnp.ordered-rules, cnp.priority, cnp.tier.admin, peer.namespace-selector.

Partial/unverified: direction.ingress, protocol.tcp.

- **not_run** [Should support an 'allow-ingress' policy for TCP protocol; ensure rule ordering is respected](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-ingress-tcp-rules.go#L41)
- **not_run** [Should support an 'allow-ingress' policy for TCP protocol at the specified port](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-ingress-tcp-rules.go#L54)
- **not_run** [Should not affect egress traffic when only ingress rules are specified](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-ingress-tcp-rules.go#L68)
- **not_run** [Should support an 'deny-ingress' policy for TCP protocol; ensure rule ordering is respected](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-ingress-tcp-rules.go#L89)
- **not_run** [Should support a 'deny-ingress' policy for TCP protocol at the specified port](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-ingress-tcp-rules.go#L110)
- **not_run** [Should support an 'pass-ingress' policy for TCP protocol; ensure rule ordering is respected](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-ingress-tcp-rules.go#L124)
- **not_run** [Should support a 'pass-ingress' policy for TCP protocol at the specified port](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-ingress-tcp-rules.go#L145)

### CNPAdminTierIngressUDP

Tests support for ingress traffic (UDP protocol) using cluster network policy API based on a server and client model

[Source](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-ingress-udp-rules.go#L40); standard channel; features: ClusterNetworkPolicy.

**Execution: blocked; every declared subtest: not_run.**

Missing: api.cluster-network-policy, automatic-reconciliation, cnp.action.accept, cnp.action.deny, cnp.action.pass, cnp.ordered-rules, cnp.priority, cnp.tier.admin, peer.namespace-selector.

Partial/unverified: direction.ingress, protocol.udp.

- **not_run** [Should support an 'allow-ingress' policy for UDP protocol; ensure rule ordering is respected](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-ingress-udp-rules.go#L42)
- **not_run** [Should support an 'allow-ingress' policy for UDP protocol at the specified port](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-ingress-udp-rules.go#L55)
- **not_run** [Should support an 'deny-ingress' policy for UDP protocol; ensure rule ordering is respected](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-ingress-udp-rules.go#L69)
- **not_run** [Should support a 'deny-ingress' policy for UDP protocol at the specified port](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-ingress-udp-rules.go#L90)
- **not_run** [Should support an 'pass-ingress' policy for UDP protocol; ensure rule ordering is respected](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-ingress-udp-rules.go#L104)
- **not_run** [Should support a 'pass-ingress' policy for UDP protocol at the specified port](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-ingress-udp-rules.go#L125)

### CNPAdminTierIntegration

Tests integration support for gress traffic between admin CNP, NP and baseline CNP using PASS action based on a server and client model

[Source](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-integration.go#L45); standard channel; features: ClusterNetworkPolicy.

**Execution: blocked; every declared subtest: not_run.**

Missing: api.cluster-network-policy, automatic-reconciliation, cnp.action.deny, cnp.network-policy-interaction, cnp.ordered-rules, cnp.priority, cnp.tier.admin, cnp.tier.baseline, direction.egress, peer.namespace-selector, peer.pod-selector.

Partial/unverified: api.network-policy, direction.ingress.

- **not_run** [Should Deny traffic from slytherin to gryffindor respecting admin CNP](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-integration.go#L47)
- **not_run** [Should Deny traffic to slytherin from gryffindor respecting admin CNP](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-integration.go#L61)
- **not_run** [Should support a 'pass-ingress' policy for admin CNP and respect the match for network policy](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-integration.go#L75)
- **not_run** [Should support a 'pass-egress' policy for admin CNP and respect the match for network policy](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-integration.go#L95)
- **not_run** [Should support a 'pass-ingress' policy for admin CNP and respect the match for baseline cluster network policy](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-integration.go#L115)
- **not_run** [Should support a 'pass-egress' policy for admin CNP and respect the match for baseline cluster network policy](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-integration.go#L140)

### CNPAdminTierPodSelector

Tests support for pod selectors in the subject and peers of ClusterNetworkPolicy on Admin Tier, used alone and combined with namespace selectors, with Accept and Deny rules, a port-restricted rule, and pod label changes

[Source](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-pod-selector-rules.go#L42); standard channel; features: ClusterNetworkPolicy.

**Execution: blocked; every declared subtest: not_run.**

Missing: api.cluster-network-policy, automatic-reconciliation, cnp.action.accept, cnp.action.deny, cnp.ordered-rules, cnp.priority, cnp.tier.admin, direction.egress, peer.namespace-selector, peer.pod-selector.

Partial/unverified: direction.ingress, protocol.tcp.

- **not_run** [Should support pod selectors in egress peers](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-pod-selector-rules.go#L44)
- **not_run** [Should support pod selectors in ingress peers](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-pod-selector-rules.go#L66)
- **not_run** [Should support pod selectors in the subject](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-pod-selector-rules.go#L102)

### CNPAdminTierPortRange

Tests support for combined ingress and egress port range rules across protocols in ClusterNetworkPolicy on Admin Tier

[Source](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-port-range-rules.go#L39); standard channel; features: ClusterNetworkPolicy.

**Execution: blocked; every declared subtest: not_run.**

Missing: api.cluster-network-policy, automatic-reconciliation, cnp.action.accept, cnp.action.deny, cnp.ordered-rules, cnp.priority, cnp.protocol.sctp, cnp.tier.admin, direction.egress, peer.namespace-selector.

Partial/unverified: direction.ingress, port.range, protocol.sctp, protocol.tcp, protocol.udp.

- **not_run** [Should support egress port range rules across different protocols](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-port-range-rules.go#L41)
- **not_run** [Should support ingress port range rules across different protocols](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-port-range-rules.go#L81)

### CNPAdminTierPriorityField

Tests support for cluster network policy API's .spec.priority field based on a server and client model

[Source](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-priority.go#L39); standard channel; features: ClusterNetworkPolicy.

**Execution: blocked; every declared subtest: not_run.**

Missing: api.cluster-network-policy, automatic-reconciliation, cnp.action.accept, cnp.action.deny, cnp.action.pass, cnp.ordered-rules, cnp.priority, cnp.tier.admin, cnp.tier.baseline, direction.egress, peer.namespace-selector, peer.pod-selector.

Partial/unverified: direction.ingress.

- **not_run** [Should Deny traffic from slytherin to gryffindor respecting admin CNP](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-priority.go#L41)
- **not_run** [Should Deny traffic to slytherin from gryffindor respecting admin CNP](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-priority.go#L55)
- **not_run** [Should respect admin CNP priority field; thus passing both ingress and egress traffic over to baseline CNP](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-priority.go#L69)

### CNPAdminTierSamePriority

Tests that ClusterNetworkPolicies in the Admin tier with the same priority are all applied, both when they share a subject with disjoint rules and when they reference the same peer from different subjects, in both ingress and egress directions

[Source](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-same-priority.go#L39); standard channel; features: ClusterNetworkPolicy.

**Execution: blocked; every declared subtest: not_run.**

Missing: api.cluster-network-policy, automatic-reconciliation, cnp.action.deny, cnp.ordered-rules, cnp.priority, cnp.tier.admin, direction.egress, peer.namespace-selector.

Partial/unverified: direction.ingress, protocol.tcp.

- **not_run** [Should deny traffic in both directions for each same-priority policy](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-same-priority.go#L57)
- **not_run** [Should not apply one same-priority policy's rules to another policy's subject](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-same-priority.go#L78)
- **not_run** [Should not affect traffic matching no same-priority policy](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/admin-network-policy-standard-same-priority.go#L97)

### CNPBaselineTierEgressInlineCIDRPeers

Tests support for egress traffic to CIDR peers using baseline cluster network policy API based on a server and client model

[Source](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-egress-inline-cidr-rules.go#L42); standard channel; features: ClusterNetworkPolicy.

**Execution: blocked; every declared subtest: not_run.**

Missing: api.cluster-network-policy, automatic-reconciliation, cnp.action.accept, cnp.action.deny, cnp.ordered-rules, cnp.priority, cnp.tier.baseline, direction.egress, peer.namespace-selector, peer.pod-selector.

Partial/unverified: peer.cidr.

- **not_run** [Should support a 'deny-egress' rule policy for egress-cidr-peer](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-egress-inline-cidr-rules.go#L43)
- **not_run** [Should support an 'allow-egress' rule policy for egress-cidr-peer](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-egress-inline-cidr-rules.go#L111)

### CNPBaselineTierEgressNamedPort

Tests support for egress traffic on a named port using baseline cluster network policy API based on a server and client model

[Source](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-experimental-egress-rules.go#L42); experimental channel; features: ClusterNetworkPolicy, ClusterNetworkPolicyNamedPorts.

**Execution: blocked; every declared subtest: not_run.**

Missing: api.cluster-network-policy, automatic-reconciliation, cnp.action.accept, cnp.action.deny, cnp.ordered-rules, cnp.priority, cnp.tier.baseline, direction.egress, peer.namespace-selector, port.named.

Partial/unverified: protocol.udp.

- **not_run** [Should support an 'allow-egress' policy for named port](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-experimental-egress-rules.go#L44)

### CNPBaselineTierEgressNodePeers

Tests support for egress traffic to node peers using  baseline cluster network policy API based on a server and client model

[Source](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-experimental-egress-rules.go#L81); experimental channel; features: ClusterNetworkPolicy, ClusterNetworkPolicyEgressNodePeers.

**Execution: blocked; every declared subtest: not_run.**

Missing: api.cluster-network-policy, automatic-reconciliation, cnp.action.accept, cnp.action.deny, cnp.ordered-rules, cnp.priority, cnp.tier.baseline, direction.egress, peer.namespace-selector, peer.node-selector.

Partial/unverified: peer.cidr, port.range, protocol.tcp.

- **not_run** [Should support an 'allow-egress' rule policy for egress-node-peer](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-experimental-egress-rules.go#L84)
- **not_run** [Should support a 'deny-egress' rule policy for egress-node-peer](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-experimental-egress-rules.go#L94)

### CNPBaselineTierEgressSCTP

Tests support for egress traffic (SCTP protocol) using baseline cluster network policy API based on a server and client model

[Source](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-egress-sctp-rules.go#L39); standard channel; features: ClusterNetworkPolicy.

**Execution: blocked; every declared subtest: not_run.**

Missing: api.cluster-network-policy, automatic-reconciliation, cnp.action.accept, cnp.action.deny, cnp.ordered-rules, cnp.priority, cnp.protocol.sctp, cnp.tier.baseline, direction.egress, peer.namespace-selector.

Partial/unverified: protocol.sctp.

- **not_run** [Should support an 'allow-egress' policy for SCTP protocol; ensure rule ordering is respected](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-egress-sctp-rules.go#L41)
- **not_run** [Should support an 'allow-egress' policy for SCTP protocol at the specified port](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-egress-sctp-rules.go#L55)
- **not_run** [Should support an 'deny-egress' policy for SCTP protocol; ensure rule ordering is respected](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-egress-sctp-rules.go#L69)
- **not_run** [Should support a 'deny-egress' policy for SCTP protocol at the specified port](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-egress-sctp-rules.go#L90)

### CNPBaselineTierEgressTCP

Tests support for egress traffic (TCP protocol) using baseline cluster network policy API based on a server and client model

[Source](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-egress-tcp-rules.go#L39); standard channel; features: ClusterNetworkPolicy.

**Execution: blocked; every declared subtest: not_run.**

Missing: api.cluster-network-policy, automatic-reconciliation, cnp.action.accept, cnp.action.deny, cnp.ordered-rules, cnp.priority, cnp.tier.baseline, direction.egress, peer.namespace-selector.

Partial/unverified: protocol.tcp.

- **not_run** [Should support an 'allow-egress' policy for TCP protocol; ensure rule ordering is respected](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-egress-tcp-rules.go#L41)
- **not_run** [Should support an 'allow-egress' policy for TCP protocol at the specified port](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-egress-tcp-rules.go#L54)
- **not_run** [Should not affect ingress traffic when only egress rules are specified](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-egress-tcp-rules.go#L68)
- **not_run** [Should support an 'deny-egress' policy for TCP protocol; ensure rule ordering is respected](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-egress-tcp-rules.go#L89)
- **not_run** [Should support a 'deny-egress' policy for TCP protocol at the specified port](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-egress-tcp-rules.go#L110)

### CNPBaselineTierEgressUDP

Tests support for egress traffic (UDP protocol) using baseline cluster network policy API based on a server and client model

[Source](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-egress-udp-rules.go#L39); standard channel; features: ClusterNetworkPolicy.

**Execution: blocked; every declared subtest: not_run.**

Missing: api.cluster-network-policy, automatic-reconciliation, cnp.action.accept, cnp.action.deny, cnp.ordered-rules, cnp.priority, cnp.tier.baseline, direction.egress, peer.namespace-selector.

Partial/unverified: protocol.udp.

- **not_run** [Should support an 'allow-egress' policy for UDP protocol; ensure rule ordering is respected](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-egress-udp-rules.go#L41)
- **not_run** [Should support an 'allow-egress' policy for UDP protocol at the specified port](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-egress-udp-rules.go#L55)
- **not_run** [Should support an 'deny-egress' policy for UDP protocol; ensure rule ordering is respected](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-egress-udp-rules.go#L69)
- **not_run** [Should support a 'deny-egress' policy for UDP protocol at the specified port](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-egress-udp-rules.go#L90)

### CNPBaselineTierGress

Tests support for combined ingress and egress traffic rules in the baseline cluster network policy API based on a server and client model

[Source](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-gress-rules.go#L39); standard channel; features: ClusterNetworkPolicy.

**Execution: blocked; every declared subtest: not_run.**

Missing: api.cluster-network-policy, automatic-reconciliation, cnp.action.accept, cnp.action.deny, cnp.ordered-rules, cnp.priority, cnp.protocol.sctp, cnp.tier.baseline, direction.egress, peer.namespace-selector.

Partial/unverified: direction.ingress, protocol.sctp, protocol.tcp, protocol.udp.

- **not_run** [Should support an 'allow-gress' policy across different protocols](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-gress-rules.go#L41)
- **not_run** [Should support an 'allow-gress' policy across different protocols at the specified ports](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-gress-rules.go#L71)
- **not_run** [Should support an 'deny-gress' policy across different protocols](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-gress-rules.go#L131)
- **not_run** [Should support a 'deny-gress' policy across different protocols at the specified ports](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-gress-rules.go#L171)

### CNPBaselineTierIngressNamedPort

Tests support for ingress traffic on a named port using baseline cluster network policy API based on a server and client model

[Source](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-experimental-ingress-rules.go#L41); experimental channel; features: ClusterNetworkPolicy, ClusterNetworkPolicyNamedPorts.

**Execution: blocked; every declared subtest: not_run.**

Missing: api.cluster-network-policy, automatic-reconciliation, cnp.action.accept, cnp.action.deny, cnp.ordered-rules, cnp.priority, cnp.tier.baseline, peer.namespace-selector, port.named.

Partial/unverified: direction.ingress, protocol.tcp.

- **not_run** [Should support an 'allow-ingress' policy for named port](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-experimental-ingress-rules.go#L43)

### CNPBaselineTierIngressSCTP

Tests support for ingress traffic (SCTP protocol) using baseline cluster network policy API based on a server and client model

[Source](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-ingress-sctp-rules.go#L39); standard channel; features: ClusterNetworkPolicy.

**Execution: blocked; every declared subtest: not_run.**

Missing: api.cluster-network-policy, automatic-reconciliation, cnp.action.accept, cnp.action.deny, cnp.ordered-rules, cnp.priority, cnp.protocol.sctp, cnp.tier.baseline, peer.namespace-selector.

Partial/unverified: direction.ingress, protocol.sctp.

- **not_run** [Should support an 'allow-ingress' policy for SCTP protocol; ensure rule ordering is respected](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-ingress-sctp-rules.go#L41)
- **not_run** [Should support an 'allow-ingress' policy for SCTP protocol at the specified port](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-ingress-sctp-rules.go#L54)
- **not_run** [Should support an 'deny-ingress' policy for SCTP protocol; ensure rule ordering is respected](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-ingress-sctp-rules.go#L68)
- **not_run** [Should support a 'deny-ingress' policy for SCTP protocol at the specified port](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-ingress-sctp-rules.go#L89)

### CNPBaselineTierIngressTCP

Tests support for ingress traffic (TCP protocol) using baseline cluster network policy API based on a server and client model

[Source](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-ingress-tcp-rules.go#L39); standard channel; features: ClusterNetworkPolicy.

**Execution: blocked; every declared subtest: not_run.**

Missing: api.cluster-network-policy, automatic-reconciliation, cnp.action.accept, cnp.action.deny, cnp.ordered-rules, cnp.priority, cnp.tier.baseline, peer.namespace-selector.

Partial/unverified: direction.ingress, protocol.tcp.

- **not_run** [Should support an 'allow-ingress' policy for TCP protocol; ensure rule ordering is respected](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-ingress-tcp-rules.go#L41)
- **not_run** [Should support an 'allow-ingress' policy for TCP protocol at the specified port](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-ingress-tcp-rules.go#L54)
- **not_run** [Should not affect egress traffic when only ingress rules are specified](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-ingress-tcp-rules.go#L68)
- **not_run** [Should support an 'deny-ingress' policy for TCP protocol; ensure rule ordering is respected](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-ingress-tcp-rules.go#L89)
- **not_run** [Should support a 'deny-ingress' policy for TCP protocol at the specified port](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-ingress-tcp-rules.go#L110)

### CNPBaselineTierIngressUDP

Tests support for ingress traffic (UDP protocol) using baseline cluster network policy API based on a server and client model

[Source](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-ingress-udp-rules.go#L39); standard channel; features: ClusterNetworkPolicy.

**Execution: blocked; every declared subtest: not_run.**

Missing: api.cluster-network-policy, automatic-reconciliation, cnp.action.accept, cnp.action.deny, cnp.ordered-rules, cnp.priority, cnp.tier.baseline, peer.namespace-selector.

Partial/unverified: direction.ingress, protocol.udp.

- **not_run** [Should support an 'allow-ingress' policy for UDP protocol; ensure rule ordering is respected](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-ingress-udp-rules.go#L41)
- **not_run** [Should support an 'allow-ingress' policy for UDP protocol at the specified port](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-ingress-udp-rules.go#L54)
- **not_run** [Should support an 'deny-ingress' policy for UDP protocol; ensure rule ordering is respected](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-ingress-udp-rules.go#L68)
- **not_run** [Should support a 'deny-ingress' policy for UDP protocol at the specified port](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-ingress-udp-rules.go#L89)

### CNPBaselineTierPodSelector

Tests support for pod selectors in the subject and peers of ClusterNetworkPolicy on Baseline Tier, used alone and combined with namespace selectors, with Accept and Deny rules, a port-restricted rule, and pod label changes

[Source](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-pod-selector-rules.go#L39); standard channel; features: ClusterNetworkPolicy.

**Execution: blocked; every declared subtest: not_run.**

Missing: api.cluster-network-policy, automatic-reconciliation, cnp.action.accept, cnp.action.deny, cnp.ordered-rules, cnp.priority, cnp.tier.baseline, direction.egress, peer.namespace-selector, peer.pod-selector.

Partial/unverified: direction.ingress, protocol.tcp.

- **not_run** [Should support pod selectors in egress peers](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-pod-selector-rules.go#L41)
- **not_run** [Should support pod selectors in ingress peers](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-pod-selector-rules.go#L63)
- **not_run** [Should support pod selectors in the subject](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-pod-selector-rules.go#L99)

### CNPBaselineTierPortRange

Tests support for combined ingress and egress port range rules across protocols in ClusterNetworkPolicy on Baseline Tier

[Source](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-port-range-rules.go#L39); standard channel; features: ClusterNetworkPolicy.

**Execution: blocked; every declared subtest: not_run.**

Missing: api.cluster-network-policy, automatic-reconciliation, cnp.action.accept, cnp.action.deny, cnp.ordered-rules, cnp.priority, cnp.protocol.sctp, cnp.tier.baseline, direction.egress, peer.namespace-selector.

Partial/unverified: direction.ingress, port.range, protocol.sctp, protocol.tcp, protocol.udp.

- **not_run** [Should support egress port range rules across different protocols](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-port-range-rules.go#L41)
- **not_run** [Should support ingress port range rules across different protocols](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-port-range-rules.go#L81)

### CNPBaselineTierSamePriority

Tests that ClusterNetworkPolicies in the Baseline tier with the same priority are all applied, both when they share a subject with disjoint rules and when they reference the same peer from different subjects, in both ingress and egress directions

[Source](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-same-priority.go#L39); standard channel; features: ClusterNetworkPolicy.

**Execution: blocked; every declared subtest: not_run.**

Missing: api.cluster-network-policy, automatic-reconciliation, cnp.action.deny, cnp.ordered-rules, cnp.priority, cnp.tier.baseline, direction.egress, peer.namespace-selector.

Partial/unverified: direction.ingress, protocol.tcp.

- **not_run** [Should deny traffic in both directions for each same-priority policy](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-same-priority.go#L58)
- **not_run** [Should not apply one same-priority policy's rules to another policy's subject](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-same-priority.go#L79)
- **not_run** [Should not affect traffic matching no same-priority policy](https://github.com/kubernetes-sigs/network-policy-api/blob/7d2fd5c7173fa191f4f36082e6b394b010ee0b28/conformance/tests/baseline-admin-network-policy-standard-same-priority.go#L98)

## Route to a defensible compliance claim

Extending the legacy manual API would require policy selection, namespace/pod peers, additive union, egress, stateful replies, lifecycle reconciliation and startup isolation. These legacy gaps are **not claims about the current informer-driven agent**. Assess that agent with the separate Kubernetes core NetworkPolicy runner, including policy/pod/namespace updates and same-/cross-node probes, independently of this CNP suite. Named ports, platform/address-family scope, positive controls and provider attribution must be explicit. CNP tiers/actions/priority need separate implementation and evidence if that API is a product goal. Preserve unfiltered live test2json events and reconcile every scenario/subtest; missing or skipped events are not passes. Finite tests alone cannot prove 100% specification compliance.
