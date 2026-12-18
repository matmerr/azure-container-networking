# Network policy conformance workbench

This is an isolated test module, not a policy provider. It imports the real
[`network-policy-api` v0.3.1 suite](https://network-policy-api.sigs.k8s.io/conformance/)
and uses **Azure/go-workflow v0.1.13** for its assessment DAG and parallel,
read-only cluster preflight checks.

**The linked upstream suite tests `policy.networking.k8s.io/v1beta1`
ClusterNetworkPolicy (CNP), not full built-in
`networking.k8s.io/v1.NetworkPolicy` compliance.** The legacy manual TCX API
supports only an ingress subset; the new node agent is evaluated separately
with the core Kubernetes suite below. Neither implementation has a CNP consumer.
Installing a CNP CRD would not provide enforcement. No Cilium CNI, agent,
endpoints, or Cilium CRDs are added here.

## Assessment

Run from this directory:

```bash
go test ./...
go vet ./...
go test -run '^TestAssessment$' -args -update-assessment
```

[`SCENARIOS.md`](SCENARIOS.md) evaluates **all 30 upstream scenarios and 112
named subtest declarations**, including experimental named-port and node-peer
features. [`assessment.json`](assessment.json) contains the same inventory,
compiler probes, and separate core NetworkPolicy/CNP gap matrices.

The inventory uses the actual upstream registry, embedded Go source and
embedded manifest templates. It cross-checks every source test definition
against the registry, fails on dynamic/unrecognised subtest names and unknown
policy kinds, and marks all live scenarios **blocked/not_run** rather than
claiming compiler acceptance is conformance. Declared subtests are not the
number of individual traffic assertions. Requirements extracted from manifests
and feature declarations are a lower bound: runtime policy patches and
assertions may add requirements. Source links are pinned to revision
`7d2fd5c7173fa191f4f36082e6b394b010ee0b28`.

The DAG runs inventory and real `networkpolicy.Compile` probes independently,
then assesses every scenario after both succeed. Skips, cancellation, panics,
unknown requirements and failed prerequisites cannot produce a successful
assessment. Ordinary tests verify that checked-in reports match current output.
After changing upstream or provider capabilities, review the matrix and
regenerate the reports.

Upstream requires **Go 1.26.6** and Kubernetes Go libraries **v0.36.4**. Keeping
them here avoids upgrading the provider's Go 1.24 / Kubernetes v0.34 module.
Go's automatic toolchain selection downloads the newer compiler if needed.
The local `replace` imports the provider's actual compiler; this module tests
it against the upstream-selected Kubernetes dependency versions. The root
module's `go test ./...` does **not** enter this nested module: run both.

## Read-only cluster preflight

```bash
go test -tags live -count=1 -v -run '^TestPreflight$' -args \
  -conformance-kubeconfig ../../.kind/npm-v3-demo.kubeconfig
```

This reports independent blockers before creating workloads: at least two
ready schedulable Linux nodes, established experimental-channel CNP v0.3.1 CRD
serving v1beta1, authorization, and resource-name collisions. The existing
single-node kindnet demo has no CNP CRD and is expected to **fail preflight**.
The harness does not install CRDs, a reference provider, or networking.

Authorization reviews create no workload resources. Preflight is not a
complete cluster suitability check: image access, admission restrictions,
SCTP kernel support and working baseline connectivity remain operator
prerequisites. A successful preflight says nothing about provider identity or
policy correctness.

## Opt-in live upstream execution

Only run in a **dedicated disposable cluster** after an actual CNP-capable
implementation has been deployed. Do not run this against the current demo
expecting a meaningful compliance pass. Upstream mutates cluster-scoped
policies, creates host-network workloads, and deletes its test namespaces.
Existing test namespaces or cluster policies cause refusal rather than being
overwritten.

```bash
go test -tags live -count=1 -json -timeout 120m \
  -run '^TestUpstreamConformance$' -args \
  -conformance-kubeconfig /absolute/path/to/disposable.kubeconfig \
  -conformance-disposable-cluster \
  -conformance-expected-server https://127.0.0.1:EXPLICIT_PORT \
  -conformance-provider-evidence 'provider revision; deployment; evidence no other enforcer is active' \
  > live-results.jsonl
```

The API server must match the explicitly confirmed URL. Provider evidence is
an operator assertion, **not automatically verified attribution**. In
particular, modern kindnet already enforces NetworkPolicy and would mask
missing core implementation behavior.

All upstream features are enabled, with no exemptions or skipped scenarios.
Short/filtered runs and repeat counts other than one are refused. Always pass
`-count=1`: the in-process count guard cannot itself detect a cached replay.
Subtests mutate shared policies, so individual subtests must not be run
independently. Upstream `Setup` and `Run`
execute on the normal Go testing goroutine, never inside workflow steps.
Resource cleanup is enabled. Start time, cluster namespace UID, effective
timeouts and actual pod/node placement are logged. Regular test pods must
span at least two nodes; that check does not prove that every source/destination
pair is cross-node, so inspect placement alongside actual traffic assertions.

Preserve `go test -json` output and its exit status. A parent PASS alone is not
proof that every expected leaf ran: reconcile events against the inventory,
normalising Go's subtest-name escaping; absent/skipped leaves are not passes.
Automated event reconciliation and official profile certification reports
are **not implemented** here. This harness deliberately does not manufacture
an official conformance report or compliance percentage.

## Policy kinds and migration coverage

[`policy-kinds.json`](policy-kinds.json) assesses the **current node agent**,
separately from the legacy manual API assessment. It inventories four kinds,
28 planned semantic contracts and the actual CNP registry's 30 scenarios/112
literal subtests. Static execution is always `not_run`, even for supported
built-in NetworkPolicy; actual traffic evidence comes from live reports.

| Kind | API | Current agent | Coverage scope |
| --- | --- | --- | --- |
| NetworkPolicy | `networking.k8s.io/v1` | Supported | Pinned core suite and additional live contracts below |
| ClusterNetworkPolicy | `policy.networking.k8s.io/v1beta1` | Unsupported | Real upstream registry plus tier/action/precedence contracts; not executed |
| AdminNetworkPolicy | `policy.networking.k8s.io/v1alpha1` | Unsupported, legacy | Historical priority/action/NetworkPolicy interaction contracts; not executed |
| BaselineAdminNetworkPolicy | `policy.networking.k8s.io/v1alpha1` | Unsupported, legacy | Historical baseline/delegation contracts; not executed |

The pinned upstream v0.3.1 API combines the older admin/baseline resources into
**ClusterNetworkPolicy Admin and Baseline tiers**; its `v1alpha2` CNP version is
also served. Current CNP uses `Accept` rather than historical `Allow`, and
`protocols` rather than the older port field. Exact field/source references and
migration notes are in the typed inventory. These are not Cilium APIs.
No Cilium or other policy CRDs are installed by this workbench, and installing
a CRD alone never counts as provider support. The existing opt-in CNP runner
still refuses missing prerequisites or a missing implementation.

Regenerate the deterministic inventories only after reviewing their contracts:

```bash
go test -run '^TestPolicyKinds$' -args -update-policy-kinds
go test -run '^TestGapInventory$' -args -update-gap-inventory
```

## Additional built-in policy gap scenarios

[`gap-scenarios.json`](gap-scenarios.json) defines eight additional scenarios and
56 explicit allow/deny assertions. `RunGaps` uses Azure/go-workflow for verified
cluster prerequisites, fixture creation, execution and always-run cleanup.
It supplements, not replaces or changes, the 50-case upstream core inventory.

| Scenario | Added contract |
| --- | --- |
| Loopback under isolation | Localhost and own PodIP, with an exact previously allowed external flow becoming denied |
| Directional isolation and deletion | TCP/UDP reply exemptions, blocked reverse initiation, final-policy deletion restoring ingress and egress |
| Selected Service backend | Same-/cross-node named target ports, hairpin profile and peer-label revocation/restoration |
| Selector scope and updates | Same-namespace default, empty namespace selector, namespace+pod AND, peer OR, live pod/namespace label changes |
| Port ranges and default TCP | Both inclusive boundaries and adjacent real listeners; API-defaulted TCP distinguished from UDP |
| Policy union and removal | Additive union, independent removal, and reversed insertion order |
| Policy recreation | Same policy name with a different UID and replaced port permissions |
| Named-port pod rollout | New pod UID/port mapping, unchanged Service selector, old numeric port denied |

The fixture has five regular pods on two explicitly selected nodes and two
uniquely named namespaces. Every scored round checks pod UIDs, IPs, labels,
placement and zero restarts. Controls cover the source's actual node direction,
the destination listener and the same target path. Allows need two stable
observations; denies need three. Transient infrastructure/control attempts are
retained as unqualified evidence and never count as policy denial.

Only a remote-command exit with an anchored workload timeout is normally a
denial. The source-egress UDP-defaulting assertion additionally accepts the
specific local UDP-write `EPERM` form, but only with exact source/destination
identity/address matching and an explicitly allowed same-source UDP canary
bracketing each probe. Other `UNKNOWN`, DNS, refused-connection and transport
errors cannot become denial passes. Missing assertions, wrong expected verdicts,
duplicate rounds, absent controls, identity drift and cleanup failures fail
verification.

The namespace UID and run-ID label guard mutations and cleanup. Deletion uses
UID preconditions, starts for both namespaces before waiting, and retains a
detached deadline after cancellation. No provider, CNI or CRD configuration is
modified. Pod-rollout coverage begins after the new pod is Ready; first-packet
startup isolation is a separate kernel/platform qualification.

Run on an explicitly confirmed disposable **v1.34.0** cluster with enough free
pod slots (three fixture pods plus headroom on one node, two plus headroom on
the other). From this directory:

```bash
go test -tags live -count=1 -timeout 30m -v -run '^TestNetworkPolicyGaps$' -args \
  -conformance-kubeconfig /absolute/disposable.kubeconfig \
  -conformance-disposable-cluster \
  -conformance-expected-server https://127.0.0.1:EXPLICIT_PORT \
  -gap-expected-cluster-uid EXPLICIT_KUBE_SYSTEM_UID \
  -conformance-provider-evidence 'provider revision and evidence excluding other enforcers' \
  -gap-ip-family ipv4 \
  -gap-report-dir /absolute/fresh-gap-report-directory
```

Use `-gap-ip-family ipv6` for the separate IPv6 run. The report preserves
per-category outcomes: core semantics/lifecycle and implementation-dependent
NAT profiles are distinguishable, not one universal compliance percentage.
`evidence.json`, `cases.json` and `fixtures.json` retain traffic observations,
controls, applied API-defaulted policies, pod incarnations and artifact hashes.
SCTP remains covered by the pinned core/kernel suites, not these additional
TCP/UDP contracts. Existing-connection policy changes, hostNetwork, ICMP/ARP,
raw paths, simultaneous dual-stack and vendor CRDs need separate explicit
profiles; unexecuted coverage is not a pass.

### Observed extended results

| Backend and platform | Additional cases | Explicit assertions | Result |
| --- | --- | --- | --- |
| Reviewed eBPF, two-node IPv4 kindnet | 8/8 | 56/56 | All selected profiles passed |
| Same eBPF, two-node IPv6 kindnet | 8/8 | 56/56 | All selected profiles passed |
| iptables/ipset, two-node IPv4 kindnet | 8/8 | 56/56 | All selected profiles passed |

Evidence is in `../../.kind/reports/gaps-ipv4-final`,
`gaps-ipv6-final` and `gaps-iptables-final`; each directory preserves its own
`evidence.json`, `cases.json` and `fixtures.json`. The combined
`../../.kind/reports/extended-coverage-summary.json` verifies the three runs and
artifact hashes. All temporary namespaces were removed, providers remained
healthy, and enforcement code and CNI configuration were unchanged.

The eBPF runs counted three qualified administrative UDP rejections each.
The iptables run used timeout denials; four transient cross-node control
timeouts during publication were preserved as **unqualified**, not credited as
policy denial. The first runs that rejected the previously unrecognized UDP
socket error remain failed reports; only the fully controlled reruns above
are successful evidence.

These results add regression and platform coverage, not an official 58-case
certification. Unsupported CNP/legacy-kind contracts remain `not_run`.
Remaining explicit gaps include simultaneous dual-stack, expanded SCTP
lifecycle matrices, deterministic live IP reuse, pre-Ready startup isolation,
large-cluster publication/resource exhaustion, and other CNI/NAT paths.

## Independent core NetworkPolicy e2e

`RunCore` uses **Azure/go-workflow** to verify the binary and cluster independently
before executing the Kubernetes **v1.34.0** Linux/amd64 e2e release binary.
The inventory contains **50 Netpol cases**: 42 general cases, 3 UDP, 3 SCTP and
2 API-operation cases. `full` selects all 50; `smoke` selects only the 3 protocol
default-deny ingress cases and is explicitly not full conformance evidence.

Obtain `kubernetes-test-linux-amd64.tar.gz` from the official v1.34.0 release.
Its SHA256 is
`5bbe0ca00c8f09e9bfc2616fd90aa276d4d6840a17a7c14d07cdbd6906cbc58f`.
The extracted `kubernetes/test/bin/e2e.test` SHA256 must be
`682a9f7703226ab1697f8648aae4b009a2e99e5f44a3ff7d94afa7cea07a7310`.
The runner copies it into the fresh private report directory, verifies that
copy before any execution, and inventories the actual pinned binary.
No CRD or Cilium component is required for these built-in policy tests.

Use an explicitly selected disposable cluster with server version v1.34.0.
Independently inspect its API server URL and `kube-system` namespace UID:

```bash
kubectl --kubeconfig /absolute/disposable.kubeconfig config view --minify
kubectl --kubeconfig /absolute/disposable.kubeconfig get ns kube-system \
  -o jsonpath='{.metadata.uid}{"\n"}'
```

Run from this directory, substituting the inspected values and a **nonexistent**
absolute report directory:

```bash
go test -tags live -count=1 -timeout 65m -v -run '^TestCoreNetworkPolicy$' -args \
  -conformance-kubeconfig /absolute/disposable.kubeconfig \
  -conformance-disposable-cluster \
  -conformance-expected-server https://127.0.0.1:EXPLICIT_PORT \
  -core-expected-cluster-uid EXPLICIT_UID \
  -conformance-provider-evidence 'provider image/revision; old kindnet; baseline excludes other enforcers' \
  -core-e2e-binary /absolute/kubernetes/test/bin/e2e.test \
  -core-report-dir /absolute/fresh-report-directory \
  -core-mode full
```

Full mode requires two ready schedulable Linux nodes unless
`-core-allow-single-node` explicitly downgrades the scope. NoSchedule/NoExecute
nodes do not count. A pod observer records assigned test pods, retaining deleted
pods in the evidence. Full two-node runs additionally require observed placement
on two nodes at each passing traffic case's `It`-body completion, before teardown.
Only observed `Running` intervals qualify; merely assigned Pending/Failed pods
do not establish coverage. This is
not just a suite-wide node union. The observer and collision preflight cover
all three pinned framework prefixes: `netpol-`, `udp-network-policy-` and
`sctp-network-policy-`. Assignment/deletion lifetimes also support reused pods.
This does not prove that every source/destination pair crossed nodes; informer
delivery latency also bounds the observation.
Provider attribution remains an operator assertion. Run negative
controls without the provider in a separate disposable cluster to detect a
second policy enforcer.

The test-only kind fixtures
[`kind-conformance.yaml`](../../examples/kind/kind-conformance.yaml) and
[`kind-conformance-ipv6.yaml`](../../examples/kind/kind-conformance-ipv6.yaml)
bound pod capacity to 15 on the control plane and 9 on the worker. After system
pods and the agent, neither node can hold the suite's nine-pod traffic model,
so successful cases necessarily exercise both nodes. Inspect actual baseline
pod counts and preserve headroom if you add other components. This constrains
test topology, not policy semantics; the upstream test objects remain unchanged.
These small limits are not production sizing recommendations.

The runner preserves `console.log`, raw `ginkgo.json`, `junit.xml`, the exact
binary, and `evidence.json`, including artifact hashes, process errors, selected
inventory and per-case outcomes. A nonzero process exit or any unmet workflow
prerequisite fails the run. The report verifier rejects dry-run false passes,
programmatic focus, extra filters, retries, missing/skipped/failed leaves and
unexpected executed Netpol cases. The Go test must have at least a 60-minute
timeout; child cancellation signals cleanup before forced termination and
Linux parent-death signaling prevents an orphaned test process.

The child inherits only basic execution/locale/certificate environment variables,
not ambient Kubernetes/Ginkgo settings or proxy configuration. Use local kind
credentials for this workbench; environment-dependent external authentication
plugins may need a separate explicit configuration.

## Observed core results

The **reviewed post-DNAT eBPF provider passed 50/50 cases on two-node IPv4
and 50/50 on two-node IPv6**, once each with **zero skipped leaves**.
Both runs used the exact same frozen object:
`1c05f7565f7ce7ccc40ce6943625204f7e7e7d091fbd7a9dca699b8eaf9cdda0`.
Each strict report includes 432 pod records and two observed **Running** nodes
for all 48 traffic cases; the remaining two cases exercise API operations.

Local final evidence:

- `../../.kind/reports/ebpf-reviewed-ipv4-full/evidence.json`
- `../../.kind/reports/ebpf-reviewed-ipv6-full/evidence.json`
- `../../.kind/perf/ebpf-reviewed/provider-attestation.json`

The combined audit verifies raw artifact hashes, independently recomputes
Running-node placement and checks unchanged per-node agent UIDs, container/image
identities, zero restarts, pinned IDs/tags/inodes/runtime, healthy undegraded
status and unchanged CNI hashes. No CRDs were installed. Provider attribution
remains an operator assertion backed by captured state, not independent
certification. Source/binary/object and worktree-manifest hashes identify the
untracked provider; the base commit does not contain these changes.

The full rubber-duck loop closed after fixes for localhost, transient cgroup
loss/reuse, direction-local rule-limit degradation, reply revalidation under
churn and refusal of incompatible pinned upgrades. Focused live regressions
and private-namespace kernel tests supplement, rather than replace, the core
suite. Both fresh clusters' providerless controls failed all three protocol
default-deny cases as expected.

The **iptables/ipset provider passed all 50 cases**, once each with no skipped
leaves, on the two-node IPv4 kindnet cluster. The final strict run verified the
process result, inventory, workflow prerequisites and placement: 432 pod records,
with both nodes observed at body completion for all 48 traffic cases. The other
two cases exercise API operations. Local evidence is
`../../.kind/reports/iptables-full-verified/evidence.json`.
Providerless negative controls failed all three protocol default-deny cases.

The historical single-node IPv4 **cgroup-only eBPF provider passed 43/50** with seven
Service VIP/pre-DNAT egress and named-port-related failures, and no skipped
cases. Those results are history, not the reviewed artifact's qualification.

The first fallback run also passed all 50 network cases, but its strict workflow
correctly failed because the observer omitted UDP/SCTP framework namespaces.
That report remains unsuccessful; the prefix fix has regressions and the clean
full rerun above. Earlier eBPF runs with incomplete topology evidence also remain
unsuccessful reports. Finite inventories and these separate IPv4/IPv6 topologies
still cannot establish universal or simultaneous dual-stack compliance.
