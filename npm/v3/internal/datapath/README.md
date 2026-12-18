# Shared post-DNAT eBPF backend

`datapath.Open(Options)` implements `dataplane.Backend` using Cilium's eBPF
library. Policy compilation remains independent of attachment technology.
There are no CNI hooks, interface-name assumptions, per-pod programs or CRDs.

## Required platform contract

* Linux **6.15+**, cgroup v2, CONFIG_CGROUP_BPF/SOCK_CGROUP_DATA, netfilter BPF
  links, kernel BTF/CO-RE, skb dynptr kfuncs, `bpf_loop`, bpffs and BPF/network
  privileges. Loading and attachment errors are explicit, not degraded modes.
* Run in the **node host network namespace**, with absolute, dedicated
  `PinPath` and `CgroupRoot`. Workloads must be strict descendants of the root,
  with file-handle-derived cgroup IDs matching their discovered paths.
* `PodCIDRs` contains **local-node** pod ranges, not cluster-wide ranges.
  Supply 1–64 canonical, non-default, unmapped prefixes. Every published local
  endpoint address must fall inside them; other node ranges must not overlap.
  CNIs without node PodCIDRs require explicit platform configuration.
* `HostNetfilterPath` must explicitly assert that managed traffic traverses
  host **INPUT/FORWARD**, without bypass, and that platform source validation
  prevents workload source-IP impersonation. This is an operator assertion,
  **not** automatic proof of the network path or source validation.
* `ServiceProxyMode` must be `ServiceProxyIPTables` (`iptables`) or
  `ServiceProxyNFTables` (`nftables`). Service DNAT must happen in host
  **PREROUTING**. IPVS (LOCAL_IN interception), bypass/offloaded forwarding,
  arbitrary later NAT and unknown proxy modes are unsupported. Socket-LB
  rewrites already present as backend tuples must preserve the same path.
* `HostAddresses` must contain actual own-node addresses, not Service VIPs
  (including VIPs placed on IPVS interfaces). Known regular-pod identities
  always override supplied host exceptions.

These are explicit safety prerequisites, not claims about a particular CNI.
Bridged same-node paths require their IPv4/IPv6 host netfilter traversal to be
enabled. Incorrect assertions can bypass unknown-peer policy; the backend
cannot discover or repair arbitrary CNI/bridge/offload configuration.

## Attachment and ordering

Three shared programs implement two independent layers:

1. Inherited cgroup_skb ingress/egress guards deny unknown non-host-network
   socket cgroups immediately, including newly created descendants, except
   namespace-local packets with **both** addresses in IPv4 127/8 or both ::1.
   This loopback exemption precedes binding/publication and preserves localhost
   and port-forwarding during startup or quarantine. Other packets check
   binding incarnation, active generation and the endpoint's own local IP.
   Direct known-pod peers also pass the same policy evaluator as defense in
   depth; these hooks **never record reply state**.
2. One netfilter program attaches to IPv4 and IPv6 INPUT and FORWARD, priority
   **+10**. All four links are verified before cgroup deferral is enabled.
   PREROUTING has completed, while POSTROUTING has not: selector identity,
   numeric target ports and destination named ports therefore see the actual
   selected Service backend, not a VIP. There is no VIP-to-any-backend allow.

NF authorizes source egress and destination ingress for every local endpoint
in the packet. **Both must pass before either reply record is installed.**
Unrecognized addresses inside local ranges default-deny, with actual own-node
addresses excepted when policy state is available. Packets whose two addresses
are outside local ranges pass without consulting policy; global quarantine
does not become a firewall for unrelated transit.

Unknown peers at cgroup hooks (VIPs, external IPs and reverse-NAT VIP sources)
defer only after verified family readiness. Known-pod direct policy remains
enforced. Loss of host traversal is still unsupported; the direct-pod defense
does not make missing netfilter paths functional or safe for unknown peers.
Fragments/options/parser failures remain fail-closed at cgroup guards.

Endpoint resolution uses socket ownership, not the current task. Exact
bindings are tried before up to **128 global ancestor levels**. An ephemeral
cgroup_skb test-run probe calibrates namespace-hidden hierarchy depth and
requires helper/file-handle IDs to agree. Sockets in the host network
namespace bypass cgroup policy, including while quarantined. Host-originated
local OUTPUT traffic is intentionally outside host netfilter policy.
Workloads whose cgroup disappeared or whose path now has a different ID are
omitted from that publication and their stale bindings are pruned. The adapter's
optional `RetryRequired()` requests a convergence retry without node quarantine
or a degraded condition. Permission, filesystem and discovery-validation errors
still fail closed; lifecycle races are not treated as infrastructure failures.
Pod network traffic remains default-denied until status IPs and workload discovery converge, so initial TCP/DNS operations may require client retries while namespace-local loopback remains exempt.

## Maps, atomic publication and reply accounting

Ten hash-of-maps reference frozen generation maps: endpoints, classes, rules,
global addresses, identity-group memberships, group/family LPM prefixes,
identity/name/protocol ports, own-node addresses, endpoint IP ownership and
local-address-to-cgroup ownership. There is no pod-pair allow matrix.
Every inner map is batch-populated and frozen before any outer reference is
installed and before **one active-generation publication**. Racing stale map
reclamation drops rather than allows. At most two generations are staged.
Outer installation and reclamation run concurrently across the fixed ten-map
schema, allowing kernel RCU waits to overlap. All operations are joined and all
errors collected before publication/return; inner FDs stay open until that join.
Fan-out is independent of endpoint count and never exceeds ten operations.
Partial installs remain unpublished and are reclaimed before a subsequent
attempt; any failed installation or reclamation still quarantines the backend.

Frozen generation hashes/tries use NO_PREALLOC and size their capacity to the
encoded rows (minimum one), subject to the hard caps below. Fresh bindings also
use NO_PREALLOC. Preparation is linear in encoded rows, not endpoint pairs.
Rule scans use a bounded `bpf_loop` callback to avoid verifier path expansion.

Reverse tuple keys retain endpoint cgroup and direction; values validate
generation, expiry, own binding token **and the other local endpoint's binding
token**. Each local side has its own record. Rebinding/unbinding either side
invalidates cached authorization. TCP SYN-without-ACK and SCTP INIT must pass
policy rather than reply state. TCP/SCTP have five-minute and UDP thirty-second
**idle** timeouts; accepted cached replies refresh them. Expired entries and
evictions cause drops.

A reply lease from an older generation reconstructs its original forward tuple
and re-evaluates that tuple against **current** policy for both local endpoints,
including address ownership, binding tokens, selectors and destination named
ports. Only successful revalidation migrates its generation and refreshes its
timeout. Unchanged one-way server-push flows therefore survive unrelated
publications, while revoked policy or a default-denied original direction cannot
borrow old authorization. These checks use the same bounded rule evaluator,
not recursion or unconditional retention across policy changes.

All records use post-DNAT/pre-SNAT backend tuples at netfilter. Reverse
translation occurs outside this observation point, so reply lookup stays
coherent without kernel conntrack dependence. A final cgroup ingress may see
the VIP source after reverse NAT; that unknown peer defers to the host hook,
which already checked the backend tuple. This is tuple tracking, **not** TCP
sequence/handshake or full SCTP tracking. ICMP-related conntrack is unsupported.

Apply validation/programming/cleanup errors attempt active=0, returning
quarantine errors as well. Cancellation before mutation preserves the old
revision; once commit starts it completes without reporting late cancellation.
Live local-PodCIDR drift, including removal, is an invalid-state error and
quarantines before workload binding; it is not a non-mutating pin-open refusal.
FailClosed attempts quarantine even for canceled contexts. A successful Apply
is required to recover. Persistent monotonic serials prevent failed/restarted
generations from reusing flow incarnations; overflow fails closed.

## Pins, restart and explicit maintenance

The schema-3 directory pins 17 maps, three programs and six links. A directory
flock excludes concurrent writers. Close releases FDs only: pinned enforcement
survives agent exit. Reopen validates schema, immutable node-netns/path contract,
map ABIs, program tags and exact referenced map IDs, all link identities and
netfilter family/hook/priority. Abandoned staging generations are collected.
Compatible reopen preserves the verified readiness bits and active generation.

Legacy/unknown pin directories are rejected **before any quarantine mutation**.
There is no automatic v2 migration. Root and visible ancestor cgroup attachment
queries also reject unowned programs, preventing a new pin directory from
silently layering over old pre-DNAT cgroup enforcement. This is intentionally
conservative and also rejects unrelated inherited cgroup-skb programs.
Expected bytecode, map-ABI, root/netns or path-contract incompatibility returns
`ErrMaintenanceRequired` without zeroing the previously published generation.
Actual integrity failures (for example missing required links or foreign map
references) still quarantine. A refusal is not successful adoption or an
automatic upgrade: the agent exits with an explicit error and old pinned
enforcement remains until deliberate maintenance.

Netfilter `Link.Update` is unsupported. Changed bytecode, schema, roots,
netns or path contracts require explicit **drained-node maintenance**; do not
delete pins or run another directory while traffic is live. Exclusive ownership
of these attachments and their configured pin directory is a platform contract.
To uninstall on a drained node: stop all writers, remove the six link pins
(`pod_egress`, `pod_ingress`, `ipv4_input`, `ipv4_forward`, `ipv6_input`,
`ipv6_forward`), close any surviving process FDs, then remove program/map pins
and directories. Removing map/program pins alone does **not** detach links.
Restart with a new schema only after old links are gone. Initial installation
has no enforcement before attachment; individual hook attachments are sequential.

## Bounds and coverage limits

| State | Maximum entries |
|---|---:|
| Local endpoints / policy classes / bindings | 65,536 each |
| Global addresses / endpoint addresses / local address owners | 262,144 each |
| Rules, total / per class per direction | 262,144 / 256 |
| Group identity memberships | 1,048,576 |
| Group CIDR prefixes / named ports | 262,144 each |
| Own-node addresses | 4,096 |
| Immutable local-node prefixes | 64 |
| Shared flow LRU | default 65,536; configurable 1–1,048,576 |

These are hard capacity bounds, not supported-pod-count or throughput claims.
The per-class 256-rule limit is handled separately: only each **oversized
direction** is encoded as isolated with zero rules, affecting new flows in that
direction only for endpoints using that class. Supported ingress/egress and
their validated implicit replies remain independent and functional (normal
localhost/self/host exemptions also remain).
The optional `Conditions()` interface reports `RuleLimitExceeded`, class/count
details, a deterministic sample pod and affected local pod count after successful publication. The
controller reports degradation separately from global quarantine, preserving
healthy-endpoint enforcement; readiness policy remains controller-owned. A
later supported publication clears those conditions.
Global quarantine clears class-only conditions; it is reported separately as
an actual enforcement/programming failure rather than stale scoped degradation.

Global map limits, invalid snapshots and kernel allocation/programming failures
remain explicit node-wide fail-closed errors. This backend does not claim
per-namespace kernel-resource quotas or isolation from global capacity
exhaustion. No global-capacity error is silently converted into success.
Local-to-local traffic can consume two flow entries. Generation allocation and
LRU memory remain additional to bindings, outer maps and temporary generations.

* Raw/L2 injection is not socket-owned. Host netfilter can filter it by IP but
  cannot prove its cgroup provenance. Platform anti-spoofing is required.
* Socket ownership is fixed at creation; task migration/socket passing does
  not reassign it. Host-network workloads are outside isolation.
* IPv4 options/fragments, IPv6 fragments (including atomic), routing headers,
  jumbograms and unsupported extension chains drop. Host defragmentation may
  precede netfilter, but the cgroup source guard still rejects fragments.
  At most six IPv6 hop-by-hop/destination/AH headers are parsed.
* Bound cgroups may send minimally validated direct NDP types 133–137 during
  quarantine (hop limit 255, code zero, minimum size); unknown cgroups cannot.
  Full ND option/checksum validation is not implemented. ARP is not an IP hook.
* IPv4/IPv6 TCP/UDP/SCTP port ranges and named ports are supported; other IP
  protocols use non-isolation/protocol-zero rules without reply caching.
* The checked-in object is little-endian (amd64/arm64). Offload/GSO combinations
  and universal Kubernetes conformance are not implied by compiler acceptance,
  test-run success or the scoped live socket tests.

## Reproducible validation

With Go, clang-18 and BPF headers:

```sh
go generate ./internal/datapath
go test -race ./internal/datapath
go vet ./internal/datapath
NPM_V3_KERNEL_TEST=1 NPM_V3_KERNEL_PIN_ROOT=/dedicated/bpffs/test-parent \
  go test -count=1 -run TestKernel -v ./internal/datapath
```

Kernel tests require BPF/network privileges, writable cgroup v2 and, for the
socket test, ip/iptables/nsenter. `NPM_V3_KERNEL_CGROUP_ROOT` optionally chooses
a writable test cgroup parent. Only test processes are moved; membership is
restored and disposable cgroups, netns, links and pins are cleaned afterward.
Never point the pin test at a production installation directory.

Legacy evaluator tests use a separate test-only compiled cgroup wrapper over
the shared evaluator; these wrappers are not production programs or attachments.
Production tests exercise real netfilter test-run (raw IP input), actual
cgroup guards (Ethernet test-run input), v4/v6 backend identity/named-port
authorization, ingress/egress conjunction, VIP-form replies, token revocation,
unmanaged transit and pin/link reopen. A private router/client/backend netns
test attaches the real programs, connects through iptables VIP:80→backend:8080,
receives reverse-NAT replies, and verifies selector revocation denies reconnect.
This is scoped executable NAT evidence, not a multi-node conformance result.
Additional production-program tests cover bound and unknown loopback cgroups,
real IPv4/IPv6 localhost sockets before discovery, vanished/reused cgroups,
class-scoped degradation, maintenance refusals preserving active policy, and
one-way UDP Service push across publication with revocation/restoration.

## Startup memory and publication profiling

Open releases Cilium's process-global kernel BTF cache after all loading and
analysis, including on failure. Only the small object-local map specification
is retained; subsequent Apply calls do not require kernel BTF. Garbage collection
can then reclaim the startup-only CO-RE type graph. Immutable program IDs are
cached after adoption, avoiding repeated program/JIT/debug-info copies, while
every Apply still verifies all four actual pinned netfilter links.

The opt-in performance test measures a live retained backend across twenty
Applies, checks post-GC growth stays below 8 MiB, times publication phases and
compares link-verification allocations. Enable a serialized outer-store baseline:

```sh
NPM_V3_KERNEL_TEST=1 NPM_V3_KERNEL_PIN_ROOT=/dedicated/bpffs/test-parent \
  NPM_V3_KERNEL_PERF_BASELINE=1 \
  go test -count=1 -run '^TestKernelStartupMemoryAndApplyCost$' -v ./internal/datapath
```

In one Linux 6.18.58.1 WSL2 private-netns two-endpoint fixture, twenty serialized
publications averaged **472.8 ms** (max **516.0 ms**); bounded parallel outer
operations averaged **49.7 ms** (max **77.2 ms**). Syscall tracing identified
outer-map UPDATE/DELETE waits, not map creation/freezing or program reloading.
Backend retained heap growth after GC was **318 KiB** after Open and **400 KiB**
after twenty optimized Applies following that baseline. This is a backend delta,
not total agent RSS or Go heap; previously the kernel BTF cache retained about
40 MiB in agent profiles. First fresh-binding Apply to cgroup plus post-DNAT
test-run authorization took **57.9 ms**, including synchronous reclamation;
this is not a live new-pod socket latency measurement. Results are illustrative,
not throughput, latency-SLO or statistically controlled performance claims.

`TestParallelGenerationMapsJoinsEveryError` and
`TestKernelConcurrentGenerationFaultsQuarantineAndRecover` exercise joined
failures, deterministic error collection, quarantine, retry reclamation and
the two-generation bound. Both can run under the race detector with `-count=20`.
