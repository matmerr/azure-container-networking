# CNI-independent NetworkPolicy provider experiment

An informer-driven Kubernetes NetworkPolicy provider with pluggable **eBPF**
(the default) and **native nftables** dataplanes. The eBPF backend uses `github.com/cilium/ebpf`,
not Cilium's agent or policy engine. Networking remains owned by the existing
CNI. There are **no CNI hooks, chained plugins, Cilium endpoints, Cilium CRDs,
or CNI configuration changes**.

**This is experimental, not a production security boundary or a claim of
universal conformance.** The original cgroup-only backend exposed pre-DNAT
Service/egress gaps; the v3 backend adds post-DNAT netfilter enforcement.
Compiler and kernel packet tests are not substitutes for complete live coverage.

## Node-agent architecture

```text
Kubernetes watches -> compact Source -> Planner -> immutable Snapshot -> Backend
                                        ^                              |
                              WorkloadObserver                    eBPF / nftables
                                        |
                              cgroup discovery or API
```

`internal/policy` implements pod/namespace selectors, policy union, independent
ingress/egress isolation, ipBlock/except, numeric/named/range ports, TCP/UDP/SCTP
and IPv4/IPv6 compilation. Shared identities, peer groups and policy classes
avoid source-by-destination pod matrices. Content IDs normally survive membership
changes; rare hash collisions can renumber IDs, so publication remains atomic.

`internal/controller` owns compact informer caches, semantic change detection,
a coalescing rate-limited queue, reconciliation and fail-closed error handling.
`internal/dataplane` defines the `Backend`, `Planner` and `WorkloadObserver`
interfaces and a shared `Lifecycle` driver contract; the controller also defines its `Source` interface. Generics support
typed content tables and deep-state comparisons without reflection. Neither the
compiler nor the controller embeds a CNI-specific network implementation.

| Backend | Binding and publication | Required platform / current gaps |
| --- | --- | --- |
| `internal/datapath` | Inherited cgroup guards plus post-DNAT host netfilter BPF, cgroup-v2 discovery, immutable map generations | Linux 6.15+ and required BPF features; explicit host netfilter path and iptables/nftables Service proxy; local PodCIDRs required; bounded tuple reply cache, not full conntrack |
| `internal/nftables` | Native Go netlink, shared identity/member sets, verdict maps and atomic inet-table replacement | Exclusive local PodCIDRs and guaranteed host INPUT/FORWARD traversal; IP identity/conntrack reuse is not cgroup first-packet binding; no automatic fallback |

Unknown regular workloads' external traffic remains denied until recognized;
namespace-local loopback is exempt even before discovery. Successful shutdown
leaves the last installed enforcement in place; it does not detach or flush
policies. `internal/lifecycle` probes every known technology before opening a
target, records checksummed/fsync'd intent, publishes the complete target, and
only then retires verified predecessor state. Restarting with an explicit
`--dataplane=ebpf|nftables` selection uses that managed transition. Switching is
not a zero-downtime guarantee: existing flow semantics differ and allowed
requests can need retries. Cleanup errors remain visible and retryable without
quarantining an already published replacement. A journal is never ownership proof.
Initial TCP or DNS requests may require client retries while workload discovery
and pod status IPs converge; this is not a hard startup-latency guarantee.

The v3 eBPF backend retains cgroup ownership checks and direct-pod authorization,
but defers Service/external peers to verified host netfilter links. Post-DNAT
evaluation uses the selected backend's identity and target port, not a union of
possible Service backends. Both local sides must authorize before reply tracking
is recorded; cache entries revalidate local endpoint incarnation tokens.
Local-to-local traffic can consume two reply-cache entries.

The eBPF backend drops fragments, IPv4 options, IPv6 routing headers and
jumbograms. Bypass/offloaded paths are unsupported; raw/socketless traffic lacks
the cgroup socket-ownership guarantee and needs platform anti-spoofing qualification.
Cached replies are revalidated against current original-direction policy when
generations change, with local incarnation checks and sliding idle expiry.
A revoked lease can resume if policy is restored before it expires; it is not
a TCP reset. TCP/SCTP idle expiry is 300 seconds, UDP 30 seconds; ICMP-related
conntrack is absent. The nftables backend retains established/related flows for
known pods and does not purge them on policy revocation. Its capability is
`FirstPacketIsolation=false`; IP reuse and stale conntrack require platform
qualification rather than assuming eBPF's cgroup-incarnation guarantee.
Host-network behavior,
NAT ordering and bypass paths require explicit platform qualification. Readiness
means a snapshot was published, not that conformance has been established.

An over-budget policy direction is quarantined without replacing unrelated
enforcement. `/status` reports `degraded` and explicit `conditions`; `/readyz`
remains healthy after safe publication, so one tenant's rule limit cannot stall
agent rollouts. Readiness is not a statement that every desired policy fits.
The eBPF per-class direction rule limit is 256. Its global capacities remain hard limits:
262,144 rules, prefixes, named-port entries and addresses; 1,048,576 memberships;
65,536 local endpoints/classes. Global capacity or backend kernel/integrity errors still
quarantine node-wide managed traffic. Predecessor-retirement failures are
separate lifecycle errors and do not quarantine a valid replacement.
Large `ipBlock.except` expansion and aggregate tenant budgets are not isolated.
Those row/direction ceilings are specific to eBPF. Native nftables instead
enforces a conservative 64-MiB encoded atomic-datagram budget and a bounded
receive budget; it never splits a publication into partial commits. Exceeding
that budget is an explicit global error and the controller closes the node's
owned guard. See `internal/nftables/README.md`; neither limit is a promised
cluster-size or per-tenant quota.

The eBPF backend currently exempts owning-node addresses in both directions:
deny-all egress does not restrict services on that node or its gateway.
This is distinct from the nftables INPUT egress handling below.

The native nftables backend exempts node-originated OUTPUT, including kubelet probes,
while non-loopback local-pod INPUT retains egress policy and startup quarantine.
Kernel LOCAL routes distinguish node destinations from pod ingress; an ordinary
gateway inside a PodCIDR is not a pod-identity collision. INPUT-only IPv6
discovery types 133-136/code 0/hop-limit 255 bypass policy and quarantine.
NOTRACK host replies, including some NodeLocal DNS configurations, are not
qualified. The removed iptables backend is not selectable; the cleanup-only
`internal/legacyiptables` driver retains exact owner/manifest verification for
existing prototype installations. Its CLI tools remain in the image solely for
migration, not nftables programming. Native operations never use an iptables shim.

There is not yet periodic dataplane drift repair. If its whole table is absent,
native nftables can recreate policy or a closed guard at the next backend
publication; exclusive creation preserves a racing foreign table. This is not
continuous detection, and modified existing objects still cause refusal.
External rule/map mutation,
observer overflow recovery and simultaneous dual-stack behavior need further
hardening. The evidence below covers scoped restart, incarnation, cross-node and
separate IPv4/IPv6 paths, not every platform or lifecycle ordering.

## Running the node agent in kind

`cmd/npm-v3-agent` is the real controller; `cmd/npm-v3` and the public root API
below remain the original manual TCX experiment.

Use only a dedicated cluster. Modern kindnet can enforce policies itself:
the existing demo pins `kindest/kindnetd:v20230511-dc714da8` to exclude that
confounder. Keep that old image confined to this experiment.

```bash
mkdir -p .kind/bin
CGO_ENABLED=0 go build -trimpath -o .kind/bin/npm-v3-agent ./cmd/npm-v3-agent
docker build -t npm-v3:dev .
kind load docker-image npm-v3:dev --name npm-v3-reviewed
```

The eBPF manifest expects **already-mounted dedicated bpffs**
at `/opt/npm-v3/bpf` on each node. A directory alone is insufficient.
Use a fresh dedicated cluster such as `npm-v3-reviewed`, created with
`examples/kind/kind-conformance.yaml`, and load the image on every node.
`examples/kind/kind-conformance-ipv6.yaml` provides the IPv6-only fixture;
separate IPv4/IPv6 runs do not establish simultaneous dual-stack coverage.
Before installing the provider, pin kindnet to the image above, wait for that
DaemonSet's rollout, and mount dedicated bpffs on each node. A fresh node uses
`mkdir -p /opt/npm-v3/bpf && mount -t bpf bpf /opt/npm-v3/bpf` inside the node.
The fixture explicitly asserts a routed host-netfilter path and kube-proxy
iptables mode. IPVS and unconfirmed paths are rejected rather than downgraded.
Clusters without usable local Node PodCIDRs are rejected unless the operator
explicitly supplies the trusted Node annotation
`npm-v3.azure.com/local-pod-cidrs` (comma-separated, canonical, exclusive local
prefixes; at most 64). This is an **unverified operator assertion**, not CNI
discovery: verify allocated ranges against authoritative platform state,
cross-node disjointness, live pod IPs and actual packet paths before startup.
The agent never reads a CNI-specific allocation API. If standard Node PodCIDRs
are present, the annotation must describe exactly the same set. Invalid,
overlapping, default-route or Node transport-address-containing scopes fail.
Both backends reject live scope changes or removal and require explicit
drained-node maintenance to change the pin/enforcement contract. Set the
annotation before first startup; replacement Node objects must be configured
again before running the provider. Restrict permission to modify Node objects.
An invalid live edit quarantines pod traffic across that node, not just one
endpoint; restoring the original assertion permits recovery.
Keep protected workloads unscheduled on new nodes until their scope is
configured and the agent is ready: rejecting startup on an unguarded node is
not itself network isolation.
The historical full-suite evidence used kube-proxy iptables mode. The newer
dual-dataplane lifecycle fixtures also exercise native nftables kube-proxy on
dual-stack nodes; retain each report's exact proxy, family, image and topology
scope rather than transferring qualification between platforms.

```bash
kubectl --kubeconfig .kind/npm-v3-reviewed.kubeconfig apply -k examples/kind
kubectl --kubeconfig .kind/npm-v3-reviewed.kubeconfig -n kube-system \
  rollout status daemonset/npm-v3-agent --timeout=120s
```

The v3 default pin directory is `/sys/fs/bpf/npm-v3/v3`. A new directory does
not remove old cgroup attachments. Do not apply this manifest over the
original v2 demo; conflicting/incompatible pinned programs must cause refusal,
not parallel enforcement or an unsafe automatic detach.

For explicit native nftables selection, apply
`kubectl --kubeconfig EXPLICIT_FILE apply -k examples/kind/nftables` instead.
Both fixtures retain the shared state lock and mounts needed for managed
switching back to eBPF. The native backend itself does not require cgroups or
bpffs on nodes that never installed eBPF. These are development fixtures, not
a universal installer. `--exclusive-pod-cidrs` and `--netfilter-path` are
mandatory operator assertions for both selections.

## Restart, upgrade, switch and cleanup

Both backends implement the same `Backend` and `Lifecycle` boundaries. `Close`
only releases userspace resources; it does not remove enforcement. Compatible
restarts/upgrades inspect and adopt last-good kernel state. Unknown ownership,
modified manifests or incompatible schemas refuse before destructive changes.
The installed predecessor is left in place, readiness stays false, and logs
name the maintenance requirement; stale policy is not proof of convergence.

`--operation=inspect` prints the read-only installation classification and
coverage, including ownership refusals; inspection transport failures remain
errors. Normal starts inspect eBPF pins, native nftables, and legacy
prototype iptables state, including installations predating the journal.
`/status.lifecycle` exposes the desired/active backend, transition phase and
cleanup errors. `--operation=upgrade` uses compatible inspection/adoption; it
does not bypass schema or ownership checks.

Interrupted eBPF retirement is resumed using a frozen `retirement` map binding
the exact original kernel object IDs, artifact and node contract. It is written
before unlinking, removed last, and never authorizes adoption as active eBPF.
No datapath program or active-generation ABI changes for this record. Older
lifecycle drivers refuse the additional pin; switching back to eBPF while it
exists requires drained cleanup with the new driver. A retiring remnant reports
no coverage, so a replacement may conservatively install a closed guard even
when some old hooks remain. Neither retirement nor restart promises uninterrupted
allowed connections.

For intentional removal, cordon/drain the node, stop its agent, then run the
**packaged agent image with its normal host mounts and ServiceAccount** using
`--operation=cleanup --maintenance-drained`. The command also verifies that the
node is unschedulable and has no active regular pods. It removes all verified
owned technologies, not another operator's tables, sets or links, and is
idempotent. Explicitly verified known old nftables schemas can be cleaned only
through this drained path; normal switching never bypasses incompatibility.
An unverifiable installation still requires recovery with a matching previous
version and its original scope on a drained node, not an unsafe force-delete.
For an allocation change after interrupted maintenance, repeat
`--cleanup-pod-cidr=ORIGINAL_PREFIX` to inspect/clean against the original
verified scope. This is accepted only for cleanup, still requires a real
cordon/drain, and never modifies the live Node or CNI configuration.
Do not delete bpffs directories or flush the host ruleset manually.

The state directory must remain a node hostPath across process/container
restarts. The inode/flock serializes writers; the checksummed journal is an
intent hint only. New or replacement nodes remain scheduling-gated until
scope configuration and guard/initial publication are ready.

## Profiling and validation

Diagnostics use a private loopback-only listener, default `127.0.0.1:6060`:
`/readyz`, `/status` and `/debug/pprof/*`. CPU profiles are bounded to 30 seconds,
traces to 5 seconds; profiling is opt-in and not exposed through a Service.
`/status` separates successful `publications`, `noOpReconciliations` and
`lastApplyDurationNanos`. A deduplicated reconcile sets `lastApplySkipped` but
retains the last real backend duration; `lastDurationNanos` is the overall
reconcile time and must not be interpreted as publication latency.

```bash
docker exec npm-v3-reviewed-control-plane curl --fail --silent \
  'http://127.0.0.1:6060/debug/pprof/profile?seconds=15' > /tmp/npm-v3.cpu
docker exec npm-v3-reviewed-control-plane curl --fail --silent \
  'http://127.0.0.1:6060/debug/pprof/heap?gc=1' > /tmp/npm-v3.heap
go tool pprof -top .kind/bin/npm-v3-agent /tmp/npm-v3.cpu
go test ./internal/policy -run '^$' -bench . -benchmem
```

Compare CPU, allocations, GC'd heap and goroutine profiles across baseline,
workload churn and quiescence. Heap sampling is noisy for small processes;
`heap?gc=1&debug=1` also exposes actual runtime heap counters. Go heap profiles
do not include kernel BPF map allocations. A stable individual profile does
not prove absence of leaks.

For the measured 250-advertised-node / 20,000-global-pod engineering profile,
see [resource budgets and the existing-NPM comparison](examples/scale-20000/README.md).
The optional components reserve 768 MiB for moderate eBPF or 1536 MiB for dense
eBPF/native nftables, with a 2-GiB hard cap and 1536-MiB Go soft budget. These are
scenario-qualified budgets, not universal safe limits or a live 250-node claim.
The dense eBPF experiment also had an intermittent kernel ENOMEM and an
approximately 11-second error-to-recorded-success interval; the ready
transition and packet effect were not independently timed. Successful
same-budget retries do not erase it. Read the resource report before treating
these values as a reliability target.

The optimized native publisher now uses generation-guarded atomic element and
small rule-graph deltas, compact per-group identity sets and streaming binary
fingerprints. Full verification remains mandatory when ownership evidence is
lost; it is not replaced by a manifest-only check. At 20k peers / 813k
memberships, two 30-sample small-change backend runs measured p50 218-447 ms
and p99/max 275-839 ms, including unrelated firewall commits, versus a
53-second reference full-rebuild Apply. The standalone backend-only peak was
about 202 MiB including a full audit;
this is not whole-agent memory.

The whole-agent 1-GiB / Go-384-MiB experiment peaked at 764 MiB through startup,
relist and ten 2,000-Pod churn rounds with zero failures/OOM or cgroup-limit
events; drained charge was about 429 MiB. Its sampled backend Applies were
0.2-2.2 seconds, while complete reconciliations were 2.5-7.8 seconds. The
optional `examples/scale-20000-nftables-compact` component reserves 512 MiB;
the 512-MiB reservation is below the measured peak, not a usage cap. This
1-GiB / Go-384-MiB option is the lowest tested accepted native budget:
the 768-MiB experiment completed but hit its hard limit 188 times and is not
recommended. Do not use that budget for eBPF. Cold full publication remains expensive
(26.7 seconds in that run, longer under concurrent kernel experiments), so
steady-state improvements are not startup/upgrade promises. Recovery from a
closed guard also requires a full publication before traffic is reopened. The
[native backend guide](internal/nftables/README.md) records ownership,
layout migration and publication limits.

The [AKS Overlay profiling fixture](examples/aks/overlay/README.md) records the
separate Azure-dataplane qualification, scale/churn measurements and their
limits. Its raw profiles and matching binary remain under the ignored `.aks/`
evidence directory.

The independent [conformance workbench](test/conformance/README.md) separates
the imported 30-scenario ClusterNetworkPolicy suite, the pinned Kubernetes core
NetworkPolicy e2e binary's 50 cases, and eight additional lifecycle/traffic gap
scenarios with 56 explicit assertions. Azure/go-workflow orchestrates explicit
prerequisites and execution. Report reconciliation rejects
dry runs, retries, filters and missing/skipped/failed expected leaves. Smoke
subsets and single-node runs are explicitly scoped, never treated as full
specification compliance.

The additional cases exercise localhost/self traffic, independent TCP/UDP reply
and reverse-initiation rules, Service backend/named-port changes, namespace/pod
selector updates, range edges and protocol defaulting, policy union/removal,
same-name policy recreation and pod rollout. Independent controls and repeated
observations distinguish policy denial from broken listeners, routes or exec
transport. NAT-specific results have their own profile verdicts.
Historical results before the iptables replacement: all eight scenarios and
56 assertions passed on each of eBPF IPv4, eBPF IPv6 and iptables IPv4:
24 scenario executions and 168 assertions. Local evidence is
summarized in `.kind/reports/extended-coverage-summary.json`; these extra
profiles are not an expansion of the official upstream suite or certification.

The current-agent policy-kind matrix in `test/conformance/policy-kinds.json`
distinguishes built-in NetworkPolicy from SIG Network's ClusterNetworkPolicy
Admin/Baseline tiers and the legacy AdminNetworkPolicy/BaselineAdminNetworkPolicy
APIs. Unsupported kinds remain `unsupported`/`not_run`; schema inventories and
planned contracts are never counted as packet-level conformance.

### Optimized native qualification, 2026-12-09

The final optimized image is `npm-v3:nft-perf-3`, Docker configuration ID
`sha256:b46ec86c3ee7671615215ce9fbff3e8eedb4969c2fdb9aff13a0529dd23b8033`,
with agent SHA256
`f8b80cfc58c1d17443c2fb4590ef9cb9a180cafbf27346b3bae9ace022cb2da9`.
Both two-node native IPv4 and IPv6 runs passed all **50/50 pinned Core cases**
once, with no skipped/retried cases and independently observed cross-node
placement for every traffic case. Both extended runs passed **8/8 scenarios
and 56/56 assertions**, 112 assertions total. Agent UIDs, image identities and
restart counts remained unchanged through Core and gaps; all four container
executables matched the frozen binary.

The 31-case enabled private-kernel suite passed without skips, including
versioned adoption, structural and element deltas, rollback, mutation-monitor
loss, unrelated commits, uncertain acknowledgements, mark preservation and
nft text/JSON dumps. Compact-budget dense guard recovery was also exercised.
Live schema migration, forward/reverse switching, native restart/SIGKILL,
packaged drained cleanup twice, foreign-table preservation and fresh-start
dual-family assertions passed. The six final rollout actions observed 13,846
expected-denial samples out of 34,555 requests with zero forbidden successes;
1,644 allowed requests missed their 50-ms deadlines. The longest consecutive
failed-request span was 2.21 seconds, not a measured packet blackout or
zero-downtime guarantee.

Evidence is `.kind/dual/core-perf3-nft-v{4,6}/evidence.json`,
`gaps-perf3-nft-v{4,6}/evidence.json` and `.kind/perf-nft/final/`.
The source-binding record reproduces byte-identical agent and kernel-test
executables; the eBPF C/object hashes are unchanged. Earlier candidate images,
failed cold-delta experiments and a retained-cluster test attempted after
Docker restart lost its dedicated bpffs mount remain separate failed or
historical evidence, never final qualification. That fixture was scheduling-
gated, remounted and required a fresh enforced baseline before final switching.
The kernel was WSL2 Linux `6.18.58.1-microsoft-standard-WSL2`, nft `1.0.6`;
this is not AKS-kernel or live 250-node certification. No Azure resource or
CNI configuration was changed by this optimization.

### Earlier dual-dataplane qualification, 2026-12-08

The frozen recovery image is `npm-v3:dual-recovery-1`, Docker configuration ID
`sha256:cc5548b504c7e142dddabe7e8e618fffe3e2159ec41f3e14d3ebace71a9b46e9`.
Its agent SHA256 is
`24d8b64db6a275dd71cd4e95b7db11fbc3e3df4102672002bc0b1346cbefecf6`.
The kind runtime reports OCI image ID
`sha256:01753f611b3970cf1b64b76ca79a24597b828905bb0d7f66123678a8316e572c`.
The source manifest and deterministic agent/kernel-test rebuild comparisons are
in `.kind/dual/recovery-source{.sha256,-binding.txt}`; the earlier `c9fa...`
image's results remain separate historical evidence.

| Backend | Actual topology | Pinned Kubernetes v1.34.0 Core result |
| --- | --- | --- |
| eBPF | Two-node IPv6, iptables Service proxy | **50/50 passed** |
| eBPF | Two-node dual stack, primary IPv4, native nftables Service proxy | **50/50 passed** |
| Native nftables | Two-node IPv4, iptables Service proxy | **50/50 passed** |
| Native nftables | Two-node IPv6, iptables Service proxy | **50/50 passed** |

Every expected case ran once with no skips/retries; all 48 traffic cases in
each run had two independently observed Running nodes. Disposable test-only
admission fixtures forced permitted cross-node placement without changing
policy or traffic; they were removed after each run. These are finite
built-in NetworkPolicy results, not universal certification or full dual-stack
Core coverage for both families in one execution.

All eight extended gap scenarios and 56 assertions also passed separately on
native IPv4, native IPv6, eBPF IPv6 and dual-stack eBPF's explicit IPv4 profile:
32 scenario executions and 224 assertions on this image.

Both packaged backends completed drained cleanup twice, preserved a foreign
nftables table, and restarted fresh with 136 explicit dual-family assertions
passing. Actual upgrades, both switch directions, restart and SIGKILL recovery
were exercised. Separate private-kernel tests passed 14 eBPF lifecycle cases
(including 64 persistent teardown interruption boundaries and process-exit
resume), ten native kernel cases and the separately enabled native CLI dump
gate. The common manager's interruption contracts also have focused unit tests;
the 64-boundary experiment tests the real driver, not 64 manager process kills.
Kernel tests and kind ran on WSL2 Linux `6.18.58.1-microsoft-standard-WSL2`;
the nft tooling gate used nft `1.0.6`. This is not AKS-kernel qualification.

Ten final-image rollout actions recorded 60,203 new TCP/UDP observations,
including 22,703 expected denials and **zero observed forbidden successes**.
There were 768 allowed-request deadline failures. Dual-stack actions were:

| Action / target | Denial observations | Allow deadline failures | Longest failed-request span, ms |
| --- | --- | --- | --- |
| Upgrade eBPF | 4200 | 112 | 244.8 |
| eBPF to nftables | 4224 | 140 | 468.3 |
| nftables to eBPF | 2676 | 224 | 1714.9 |
| Restart eBPF | 4565 | 141 | 339.9 |
| Restart nftables | 1008 | 14 | 124.7 |
| Crash eBPF | 2304 | 78 | 639.6 |
| Crash nftables | 768 | 27 | 279.3 |

Probes ran every 100 ms per stream with 50-ms deadlines. The spans measure
consecutive failed requests, not packet-loss or blackout duration, and the
operator-action interval does not identify a kernel cleanup phase. Shorter
windows can be missed, and host contention can cause deadline failures:
**no zero-downtime or universally gap-free claim** is made.
Reports are `.kind/dual/core-recovery-*/evidence.json`,
`recovery-lifecycle-summary.json` and `recovery-maintenance-*.json`.
The kernel ledgers are `.build/lifecycle-ledger-20261208/` and
`.kind/dual/nft-recovery-*-kernel.{log,metadata.txt}`.

### Earlier qualification

| Backend | Live topology | Kubernetes v1.34.0 Netpol outcome |
| --- | --- | --- |
| Reviewed post-DNAT eBPF | Two-node IPv4 kindnet | **50/50 passed**, once each, none skipped; strict verification and provider continuity passed |
| Same reviewed eBPF object | Two-node IPv6 kindnet | **50/50 passed**, once each, none skipped; strict verification and provider continuity passed |
| iptables/ipset | Two-node IPv4 kindnet | **50/50 passed**, once each, none skipped; strict workflow/report verification passed |
| Historical cgroup-only eBPF | Single-node IPv4 kindnet | 43/50 passed; seven Service/egress failures; superseded by the reviewed backend |

Both final eBPF runs use object SHA256
`1c05f7565f7ce7ccc40ce6943625204f7e7e7d091fbd7a9dca699b8eaf9cdda0`.
Each retained 432 pod records: all 48 traffic cases had two observed **Running**
nodes at body completion; the other two cases test API operations.
Local reports are `.kind/reports/ebpf-reviewed-ipv4-full/evidence.json` and
`.kind/reports/ebpf-reviewed-ipv6-full/evidence.json`. The adjacent audit
`.kind/perf/ebpf-reviewed/provider-attestation.json` records source/binary
hashes, unchanged agent UIDs/restart counts, pinned program identities and
healthy undegraded node status. The provider is untracked worktree code;
the base repository commit alone does not identify it.

The full rubber-duck fix/review loop closed after fixing localhost/port-forward,
stale-cgroup handling, per-direction rule-limit isolation, churn-time reply
revalidation and safe maintenance refusal. Actual isolated-pod loopback,
port-forward, Service backend changes and budget recovery passed. The new
artifact refused old pins without changing their IDs, inodes or active policy.
Providerless controls failed all three protocol default-deny cases in each
fresh cluster. CNI configuration hashes stayed unchanged and no CRDs were added.

The historical, now-removed iptables backend's independently verified result remains in
`.kind/reports/iptables-full-verified/evidence.json`. Its additional checks cover
node/gateway egress deny and allow, host readiness probes and FORWARD isolation.
These are finite platform-scoped results, not universal compliance certification.

The 10,000-pod compiler benchmark measured approximately 21.5 ms, 2.38 MB and
3,000 allocations per compile in this environment. Separate dual-stack backend
planning benchmarks, with 100 local pods, measured 5.74 ms/305 KB for 1,000 global
pods and 75.95 ms/2.93 MB for 10,000. Both retained 14 chains, 14 sets and 40 rules;
set entries grew from 3,402 to 30,402. Shared rules avoid pod-pair expansion,
but memberships still materialize per group. These benchmarks exclude kernel
publication. The removed backend's benchmark source is no longer shipped;
retained artifacts describe that older implementation only.
During small-cluster fallback
churn, 30-second profiles sampled about 1.4% of one CPU per agent, with actual
GC'd heaps around 2.5 MB. Go CPU profiles exclude external netfilter command
CPU; Go heaps exclude kernel state. These are development observations, not
large-cluster throughput or latency qualification.

Profiling the post-DNAT eBPF backend exposed a retained kernel-BTF cache and
serialized outer-map RCU waits. Releasing the userspace BTF cache after loading
and joining bounded parallel operations on independent outer maps reduced
20-run kernel Apply mean/max from 472.8/516.0 ms to 49.7/77.2 ms.
All inner maps are still populated/frozen before installation, and every
operation joins before the one active-generation publication or error return.
Fault-injection recovery passed 20 race-enabled repetitions. Live GC'd agent
heap dropped from approximately 43 MB to 2.8 MB; the much smaller private-test
heap deltas measure the backend alone, not the whole agent.
The final frozen kernel run measured 40.0 ms mean and 48.7 ms max over 20 Applies.
After final live churn, all four agents retained about 3 MB of actual GC'd heap,
51 goroutines and 36 open descriptors. RSS was about 50 MB; direct BPF-FD
reservation accounting was about 22 MB, excluding inner-map-only references.
Profiles showed no obvious sustained workload-cache growth in these runs,
not proof that all leaks or large-cluster hotspots are absent.

After two full fallback runs, GC'd heaps were approximately 2.8-2.9 MB,
with 49 goroutines and eight open descriptors per agent. Sampled heap
differences were dominated by execution/runtime/HTTP buffers; RSS was below the
earlier load measurement. This does not prove
absence of leaks. Actual dual-stack traffic, restart/IP-reuse behavior and
large-cluster publication costs still need qualification.

## Legacy manual TCX library

The legacy CLI reads a standard `networking.k8s.io/v1` NetworkPolicy and a selected Pod
as JSON, translates the supported rules into eBPF instructions, and attaches
them to the **host-side pod veth's egress hook** using TCX. This is traffic
entering the pod. Allowed traffic returns `TCX_NEXT` so other attached programs
can still process it. A pinned link keeps enforcement active after the CLI
exits; applying again atomically replaces its program.

## Package layout

```text
doc.go                 Package documentation
policy.go              Public Compile API and opaque compiled Policy
attach_linux.go        Public Apply/Detach APIs and pinned-link lifecycle
bpf_linux.go           Private eBPF instruction generation
cmd/npm-v3/            CLI flags, JSON files, and user-facing output
cmd/npm-v3-agent/      Node controller and explicit backend selection
internal/policy/      Pure policy compiler and shared identity model
internal/dataplane/   Pluggable contracts and typed snapshot comparison
internal/controller/ Kubernetes source, workload discovery, reconciliation
internal/datapath/    Cilium-library eBPF backend
internal/nftables/    Native nftables compiler, transactions and ownership
internal/lifecycle/  Shared restart, upgrade, switch and cleanup coordination
internal/legacyiptables/ Cleanup-only migration of verified old prototype state
internal/diagnostics/ Private readiness, status and pprof endpoints
examples/kind/         Kindnet demo script and Kubernetes manifests
test/conformance/      Isolated upstream suite, assessment DAG, and gap reports
```

Tests live alongside the code they exercise. The root is an importable
`networkpolicy` package; it does not parse flags, read JSON files, print results,
or exit the process. The legacy CLI uses this public API; the node controller uses the richer internal compiler.
The root `demo.sh` remains a compatibility entrypoint for the kind example.

## Legacy library use

Compilation is unprivileged and independent of Linux networking. On Linux,
apply the result to a host-side pod veth using a dedicated bpffs link path:

```go
import (
    networkpolicy "github.com/Azure/azure-container-networking/npm/v3"
    corev1 "k8s.io/api/core/v1"
    networkingv1 "k8s.io/api/networking/v1"
)

func enforce(policy *networkingv1.NetworkPolicy, pod *corev1.Pod, ifindex int, pinPath string) error {
    compiled, err := networkpolicy.Compile(policy, pod)
    if err != nil {
        return err
    }
    return compiled.Apply(networkpolicy.ApplyOptions{
        InterfaceIndex: ifindex,
        PinPath:        pinPath,
    })
}
```

`networkpolicy.Detach(pinPath)` removes the pin and closes its link reference.
The caller still owns interface discovery and policy/pod reconciliation.
The compiled policy keeps its rules private so callers cannot bypass
translation validation by constructing arbitrary rules.

## Running the legacy demo

Requires Linux 6.6+ (the Docker host's kernel), Docker Desktop running with WSL
integration where applicable, kind, kubectl, and Go 1.24+. The privileged kind
node must allow BPF loading and bpffs mounting. No host package installation or
changes to an existing cluster are needed.

```bash
bash demo.sh
```

The script creates a dedicated single-node IPv4 cluster named `npm-v3-demo`,
using an isolated kubeconfig under `.kind/`. It refuses to reuse an existing
cluster of the same name. Set `CLUSTER_NAME` to choose another name.

Newer kindnet builds also enforce NetworkPolicy. To avoid attributing their
enforcement to this prototype, the script pins the networking daemon to
`kindest/kindnetd:v20230511-dc714da8`, the pre-policy build from kind v0.20.0.
This older image is exclusively for the disposable experiment, not production.
The baseline and detach checks verify that no other policy engine is blocking
the test traffic.

It runs unit and kernel packet tests, then checks:

1. Both client pods can reach an HTTP server before attaching the program.
2. An ingress default-deny policy blocks both clients.
3. Updating that policy to allow one client IP on TCP/8080 admits only that client.
4. Detaching restores both clients' access.
5. Reattaching restores selective enforcement, which is left active for exploration.

The standard NetworkPolicy exists during the baseline, demonstrating that
the pinned kindnet build is not enforcing it. Policy changes require explicitly
rerunning `npm-v3 apply`; the legacy demo does not use the node controller.

```bash
kubectl --kubeconfig .kind/npm-v3-demo.kubeconfig -n npm-v3-demo get pods,networkpolicies
kind delete cluster --name npm-v3-demo
```

## Legacy TCX limitations

**This is a stateless datapath proof of concept, not a conformant Kubernetes
NetworkPolicy provider or a production security boundary.** Use only the
disposable test cluster.

- One policy is applied to one explicitly bound pod interface. Multiple policies
  are not combined. Pod restarts, IP changes, deletion, and policy deletion are
  not reconciled automatically.
- Policy target label selectors are checked against the supplied Pod snapshot.
  The caller is responsible for binding that pod's actual host veth.
- Supported peers: IPv4 `ipBlock`, including `except`, or omitted `from`.
  Pod/namespace peer selectors are rejected rather than ignored.
- Supported ports: numeric TCP/UDP ports and ranges, protocol-only rules, or
  omitted `ports`. Named ports, SCTP port rules, and egress policies are rejected.
- IPv6, VLAN-tagged packets, and IPv4 fragments are dropped. ARP is allowed.
- There is no connection tracking, special node-traffic exemption, service/NAT
  integration, or preservation of reply traffic for connections initiated by
  an isolated pod. The demo server only replies to permitted inbound traffic.
- Rules are compiled into the program, not stored in policy maps. The limit is
  128 expanded rules. There are no distributed security identities or Cilium
  endpoints.

## Development

This directory is an independent Go module to avoid adding experimental
dependencies to ACN's main module.

```bash
go test ./...
go vet ./...
CGO_ENABLED=0 go build -o bin/npm-v3 ./cmd/npm-v3
```

Kernel tests are opt-in and fail (rather than silently skip) if BPF loading is
unavailable when requested:

```bash
NPM_V3_KERNEL_TEST=1 go test -run TestKernel -v .
```

The independent [conformance workbench](test/conformance/README.md) imports
the upstream Network Policy API suite and uses Azure/go-workflow to inventory
and assess every scenario. That upstream suite tests ClusterNetworkPolicy,
not comprehensive built-in NetworkPolicy compliance. Its newer toolchain and
Kubernetes dependencies remain isolated in a nested module; run its tests
separately. The current prototype is not a conformant provider.

## Go or Rust?

Keep the userspace provider in Go for now: Kubernetes API types and controllers
are native Go, and `cilium/ebpf` is directly usable without an FFI boundary.
Go is already memory-safe in ordinary code; Rust adds stronger compile-time
ownership and concurrency checks and avoids a garbage collector. Those can
matter for userspace resource predictability, but should be justified by
measurements and operational requirements.

Packet filtering here already runs as eBPF in the kernel, not in the Go
process. Rewriting the loader/controller in Rust would not inherently improve
packet throughput or solve policy semantics, connection tracking, or
reconciliation. Rust with Aya is an alternative stack, rather than a way to
reuse the Go Cilium libraries directly. If needed later, a Go control plane can
also load separately compiled C or Rust eBPF programs without rewriting the
entire provider.
