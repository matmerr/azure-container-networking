# Conditional 20,000-pod resource profile

This Kustomize component is the **eBPF-default** resource profile for the
controlled 250-node / 20,000-global-pod experiment. It does not create nodes or
certify that every policy/object shape fits. Each agent caches global peers;
the cache is not divided by node count.

Microsoft documents [Azure NPM's supported scale ceiling](https://learn.microsoft.com/en-us/azure/aks/use-network-policies#azure-network-policy-manager-limitations)
as 250 nodes and 20,000 Pods, with OOM risk beyond it. Matching that object count
in a synthetic API is not the same as qualifying an actual cluster at that size.

| Backend | Memory request | Hard limit | Go soft budget |
| --- | --- | --- | --- |
| Default eBPF: this component | 768 MiB | 2 GiB | `GOMEMLIMIT=1536MiB` |
| Dense native nftables: `../scale-20000-nftables` | 1536 MiB | 2 GiB | `GOMEMLIMIT=1536MiB` |
| Optimized native only: `../scale-20000-nftables-compact` | 512 MiB | 1 GiB | `GOMEMLIMIT=384MiB` |

Add the appropriate component to an outer overlay which already selects the
backend and platform manifest. For example, an outer native overlay can use
`resources: [../kind/nftables]` and
`components: [../scale-20000-nftables]`, with paths adjusted to its location.
The component does not choose a backend or modify CNI/kube-proxy configuration.
The compact component is **native-only** and opt-in for the measured shape
below; restore the common eBPF budget before switching to eBPF. It is not a
universal lower limit for all policy, metadata or CPU configurations.
The agent examples enable `KUBE_FEATURE_WatchListClient=true`; the client also
prefers protobuf with JSON fallback. The mock API returned JSON consistently.
Disabling streaming initial sync or changing transport requires remeasurement.

Requests are scheduling reservations, not caps. The hard limit includes charged
kernel resources; the Go soft budget does not. Leave node headroom for relists,
publication overlap, conntrack, kernel allocations and previous pinned-state
charges during upgrades. Raising eBPF `--conntrack-entries` above the default
131,072 requires a new budget; the default flow LRU alone reserves about 20 MiB.
The 768-MiB eBPF reservation targets the moderate profile. For known dense
selectors, reserve at least 1536 MiB for eBPF too: its measured peak was
1424 MiB. The larger component changes only resources and also works with an
outer overlay selecting eBPF.
These are per-agent values. At 250 agents, the two common reservation choices
total 187.5 GiB or 375 GiB, with 500 GiB summed hard caps. The native compact
choice totals 125 GiB reserved and 250 GiB summed caps. These are scheduling/
capacity arithmetic, not measured cluster-wide consumption.

## Optimized native measurements, 2026-12-09

The optimized schema-4 image is `npm-v3:nft-perf-3`
(`sha256:b46ec86c3ee7671615215ce9fbff3e8eedb4969c2fdb9aff13a0529dd23b8033`),
with agent SHA256
`f8b80cfc58c1d17443c2fb4590ef9cb9a180cafbf27346b3bae9ace022cb2da9`.
The same separate-API/actual-agent fixture described below completed 20,000
global Pods, 80 local Pods, forced relist and ten 2,000-Pod churn rounds with
zero reconciliation failures or OOM in each final run:

The optimized cases used four-CPU quotas, `GOMAXPROCS=4`, no swap and Go
1.26.4 on WSL2 Linux `6.18.58.1-microsoft-standard-WSL2`. The synthetic API
ran in a separate capped cgroup. Different CPU or transport settings require
remeasurement.

| Native configuration | Peak MiB | Drained MiB | After-GC MiB | cgroup `max` events |
| --- | --- | --- | --- | --- |
| 2 GiB hard / Go 1536 MiB | 1167.3 | 575.4 | 522.1 | 0 |
| 768 MiB hard / Go 384 MiB | 768.0 | 424.6 | 381.4 | 188 |
| 1 GiB hard / Go 384 MiB | 764.0 | 429.2 | 378.8 | 0 |

The 768-MiB run passed but reached its hard cap during relist: it is **not**
the recommended compact limit. The 1-GiB run left approximately 260 MiB
headroom with zero `high`, `max`, `oom` or `oom_kill` events. Its Go
process-lifetime GC CPU fraction was about 8.7%; reducing retained arenas is
not free CPU. The 512-MiB request is a scheduling reservation, not the peak.
Larger metadata, different transport/CPU or concurrent operations require
remeasurement.

All sampled post-startup churn publications were atomic deltas, with no full
readback. Apply samples were about 0.7-2.3 seconds in the reference-budget run
and 0.2-2.2 seconds in the 1-GiB run. These are **backend Apply**, not complete
Kubernetes propagation: the compact run's sampled total reconciliation times
were 2.5-7.8 seconds, including resource copying and semantic compilation.
Whole-run allocation was about 4.4 GiB rather than the earlier roughly
33-GiB native run; JSON decoding, API-object copies and compilation now
dominate the allocation profile.

A separate 30-sample backend-only test changed one peer's group memberships
between unrelated firewall commits: p50 218 ms, p99/max 275 ms, approximately
202 MiB peak including full verification. Another 30-sample run inside the
full kernel suite measured p50 447 ms and p99/max 839 ms under different
shared-host/process load. These are finite samples, not a latency SLA, and
the standalone memory figure is not whole-agent memory.
Full integrity audit took 3.08 seconds, and a dense monitor-loss verification
plus closed guard separately took 2.83-4.39 seconds, including the compact
1-GiB / Go-384-MiB profile.

**Cold full publication remains expensive.** Observed initial Apply was
26.7 seconds in the 1-GiB experiment and about 79-81 seconds when several
large isolated kernel experiments ran concurrently on the shared host.
Small-change timings must not be used as startup/upgrade promises.
These are WSL2-kernel observations, not live 250-node AKS qualification.

Evidence is `.kind/perf-nft/` and
`.kind/dual/scale/nft-perf-3-dense40{,-lowmem,-1g}/`. The earlier optimized
image-1 results and failed image-2 startup attempts are retained separately;
they are not substituted for final-image passes.

## Earlier measured basis, 2026-12-08

Actual frozen recovery-image agents ran in bounded local private network/cgroup/mount
namespaces against a synthetic Kubernetes API in a **different cgroup**.
The dataplanes programmed real kernel objects. This was not an actual 250-node
cluster, and no Azure resources were changed by the measurement.
The image is `npm-v3:dual-recovery-1`
(`sha256:cc5548b504c7e142dddabe7e8e618fffe3e2159ec41f3e14d3ebace71a9b46e9`),
with agent SHA256
`24d8b64db6a275dd71cd4e95b7db11fbc3e3df4102672002bc0b1346cbefecf6`.
The kernel was WSL2 Linux `6.18.58.1-microsoft-standard-WSL2`, not an AKS kernel.

The fixture advertised 250 nodes/namespaces, 20,000 running IPv4 pods and 80
local Pods. Pods had two containers, declared ports, status, a 512-byte
annotation, role/workload-id labels, plus ten moderate or forty dense labels.
Environment payloads were about 1 KiB moderate or 8 KiB dense. There were 250
namespace policies; dense added forty broad selectors (813,293 memberships).
Runs included initial sync, forced 410 relist and pod/label churn.

| Actual cgroup `memory.peak`, MiB | Moderate | Dense |
| --- | --- | --- |
| Default eBPF, recovery image | 467 | See all three runs below |
| Native nftables, recovery image | 513 | 1278 |
| Existing NPM v1.6.29, earlier comparison batch | 1269 | Timed out before 20k convergence |

All recovery-image cases used a 2-GiB hard limit and 1536-MiB Go soft budget.
The successful cases completed 20,000 addresses, 80 local Pods, relist and all
configured churn rounds (five moderate, ten dense) with healthy published state
and no OOM. The initial dense
eBPF run did **not** pass its strict gate:

| Dense eBPF run | CPU quota / GOMAXPROCS | Peak MiB | Result |
| --- | --- | --- | --- |
| `recovery-1` initial | 4 / 4 | 1077, partial observation | Membership batch kernel ENOMEM; recovered, but strict gate failed before ten-round completion |
| `recovery-1` CPU2 retry | 2 / 2 | 1424 | All ten rounds; zero failures/OOM |
| `recovery-1` final CPU4 retry | 4 / 4 | 1112 | All ten rounds; zero failures/OOM; cgroup high/max/oom counters zero |

The original error was logged at 19:50:48; a later ready-status snapshot records
`lastSuccess=19:50:59.502`. The controller's fail-closed behavior quarantines
managed traffic until publication recovers. That approximately 11-second
error-to-recorded-success interval does not independently timestamp the ready
transition. The synthetic benchmark had no traffic, so packet loss was not
measured. The cumulative failure counter made the original strict gate fail
even after recovery. The failed run is retained, not replaced by a retry.

Non-preallocated hash allocation/cache refill is a plausible kernel mechanism,
not a proven cause. Original host-pressure causation remains unproven. The
original failed run's diagnostic cgroup counters also recorded zero high, max
and oom events; the observed error does not establish cgroup-cap exhaustion.
The final same-CPU retry observed about 1 GiB minimum free / 12.33 GiB available
host memory, no allocstall/reclaim/OOM counter increments and about 1.4 ms
additional memory PSI. These later observations cannot explain the earlier
failure. The result is **intermittent**, not an eliminated reliability issue,
and does not demonstrate that a larger memory cap would fix it.

The 2-GiB recommendation is therefore a sampled engineering memory budget, not
dense-profile reliability certification. Unlimited CPU, different CPU counts
and sustained high-rate churn remain unqualified. An earlier eBPF dense run
with a 1-GiB cap and 768-MiB Go budget peaked at 988 MiB: 36 MiB of headroom
is not a robust production margin.

The comparison image was
`mcr.microsoft.com/containernetworking/azure-npm:v1.6.29`
(`sha256:806d2adb1563ba5d3bb00d681f1ce512225c850b5bba7fa2369f595a1974032b`),
the version pinned by this repository's NPM manifest. That manifest specifies
300 MiB, while `.pipelines/npm/npm-scale-test.yaml` substitutes 1000 MiB.
Those are repository references, **not claims about AKS-managed production
defaults**. The actual existing image was OOM-killed during 300-MiB startup
and during forced relist at 1000 MiB. Its dense 2-GiB case timed out with only
about 1,500 pods processed; that is not an OOM or a completed comparison.

Runtime versions differ (legacy Go 1.23.11, new Go 1.26.4), and shared-host
load/page-cache ownership varies. These are actual-image observations, not a
controlled attribution of every saving to one algorithm. Peaks are cumulative
and include profile/sampler overhead; independent component maxima must not
be added together.
The earlier `c9fa...` image completed moderate/dense runs at 472/1198 MiB
for eBPF and 368/1388 MiB for native nftables. Those separate retained runs
demonstrate variation; they do not erase the recovery-image failure.

## Earlier native dense-policy limitation

The earlier recovery-image native fallback replaced and verified the whole owned table.
The recovery-image dense ten-round run allocated about 33.45 GiB cumulatively.
Recorded applies took 45.3-60.9 seconds (the earlier image measured
44.9-52.9 seconds). This is also an availability limit: new workload
recognition or policy updates can wait behind a publication; the run does not
qualify sustained high-rate churn. Readback, shared-set construction and fingerprint
formatting are known hotspots. Recovery-image dense native charge was about
990 MiB after draining and 717 MiB after forced GC, with about 177.5 MiB live
heap. The earlier image retained over 1 GiB after GC; even its 120-second
natural idle did not justify a 768-MiB heavy-native reservation. This is why
the dense reservation is larger than the moderate eBPF reservation, despite
the same hard limit.
Budgets use cgroup `memory.current`/`memory.peak`, not live heap alone.

Earlier-image adjacent end-phase captures (about 0.8 seconds apart, not atomic) recorded
`HeapIdle - HeapReleased = 787.65 MiB`, cgroup anonymous memory of 990.38 MiB,
kernel memory of 61.09 MiB and socket charge of zero. These counters support
retained Go arena capacity, not a proven leak or a one-to-one resident-byte
attribution. The process-lifetime GC CPU fraction was about 0.97%; a 15-second
churn CPU profile sampled 10.64 CPU-seconds. The exact captures are
`nft-final-dense40/post-churn.heap.txt`, `final-post-gc.json` and
`churn.cpu.top.txt` under the evidence directory.

These are **conditional engineering budgets, not universal safe ceilings**.
Large metadata, more containers/ports, denser selectors, full traffic/conntrack,
larger node CPU counts, high publication rates or larger BPF flow maps require
remeasurement. One batch above the native 64-MiB budget fails explicitly and
closes the node guard; it is not split into weaker partial commits.

Evidence and exact inputs/binaries/profiles are retained under
`.kind/dual/scale/`: `recovery-1-report.txt`, `recovery-1-comparison.json`,
`recovery-1-cpu2-investigation.txt`, `recovery-1-final-cpu4-report.txt` and
per-case Docker states, API convergence records, cgroup events/statistics and
pprof profiles. The earlier batch is `report.txt` / `final-comparison.json`.
No sustained goroutine growth was evident in these bounded runs; they do not
prove absence of slow leaks.
