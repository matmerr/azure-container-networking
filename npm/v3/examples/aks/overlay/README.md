# Isolated AKS Overlay qualification

This overlay targets only the tainted `npperf` user pool, not the system pool.
It is a profiling fixture, not whole-cluster enforcement or AKS conformance.
Use Azure CNI Overlay with the Azure dataplane and no existing policy provider.
The host must satisfy the eBPF backend's kernel, cgroup-v2, BTF, bpffs and
host-netfilter requirements. Confirm the actual kube-proxy mode and packet
path before retaining the inherited iptables/path assertions.

The pool must have `npm-v3-perf=true:NoSchedule`. Add a local outer Kustomize
overlay referencing this directory and override `npm-v3` with an authenticated,
digest-pinned registry image. This overlay deliberately leaves that registry
choice to the operator.

AKS Overlay may not publish `Node.spec.podCIDRs`. Before first agent startup,
read the authoritative per-node allocation and verify distinct ranges, actual
routes and existing pod IPs. Configure only the selected nodes using the
generic `npm-v3.azure.com/local-pod-cidrs` annotation. Do not copy the whole
cluster pod subnet or modify Node spec/CNI configuration. The agent does not
read Azure allocation APIs; the annotation is a trusted operator assertion.
An invalid live edit quarantines that node. Node replacement needs renewed
qualification and configuration; scope changes need drained-node maintenance.
Keep new or replacement nodes unschedulable for protected workloads until their
scope is configured and the agent is ready. A startup refusal on an unguarded
node is not itself network isolation.

Diagnostics and pprof remain on `127.0.0.1:6060`; access each agent through
`kubectl --kubeconfig EXPLICIT_FILE -n kube-system port-forward pod/AGENT :6060`.
Collect CPU, forced-GC heap, allocation and goroutine profiles from both nodes,
with the exact matching binary, before load, during semantic policy/pod churn
and after cleanup. Go profiles exclude kernel BPF execution; these measurements
are not dataplane throughput or a memory-leak proof.

Keep cloud resources explicitly scoped and tagged with `SkipAutoDeleteTill`
(today plus two months), merging existing tags. The cluster and registry remain
billable until deliberately removed.

## Recorded run: 2026-12-04

AKS 1.36.5 in Sweden Central used Azure CNI Overlay, the Azure dataplane and
`networkPolicy=none`, with no Cilium networking. Two `Standard_D4s_v5` profiling
nodes ran the eBPF provider on Ubuntu 26.04.1 / `7.0.0-1020-azure`; one separate
system node did not run this provider. No CNI hooks or configuration changes
were made. The operator supplied verified per-node ranges through the generic
annotation because standard Node PodCIDRs were absent.

There were 308 successful scoped IPv4 TCP/UDP observations: 36 allow-only
checks before installing the provider, then 68 each for ingress, policy
deletion restoring access, independent egress and enforcement after churn.
Direct same/cross-node and Service paths were exercised; denied clients also
reached unrestricted canaries before and after each negative observation group.
This is not the upstream conformance suite or an AKS conformance claim.

The scale sequence added 20, 100 and 200 pause pods with matching counts of
distinct egress policies. All load pods shared **one additional policy class**;
this measures endpoint/rule scaling, not many unique classes. The 200-pod stage
had 104 local workloads per provider node, including four functional fixtures.

| Phase | Average agent process CPU, per node | Sampled Go HeapAlloc, per node |
| --- | --- | --- |
| 200 extra pods / 200 policies, steady | roughly 0.5-0.8 mCPU | 5.52-5.57 MiB |
| 600 semantic policy updates + 200-pod rolling replacement | roughly 44-48 mCPU | 5.79-5.85 MiB |
| Two post-cleanup quiet captures | roughly 0.8 mCPU | 2.71-4.24 MiB |

Process CPU uses `/proc` user+system tick deltas over the recorded collection
interval, including instrumentation and convergence gates. It is not
provider-versus-none overhead. Baseline/20-pod tick windows additionally included
post-profile GC and must not be compared directly with later tick windows.
Steady captures contain only two or three 10-ms ticks; one tick is about
0.27 mCPU over these intervals, so small differences are not meaningful trends.
The counters were read through temporary privileged, hostPID audit pods, which
were removed after profiling.
Go HeapAlloc was sampled after forced-GC heap collection; profile generation
also allocates. At 200 pods process RSS was 51.65-52.41 MiB; the separately
sampled, coarse `kubectl top` working set was 39-40 MiB. These are different
measurements, and Go heap excludes kernel BPF map allocations.

Churn lasted 244.475 seconds. Twelve separate 20-second CPU profiles per node
sampled 10.30 / 11.33 CPU seconds over 240 seconds (4.29% / 4.72% of one core).
Separate two-second traces and inter-window gaps mean this is not a continuous
profile; the last window includes a quiet tail after churn. The two agents
published 1,156 / 1,143 generations during the measured
phase; policy/pod events are not one-to-one with publications. Maximum sampled
last-apply duration was 12.13 / 12.56 ms; maximum sampled overall reconcile
duration was 92.46 / 59.71 ms. Neither is a latency percentile or bound.
All accepted captures had healthy gates, zero cumulative agent failures, zero
restarts and 51 goroutines per agent. Cleanup returned Go heap near its
2.50-3.96 MiB baseline without goroutine growth; retained RSS remained about
50-52 MiB, about 3-6 MiB above its 46.4-46.6 MiB baseline. The sampled retained
Go-heap diff points mainly to diagnostics JSON buffers and client request
copies, but does not explain that entire RSS gap. This short run is not a
memory-leak proof.

The churn-minus-before `alloc_space` profile on the first node recorded
1,537,764,230 bytes (1.43 GiB) of transient allocations, roughly 5-6 MiB/s over
the allocation-capture interval, which includes preparation and convergence
beyond the 244.475-second churn. Repeated policy reading /
selector conversion accounted for about 31.6% cumulatively; typed content
interning accounted for 6.3% flat and netlink parsing about 5.9% flat. The CPU
profile attributed about 35.9% cumulatively to compilation. These are identified
optimization targets, not retained-memory growth.

Two captures were rejected and retained: the initial 100-pod capture had
publication changes before sampling, and a quiet repeat overlapped a managed
security CronJob. That CronJob runs every ten minutes; recorded executions at
16:40 and 17:00 UTC explain potential background work around the rejected
captures. It was not disabled or modified. Accepted 100/200-pod CPU windows
were at 16:45/16:48; churn CPU sampling began after the 16:50 job completed.

Local evidence is under `.aks/matmerr-netpol-test-1/`: `summary.json`,
`profile-summary.txt`, functional observations, provenance and
`profiles/{baseline,pods-20,pods-100,pods-200,churn-200,quiescent,quiescent-repeat}`.
Each profile directory retains CPU, GC heap, allocation and goroutine profiles,
status samples, validity gates, process counters and generated `pprof -top`
reports. The matching binary is `npm-v3-agent` in that evidence directory.
