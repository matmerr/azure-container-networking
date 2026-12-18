# Native nftables backend

## API

```go
type Config struct {
    Owner                   string
    LocalPodCIDRs           []netip.Prefix
    ExclusiveLocalPodCIDRs  bool
    NetfilterPathGuaranteed bool
}

func NewDriver(Config) (dataplane.Lifecycle, error)
func Compile(Config, dataplane.State) (*Plan, error)
func (*Plan) Counts() Counts
```

`Plan` exposes native `Table`, `Chains`, `Sets`, and `Rules` for a memory
harness. Large identity memberships use compact internal integer slices, not
one `nft.SetElement` allocation per tuple; use `Counts` for complete element
accounting. `Compile` is pure and does not include the publication manifest.

The lifecycle name is `nftables`. The returned driver also implements
`dataplane.HandoffLifecycle`. All table/chain/set/manifest names are private
implementation details; callers must use the driver rather than manipulate
its objects.

## Lifecycle and ownership

- `NewDriver` validates and copies configuration without kernel access.
- `Inspect` performs only native netlink reads. Absent, compatible owned,
  incompatible owned, and unverifiable installations are distinct.
  `CleanupSafe` is true only after ownership/content verification for known
  schemas 1-4, including owned-incompatible installations. It is false for
  absent, foreign, modified, or unknown-schema installations.
  Verified compatible guards report coverage `closed`; published policy tables
  report `policy`. Absent or unverified installations report `none`.
  Foreign/ownership and compatibility classifications return nil error with
  evidence in `Installation.Detail`; transport/context failures return an
  error. Classification never authorizes `Open` or `Cleanup` of foreign state.
- Standalone `Open` atomically installs an unknown-pod guard when absent, or
  adopts a verified compatible installation without rewriting last-good policy.
- `OpenHandoff` **trusts the coordinator's fresh predecessor coverage assertion
  and exclusive writer lock**. It cannot verify another backend's enforcement.
  Compatible ownership alone is insufficient: predecessor coverage must be
  `closed` or `policy`, never `none` or an unspecified value.
  Only when the target is absent does it defer creating the table until the
  first successful atomic `Apply`. A present compatible target is adopted
  normally. The coordinator must retain predecessor enforcement until success.
- `Apply` publishes one atomic inet transaction. Initial installation,
  recovery from a closed guard,
  fingerprint/layout migration, unsupported shape changes and sufficiently
  large changes use full replacement. Ordinary membership and policy-class
  changes update only affected elements and the small rule/chain graph.
  IPv4 and IPv6, hooks, lookup objects, and the manifest commit together.
  Set-element messages are bounded without splitting that transaction or its
  single netlink datagram.
- `FailClosed` atomically replaces policy with the unknown-pod guard.
- If an externally deleted table is absent at fresh inspection, `Apply` and
  `FailClosed` recover by exclusively creating their complete policy/guard in
  one transaction. If a foreign table appears before commit, exclusive create
  aborts the transaction without changing that table. Existing but modified or
  foreign tables remain strict ownership failures.
- `Close` preserves enforcement. `Cleanup` re-reads ownership and requires
  matching backend, location, classification, version, and content fingerprint.
  It deletes only the exact owned table. Missing/foreign/modified manifests,
  extra objects, flowtables, and same-name foreign-family tables are never
  adopted, overwritten, or deleted.

The manifest binds an owner, schema version, configuration hash, and canonical
content hash. Adoption additionally checks base hooks, priority, policies,
direction/known-pod guards, dispatch contract, and exact local CIDR sets.
Kernel-assigned IDs and handles are not persistent identities. Inspection is
conservative if the kernel or library cannot decode existing objects.

Manifest schema **2** uses fixed-width `mark` metadata for 32-bit identity/name/
group fields and identity-map values. These storage types reserve no packet
mark bits. Generic `integer` metadata in schema 1 had no fixed nft
CLI width and could abort nft 1.0.x while dumping concatenated sets. Packet
keys, values, and policy semantics are unchanged.

Schema **3** replaced allocation-heavy string fingerprints with framed binary
set digests. Schema **4** retains that hashing and splits membership tuples
into per-group identity sets. This bounds kernel dump walks without expanding
identities into all their IP addresses. Schemas 2 and 3 remain adoptable only
after strict verification using their original layout/hash; the first new
publication atomically replaces them. Older drivers reject schema 4 rather
than silently downgrading. Schema 1 retains the explicit cleanup-only path.

There is a second nft 1.0.x parser defect: nested map-result expressions have
zero inferred width when consumed by a concatenated lookup. Identity loads
therefore materialize the result through a straight-line skb-mark save/load/
restore sequence. Every original mark bit is restored before any subsequent
expression can fail; no mark bits are reserved or exposed to other hooks.
Native packet tests verify unchanged marks on membership and named-port
success/failure paths, including zero and all-one marks. CLI dumps are
diagnostic, not a supported restore format: older nft cannot faithfully print
saved register values. All publication/restoration must use the native driver.

Schema-1 tables are verified as owned-incompatible with coverage `none` and
`CleanupSafe: true`, never
silently adopted or rewritten. Explicit `Cleanup` accepts an unchanged,
fingerprint-verified schema-1 installation; unknown schemas remain ineligible.
For upgrades, switch to another verified enforcer and clean up using the old
driver before upgrading, or explicitly clean up a freshly inspected legacy
installation while replacement enforcement remains live.

One serialized writer is required per owner/network namespace, including
inspection through publication/cleanup. The lifecycle coordinator's lock is
the serialization boundary; a manifest is not protection against a concurrent
privileged writer. Live local PodCIDR changes are refused. Restarting with new
CIDRs does not adopt the old configuration; an explicit migration is required.

## Enforcement and requirements

This package uses native Go netlink only, never iptables/ipset/nft subprocesses.
It requires Linux inet nftables, conntrack, concatenated sets/maps, verdict maps,
and `CAP_NET_ADMIN` in the target network namespace. The operator must guarantee
exclusive local PodCIDRs and traversal of host INPUT/FORWARD netfilter for all
pod traffic, including bridged/same-node traffic. No CNI layout is assumed.

The FORWARD path authorizes both local directions before returning. INPUT
checks only source-pod egress, exempting loopback and IPv6 ND types 133–136
with code 0 and hop limit 255. ND never exempts FORWARD. OUTPUT is host-exempt.
Known-pod rejection precedes established/related exemptions. Hooks run at
priority -10, after normal DNAT/conntrack and before the filter priority.
RETURN never overrides another base chain's DROP.

Peer discovery uses one global IP-to-identity map per family, compact
`(group, identity)` membership sets shared by policy classes, interval prefix sets, shared
`(name, identity, protocol, destination port)` tuples, and local address verdict
maps into shared class chains. Group membership never expands all peer IPs
into every group. ipBlock exceptions must already be compiled into residual
prefixes by the policy compiler.

**`FirstPacketIsolation` is false.** Packet source IPs are not authenticated
attachment identities. Unknown local-CIDR traffic is guarded, but IP reuse can
inherit stale known-pod policy or conntrack authorization. Established/related
connections are not revoked by policy updates. There is no conntrack purge,
workload attachment binding, bypass-path protection, or CNI hook.

## Fast publication and ownership proof

The backend retains a compact last-good plan, its verified kernel generation
and its manifest handle. A table-scoped netlink monitor follows mutation
notifications through generation barriers. Unrelated kube-proxy/firewall
tables do not invalidate a proven unchanged policy table. A touch to the owned
table, lost/overflowed notifications, unknown messages, generation gaps or wrap
force full content verification before trusting a new base.

Every delta carries `NFNL_BATCH_GENID`: a concurrent commit aborts the whole
transaction instead of applying changes to stale state. Benign generation
races are retried with fresh evidence, not silently accepted. A structural
delta creates dependency sets/chains, flushes only the small owned rule graph,
updates retained sets, retires obsolete dependencies, restores ordered rules
and replaces the manifest in that same transaction. The large unchanged
identity sets survive.

The listener is subscribed before an inspection snapshot and anchored by a
generation read. Large own transactions temporarily stop it to avoid flooding
its bounded receive queue; trusted acknowledgement, exact generation/manifest
checks and a fresh subscription establish the next cache. A manifest alone is
never ownership proof. On an uncertain acknowledgement, only a full content
inspection matching this process's exact pending digest authorizes recovery.
`Close` closes the subscription and joins its goroutine without removing policy.

In the measured 20k-peer / 813k-membership kernel fixture, two 30-sample runs
of small membership updates interleaved with unrelated-table commits measured
p50 218-447 ms and p99/max 275-839 ms. The standalone run peaked at about
202 MiB including a full integrity audit (3.08 s); the slower run was inside
the full kernel suite with different shared-host/process load. A separate
fresh-process reference-budget run peaked at about 239 MiB including audit.
Monitor-loss verification plus guard installation separately took
2.83-4.39 s, including the 1-GiB / Go-384-MiB profile. These are backend-only,
finite WSL2-kernel measurements, not
whole-agent memory or an end-to-end Kubernetes propagation guarantee.
Cold full publication remains much slower and sensitive to shared-host kernel
contention; do not transfer steady-state latency to startup or migration.
The first successful Apply after any closed guard also takes this full path:
the guard remains in force until that complete cold-class transaction commits.
Exact binaries/profiles and reference full-rebuild measurements are retained
under `.kind/perf-nft/`.

## Atomic publication budgets

The kernel's netlink send path rejects a datagram larger than `SO_SNDBUF - 32`.
Netfilter batch processing consumes one skb and aborts a batch missing END;
BEGIN/END are therefore **never split across datagrams**. Full replacement
uses the native library; generation-guarded deltas use a native netlink batch.
Each uses one `SendMessages` datagram, never partially committed chunks.

Before queueing, the driver computes a conservative encoded-size bound, limited
by `MaxAtomicBatchBytes` (64 MiB). Each publishing socket gets appropriately sized
send and receive buffers; the dependency tries `SO_SNDBUFFORCE`/
`SO_RCVBUFFORCE`, with ordinary per-socket options as a fallback. Actual kernel
buffer sizes are read back and checked before any write. ACK/echo receive sizing
includes skb accounting overhead and is bounded to 256 MiB requested size.
Linux normally doubles requested socket limits; these are limits, not eagerly
allocated memory. No sysctl or other socket is changed.

Missing buffer permissions or an oversized revision returns `ErrBatchBudget`
before programming. There is no partial publication or smaller-transaction
fallback. Large revisions require sufficient per-socket force-buffer permission,
normally supplied by the backend's required host `CAP_NET_ADMIN`. Read/inspection
sockets and small explicit cleanup operations do not enlarge socket buffers.
Inspection primes Linux's 32-KiB dump-payload allowance
using a read-only generation query and peek, avoiding the library's default
4-KiB multipart dump payloads for large membership sets. Inspection remains read-only and closes its sockets when its context is
canceled. Membership dumps decode directly into bounded compact integer
storage and retain full canonical content verification.

Protocol references:
[netlink send-size check](https://github.com/torvalds/linux/blob/v6.6/net/netlink/af_netlink.c),
[single-skb batch processing](https://github.com/torvalds/linux/blob/v6.6/net/netfilter/nfnetlink.c).

## Validation

```sh
go test -race ./internal/nftables
golangci-lint run ./internal/nftables/...

mkdir -p internal/nftables/.build
CGO_ENABLED=0 go test -c \
  -o internal/nftables/.build/nftables.test ./internal/nftables
docker run --rm --privileged --network none \
  -e NPM_NFTABLES_KERNEL_TEST=1 \
  -v "$PWD/internal/nftables/.build:/test:ro" \
  --entrypoint /test/nftables.test alpine:3.20 \
  -test.run TestKernel -test.v

# Optional node-local CPU/allocation/heap/goroutine profiles of the 20k regression:
docker run --rm --privileged --network none --memory 2g \
  -w /test -e GOMEMLIMIT=1536MiB \
  -e NPM_NFTABLES_KERNEL_TEST=1 -e NPM_NFTABLES_NFT_CLI_TEST=1 \
  -e NPM_NFTABLES_PROFILE_DIR=profiles \
  -v "$PWD/internal/nftables/.build:/test" \
  --entrypoint /test/nftables.test kindest/node:v1.34.0 \
  -test.run TestKernelTwentyThousandPodAtomicBatch -test.v \
  -test.cpuprofile=batch.cpu.pprof -test.memprofile=batch.mem.pprof

# Read-only nft CLI compatibility, with nftables v1.0.6 from this node image:
docker run --rm --privileged --network none \
  -e NPM_NFTABLES_KERNEL_TEST=1 -e NPM_NFTABLES_NFT_CLI_TEST=1 \
  -v "$PWD/internal/nftables/.build:/test:ro" \
  --entrypoint /test/nftables.test kindest/node:v1.34.0 \
  -test.run TestKernel -test.v
```

Every enabled kernel test enters an additional fresh network namespace before
opening netlink sockets; no host networking is modified. Explicitly enabled
tests fail, rather than skip, when namespace creation is unavailable. Ordinary
unit runs skip kernel tests. Coverage includes native dual-stack publication,
restart adoption, rollback of an invalid transaction, guard/cleanup, handoff,
universal prefixes, 2,500-entry chunked IPv6 maps, legacy-schema migration, and
foreign ownership refusal. The optional CLI regression runs `nft list tables`,
text table dumps, and JSON ruleset dumps against guarded and published tables;
the CLI is never used to program enforcement. A native packet regression also
verifies full skb-mark preservation across successful and failed identity/
named-port probes in an isolated loopback namespace. The 20k regression uses
80 local pods, 40k named-port tuples, and moderate/dense identity memberships
(13,333 / 813,293), verifies actual encoded datagrams against their budgets,
reproduces EMSGSIZE with an intentionally small socket, and checks that size/
budget failures leave the guard intact.

The explicit privileged recovery tests live in `recovery_linux_test.go`:
`TestKernelDeletedTableRecovery`, `TestKernelExistingForeignRecoveryRefusal`,
and `TestKernelForeignRecoveryCreateRace`. They use `NewDriver`'s native netlink
kernel, not the unit-test memory kernel. The race interceptor creates a real
foreign table in a separate native transaction between inspection and commit.
The test-only plan interpreter compares new-flow policy semantics with the
compiler oracle and checks host/ND/conntrack scopes. These are focused backend
tests, not Kubernetes conformance or full live traffic coverage.
