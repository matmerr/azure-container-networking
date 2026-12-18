# NPM v3 design constraints

- Remain CNI-agnostic. Do not add CNI hooks, chained CNI plugins, or changes to
  CNI configuration. Do not assume a particular CNI's interface layout.
- Keep cyclomatic complexity low. Separate validation, discovery, compilation,
  publication, and lifecycle handling into small, focused functions. The module
  lint configuration enforces a maximum Go function complexity of 15.
- Use explicit interfaces at architectural boundaries. Keep policy semantics
  independent of pluggable dataplanes, including eBPF and native nftables backends.
  Expose backend capabilities and limitations; never silently downgrade safety.
- Prefer Go generics for genuinely reusable, type-safe operations rather than
  reflection or unchecked type assertions in shared helpers.
- Keep code human-readable. Add concise one-line comments explaining
  architectural boundaries, ordering constraints, and non-obvious invariants;
  do not narrate self-explanatory statements.
- Keep pprof node-local and use CPU, allocation, heap, and goroutine profiles
  during scale and churn testing. Investigate sustained growth and hotspots.
- Do not claim conformance from compiler acceptance, skipped tests, or
  incomplete live coverage.
