// Package networkpolicy compiles a limited subset of Kubernetes ingress policies
// for stateless eBPF enforcement. Compilation is unprivileged; applying and
// detaching policies require Linux TCX support and BPF privileges.
//
// The package does not run a controller or manage pod networking. Callers own
// workload discovery, interface binding, and reconciliation.
package networkpolicy
