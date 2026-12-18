package main

import (
	"github.com/Azure/azure-container-networking/npm/v3/internal/controller"
	corev1 "k8s.io/api/core/v1"
)

// Original-scope overrides are local maintenance inputs, never writes to the Kubernetes Node or CNI.
func cleanupScope(node *corev1.Node, options options) *corev1.Node {
	if options.operation != operationCleanup || len(options.cleanupCIDRs) == 0 {
		return node
	}
	scoped := node.DeepCopy()
	scoped.Spec.PodCIDRs = make([]string, 0, len(options.cleanupCIDRs))
	for _, prefix := range options.cleanupCIDRs {
		scoped.Spec.PodCIDRs = append(scoped.Spec.PodCIDRs, prefix.String())
	}
	scoped.Spec.PodCIDR = scoped.Spec.PodCIDRs[0]
	delete(scoped.Annotations, controller.LocalPodCIDRsAnnotation)
	return scoped
}
