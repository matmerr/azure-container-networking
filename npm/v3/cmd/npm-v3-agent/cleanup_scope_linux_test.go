package main

import (
	"errors"
	"io"
	"net/netip"
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/controller"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestOriginalScopeOnlyOverridesLocalDrainedCleanupInputs(t *testing.T) {
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{
		controller.LocalPodCIDRsAnnotation: "10.244.2.0/24",
	}}, Spec: corev1.NodeSpec{PodCIDRs: []string{"10.244.2.0/24"}}}
	original := netip.MustParsePrefix("10.244.0.0/24")
	o := options{operation: operationCleanup, cleanupCIDRs: []netip.Prefix{original}}
	scoped := cleanupScope(node, o)
	prefixes, err := controller.LocalPodCIDRs(scoped)
	if err != nil || len(prefixes) != 1 || prefixes[0] != original {
		t.Fatalf("original scope not usable: %v %v", prefixes, err)
	}
	if node.Spec.PodCIDRs[0] != "10.244.2.0/24" || node.Annotations[controller.LocalPodCIDRsAnnotation] != "10.244.2.0/24" {
		t.Fatal("maintenance modified live Node inputs")
	}
	args := []string{
		"--node-name=local", "--dataplane=nftables", "--exclusive-pod-cidrs", "--netfilter-path",
		"--cleanup-pod-cidr=10.244.0.0/24",
	}
	if _, err := parseOptions(args, io.Discard); !errors.Is(err, errOptions) {
		t.Fatal("runtime scope override accepted", err)
	}
}
