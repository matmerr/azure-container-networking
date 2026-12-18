package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/controller"
	"github.com/Azure/azure-container-networking/npm/v3/internal/nftables"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
)

func TestBackendSelectionRequiresExplicitGuarantees(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want error
	}{
		{"unconfirmed-ebpf", []string{"--dataplane=ebpf"}, errPodCIDRs},
		{"partial-ebpf-confirmation", []string{"--dataplane=ebpf", "--exclusive-pod-cidrs", "--ebpf-netfilter-path"}, errEBPFPath},
		{"unsupported-ipvs", []string{"--dataplane=ebpf", "--exclusive-pod-cidrs", "--ebpf-netfilter-path", "--ebpf-service-proxy=ipvs"}, errEBPFPath},
		{"confirmed-ebpf-iptables", []string{"--dataplane=ebpf", "--exclusive-pod-cidrs", "--ebpf-netfilter-path", "--ebpf-service-proxy=iptables"}, nil},
		{"confirmed-ebpf-nftables", []string{"--dataplane=ebpf", "--exclusive-pod-cidrs", "--ebpf-netfilter-path", "--ebpf-service-proxy=nftables"}, nil},
		{"unknown-backend", []string{"--dataplane=automatic"}, errDataplane},
		{"removed-iptables", []string{"--dataplane=iptables"}, errDataplane},
		{"unconfirmed-nftables", []string{"--dataplane=nftables"}, errPodCIDRs},
		{"partial-nftables", []string{"--dataplane=nftables", "--exclusive-pod-cidrs"}, errPodCIDRs},
		{"confirmed-nftables", []string{"--dataplane=nftables", "--exclusive-pod-cidrs", "--netfilter-path"}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseOptions(append([]string{"--node-name=test-node"}, tc.args...), io.Discard)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestAgentNativeNFTablesConfigurationSatisfiesBackendContract(t *testing.T) {
	node := &corev1.Node{Spec: corev1.NodeSpec{PodCIDRs: []string{"10.244.0.0/24"}}}
	prefixes, err := controller.LocalPodCIDRs(node)
	if err != nil {
		t.Fatal(err)
	}
	backend, err := nftables.NewDriver(nftables.Config{
		Owner: "npmv3", LocalPodCIDRs: prefixes,
		ExclusiveLocalPodCIDRs: true, NetfilterPathGuaranteed: true,
	})
	if err != nil {
		t.Fatalf("agent configuration rejected by real backend: %v", err)
	}
	if backend.Name() != "nftables" {
		t.Fatal("wrong native backend selected")
	}
}

func TestCleanupRequiresVerifiedDrain(t *testing.T) {
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "local"}}
	client := fake.NewClientset()
	if err := verifyDrained(t.Context(), client, node, true); !errors.Is(err, errMaintenance) {
		t.Fatal(err)
	}
	node.Spec.Unschedulable = true
	if err := verifyDrained(t.Context(), client, node, false); !errors.Is(err, errMaintenance) {
		t.Fatal(err)
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "protected", Namespace: "default"},
		Spec:       corev1.PodSpec{NodeName: "local"}, Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	if _, err := client.CoreV1().Pods("default").Create(t.Context(), pod, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := verifyDrained(t.Context(), client, node, true); !errors.Is(err, errMaintenance) {
		t.Fatal(err)
	}
	if err := client.CoreV1().Pods("default").Delete(t.Context(), pod.Name, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := verifyDrained(t.Context(), client, node, true); err != nil {
		t.Fatal(err)
	}
}

func TestAgentEBPFConfigurationRequiresLocalPodRanges(t *testing.T) {
	o := options{flows: 1024, ebpfNetfilterPath: true, serviceProxy: "iptables"}
	if _, err := ebpfConfiguration(&corev1.Node{}, o, "/sys/fs/cgroup/pods"); !errors.Is(err, errOptions) {
		t.Fatalf("missing node PodCIDRs accepted: %v", err)
	}
	node := &corev1.Node{Spec: corev1.NodeSpec{PodCIDRs: []string{"10.244.0.0/24", "fd00:10:244::/64"}}}
	config, err := ebpfConfiguration(node, o, "/sys/fs/cgroup/pods")
	if err != nil {
		t.Fatal(err)
	}
	if len(config.PodCIDRs) != 2 || !config.HostNetfilterPath || config.ServiceProxyMode != "iptables" {
		t.Fatalf("eBPF path contract lost: %+v", config)
	}
}

func TestStateLockExcludesAnotherWriterAndReleases(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "state")
	first, err := lockState(directory)
	if err != nil {
		t.Fatal(err)
	}
	release := sync.OnceValue(first.Close)
	t.Cleanup(func() {
		if releaseErr := release(); releaseErr != nil {
			t.Error(releaseErr)
		}
	})
	second, err := lockState(directory)
	if second != nil {
		second.Close()
		t.Fatal("second writer acquired the agent lock")
	}
	if !errors.Is(err, errLocked) {
		t.Fatalf("second writer: %v", err)
	}
	if releaseErr := release(); releaseErr != nil {
		t.Fatal(releaseErr)
	}
	third, err := lockState(directory)
	if err != nil {
		t.Fatalf("lock was not released: %v", err)
	}
	if err := third.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestLocalNodeRejectsPermanentAPIErrorsWithoutRetries(t *testing.T) {
	resource := schema.GroupResource{Resource: "nodes"}
	cases := []error{
		apierrors.NewNotFound(resource, "missing"),
		apierrors.NewForbidden(resource, "forbidden", os.ErrPermission),
		apierrors.NewUnauthorized("denied"),
	}
	for _, expected := range cases {
		t.Run(expected.Error(), func(t *testing.T) {
			client := fake.NewClientset()
			calls := 0
			client.PrependReactor("get", "nodes", func(clienttesting.Action) (bool, runtime.Object, error) {
				calls++
				return true, nil, expected
			})
			if _, err := localNode(context.Background(), client, "test-node"); !errors.Is(err, expected) {
				t.Fatalf("got %v, want %v", err, expected)
			}
			if calls != 1 {
				t.Fatalf("retried a permanent API error %d times", calls)
			}
		})
	}
}
