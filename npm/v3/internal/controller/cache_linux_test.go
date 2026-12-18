package controller

import (
	"context"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestCompactPodPreservesOnlyPolicyInputs(t *testing.T) {
	restart := corev1.ContainerRestartPolicyAlways
	original := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: "server", Namespace: "test", UID: "pod-uid", ResourceVersion: "1",
			Labels:      map[string]string{"app": "server"},
			Annotations: map[string]string{"large": "discard", "kubernetes.io/config.hash": "static-hash"},
		},
		Spec: corev1.PodSpec{
			NodeName: "node", Containers: []corev1.Container{{
				Name: "server", Image: "unused", Env: []corev1.EnvVar{{Name: "UNUSED", Value: "large"}},
				Ports: []corev1.ContainerPort{{Name: "http", ContainerPort: 8080}},
			}},
			InitContainers: []corev1.Container{{
				Name: "sidecar", RestartPolicy: &restart,
				Ports: []corev1.ContainerPort{{Name: "metrics", ContainerPort: 9090}},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.0.0.2"},
	}
	value, err := compactPod(original)
	if err != nil {
		t.Fatal(err)
	}
	pod := value.(*corev1.Pod)
	if pod.Spec.Containers[0].Image != "" || pod.Spec.Containers[0].Env != nil || len(pod.Annotations) != 1 {
		t.Fatal("unrelated API data retained")
	}
	if pod.Spec.Containers[0].Ports[0].Name != "http" || pod.Spec.InitContainers[0].RestartPolicy == nil {
		t.Fatal("named ports or restartable sidecar metadata lost")
	}
	pod.Labels["app"] = "changed"
	pod.Spec.Containers[0].Ports[0].ContainerPort = 9999
	if original.Labels["app"] != "server" || original.Spec.Containers[0].Ports[0].ContainerPort != 8080 {
		t.Fatal("compaction retained mutable input storage")
	}
}

func TestPodSemanticComparisonIgnoresUnrelatedUpdates(t *testing.T) {
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "server", UID: "uid", ResourceVersion: "1"}}
	updated := pod.DeepCopy()
	updated.ResourceVersion = "2"
	updated.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
	updated.Spec.Containers = nil
	old, err := compactPod(pod)
	if err != nil {
		t.Fatal(err)
	}
	next, err := compactPod(updated)
	if err != nil {
		t.Fatal(err)
	}
	if !sameResource(samePod)(old, next) {
		t.Fatal("resource version or readiness-only update triggers policy work")
	}
	changed := next.(*corev1.Pod)
	changed.Status.PodIP = "10.0.0.3"
	if sameResource(samePod)(old, changed) {
		t.Fatal("pod address update was ignored")
	}
}

func TestInformerSourceInitialSyncAndCancellation(t *testing.T) {
	client := fake.NewSimpleClientset(
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node"}, Spec: corev1.NodeSpec{PodCIDRs: []string{"10.244.0.0/24"}}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "test"}},
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "server", Namespace: "test"}, Spec: corev1.PodSpec{NodeName: "node"}},
	)
	source, err := NewInformerSource(client, "node")
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if startErr := source.Start(ctx); startErr != nil {
		t.Fatal(startErr)
	}
	resources, node, err := source.Resources()
	if err != nil {
		t.Fatal(err)
	}
	if len(resources.Pods) != 1 || len(resources.Namespaces) != 1 || len(node.PodCIDRs) != 1 {
		t.Fatalf("incomplete initial snapshot: %+v, %+v", resources, node)
	}
	source.Close()
}
