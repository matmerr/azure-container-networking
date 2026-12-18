//go:build live

package conformance

import (
	"context"
	"encoding/json"
	"flag"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	api "sigs.k8s.io/network-policy-api/apis/v1beta1"
	"sigs.k8s.io/network-policy-api/conformance/tests"
	"sigs.k8s.io/network-policy-api/conformance/utils/suite"
)

var (
	kubeconfig       = flag.String("conformance-kubeconfig", "", "explicit disposable-cluster kubeconfig file")
	expectedServer   = flag.String("conformance-expected-server", "", "confirm the exact API server URL before any mutation")
	disposable       = flag.Bool("conformance-disposable-cluster", false, "confirm that upstream may create/delete cluster policies and test namespaces")
	providerEvidence = flag.String("conformance-provider-evidence", "",
		"describe deployed provider revision and how other policy enforcers were excluded (operator assertion, not verified by this harness)")
)

func TestPreflight(t *testing.T) {
	config, err := Config(*kubeconfig)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	report, err := Preflight(ctx, config)
	if report != nil {
		data, marshalErr := json.MarshalIndent(report, "", "  ")
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		t.Log(string(data))
	}
	if err != nil {
		t.Fatal(err)
	}
}

func TestUpstreamConformance(t *testing.T) {
	requireUpstreamOptIn(t)
	config, err := Config(*kubeconfig)
	if err != nil {
		t.Fatal(err)
	}
	if config.Host != *expectedServer {
		t.Fatalf("refusing cluster mismatch: config server=%q, confirmed server=%q", config.Host, *expectedServer)
	}
	preflightContext, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	report, err := Preflight(preflightContext, config)
	t.Logf("cluster prerequisite report: %+v", report)
	if err != nil {
		t.Fatal(err)
	}
	if _, inventoryErr := Inventory(); inventoryErr != nil {
		t.Fatal(inventoryErr)
	}
	scheme := runtime.NewScheme()
	if schemeErr := clientgoscheme.AddToScheme(scheme); schemeErr != nil {
		t.Fatal(schemeErr)
	}
	if installErr := api.Install(scheme); installErr != nil {
		t.Fatal(installErr)
	}
	c, err := client.New(config, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	clusterNamespace, err := clientset.CoreV1().Namespaces().Get(t.Context(), "kube-system", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("live evidence: mutation-start=%s server=%s cluster-namespace-uid=%s", time.Now().UTC().Format(time.RFC3339Nano), config.Host, clusterNamespace.UID)
	t.Logf("provider attribution (operator assertion only): %s", *providerEvidence)
	upstreamSuite := suite.New(suite.Options{
		Client: c, ClientSet: clientset, KubeConfig: *config,
		CleanupBaseResources: true, EnableAllSupportedFeatures: true,
	})
	t.Logf("effective upstream timeouts: %+v", upstreamSuite.TimeoutConfig)
	// Setup/Run call FailNow internally and must stay on the testing goroutine.
	upstreamSuite.Setup(t)
	logUpstreamPlacements(t, clientset)
	upstreamSuite.Run(t, tests.ConformanceTests)
}

func requireUpstreamOptIn(t *testing.T) {
	t.Helper()
	if flag.Lookup("test.count").Value.String() != "1" || testing.Short() ||
		flag.Lookup("test.skip").Value.String() != "" ||
		(flag.Lookup("test.run").Value.String() != "^TestUpstreamConformance$" && flag.Lookup("test.run").Value.String() != "") {
		t.Fatal("require -count=1, no -short/-skip, and either no -run or -run '^TestUpstreamConformance$'; stateful subtests cannot be filtered")
	}
	if !*disposable || *expectedServer == "" || *providerEvidence == "" {
		t.Fatal("live execution requires -conformance-disposable-cluster, -conformance-expected-server and -conformance-provider-evidence; deploy a CNP-capable provider first")
	}
}

func logUpstreamPlacements(t *testing.T, clientset kubernetes.Interface) {
	t.Helper()
	pods, err := clientset.CoreV1().Pods("").List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	placements := make(map[string]bool)
	for i := range pods.Items {
		pod := &pods.Items[i]
		if strings.HasPrefix(pod.Namespace, "network-policy-conformance-") && !pod.Spec.HostNetwork {
			t.Logf("placement: %s/%s node=%s ip=%s", pod.Namespace, pod.Name, pod.Spec.NodeName, pod.Status.PodIP)
			if pod.Spec.NodeName != "" {
				placements[pod.Spec.NodeName] = true
			}
		}
	}
	if len(placements) < 2 {
		t.Fatal("regular test pods do not span two nodes; cross-node coverage would be absent")
	}
}
