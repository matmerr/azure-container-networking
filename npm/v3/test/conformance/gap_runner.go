package conformance

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	flow "github.com/Azure/go-workflow"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
)

type GapOptions struct {
	Kubeconfig         string
	ExpectedServer     string
	ExpectedClusterUID string
	ProviderEvidence   string
	ReportDirectory    string
	Family             string
	Disposable         bool
}

type GapProfileResult struct {
	Category   string `json:"category"`
	Passed     bool   `json:"passed"`
	Cases      int    `json:"cases"`
	Assertions int    `json:"assertions"`
}

type GapReport struct {
	Passed            bool               `json:"verified_run_passed"`
	Scope             string             `json:"scope"`
	PolicyAPI         string             `json:"policy_api"`
	Family            string             `json:"ip_family"`
	RunID             string             `json:"run_id"`
	Server            string             `json:"server"`
	ClusterUID        string             `json:"cluster_uid"`
	ProviderEvidence  string             `json:"provider_operator_assertion"`
	Nodes             []string           `json:"nodes"`
	Started           time.Time          `json:"started"`
	Finished          time.Time          `json:"finished"`
	Inventory         []GapScenario      `json:"inventory"`
	Cases             []GapCaseResult    `json:"cases"`
	Profiles          []GapProfileResult `json:"profiles"`
	Pods              []GapPodRecord     `json:"pod_incarnations"`
	WorkflowError     string             `json:"workflow_error,omitempty"`
	VerificationError string             `json:"verification_error,omitempty"`
	CleanupError      string             `json:"cleanup_error,omitempty"`
	Artifacts         map[string]string  `json:"artifact_sha256"`
}

// RunGaps supplements the pinned upstream suites; it never installs policy APIs or networking.
func RunGaps(ctx context.Context, options GapOptions) (*GapReport, error) {
	if err := validateGapOptions(options); err != nil {
		return nil, err
	}
	if err := validateGapInventory(); err != nil {
		return nil, err
	}
	config, err := Config(options.Kubeconfig)
	if err != nil {
		return nil, err
	}
	if config.Host != options.ExpectedServer {
		return nil, fmt.Errorf("%w: gap cluster server mismatch", ErrPrerequisites)
	}
	client, err := kubernetes.NewForConfig(config)
	if err != nil {
		return nil, gapWrap("create gap Kubernetes client", err)
	}
	if err := os.Mkdir(options.ReportDirectory, 0o700); err != nil {
		return nil, fmt.Errorf("require fresh gap report directory: %w", err)
	}
	runID := strings.ToLower(rand.Text()[:12])
	fixture := &gapFixture{
		client: client, config: config, runID: runID, family: options.Family,
		clientNS: "npm-v3-gaps-" + runID + "-client", targetNS: "npm-v3-gaps-" + runID + "-target",
		namespaces: make(map[string]types.UID), pods: make(map[string]*corev1.Pod),
	}
	report := newGapReport(options, runID)
	runContext, stopRun := context.WithTimeout(ctx, 20*time.Minute)
	runErr := executeGapWorkflow(runContext, options, report, fixture)
	stopRun()
	// A cancelled workflow may not schedule its Always step; cleanup still has a detached deadline.
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Minute)
	cleanupErr := fixture.cleanup(cleanupCtx)
	cancel()
	verificationErr := VerifyGapCases(report.Cases)
	report.Finished, report.Pods = time.Now().UTC(), fixture.records
	report.Profiles = gapProfileResults(report)
	report.WorkflowError, report.CleanupError, report.VerificationError = gapErrorText(runErr), gapErrorText(cleanupErr), gapErrorText(verificationErr)
	result := errors.Join(runErr, cleanupErr, verificationErr)
	report.Passed = result == nil
	return report, errors.Join(result, writeGapReport(options.ReportDirectory, report, fixture))
}

func validateGapOptions(options GapOptions) error {
	if !options.Disposable || options.ExpectedServer == "" || options.ExpectedClusterUID == "" || strings.TrimSpace(options.ProviderEvidence) == "" {
		return fmt.Errorf("%w: explicit disposable cluster, API server, cluster UID and provider evidence required", ErrPrerequisites)
	}
	if options.Family != gapIPv4 && options.Family != gapIPv6 {
		return fmt.Errorf("%w: gap IP family must be ipv4 or ipv6", ErrPrerequisites)
	}
	if !filepath.IsAbs(options.Kubeconfig) || !filepath.IsAbs(options.ReportDirectory) {
		return fmt.Errorf("%w: gap kubeconfig and report directory must be absolute", ErrPrerequisites)
	}
	return nil
}

func newGapReport(options GapOptions, runID string) *GapReport {
	report := &GapReport{
		Scope:     "extended built-in NetworkPolicy traffic contracts; separate normative, lifecycle and NAT profiles; topology-scoped evidence, not certification",
		PolicyAPI: gapPolicyAPI, Family: options.Family, RunID: runID, Server: options.ExpectedServer,
		ClusterUID: options.ExpectedClusterUID, ProviderEvidence: options.ProviderEvidence,
		Started: time.Now().UTC(), Inventory: GapInventory(),
	}
	for _, scenario := range report.Inventory {
		report.Cases = append(report.Cases, GapCaseResult{ID: scenario.ID, State: "not_run"})
	}
	return report
}

func executeGapWorkflow(ctx context.Context, options GapOptions, report *GapReport, fixture *gapFixture) error {
	cluster := flow.Func("verify-explicit-gap-cluster-and-capacity", func(ctx context.Context) error {
		topology := &CoreRunReport{}
		err := prepareCoreCluster(ctx, CoreOptions{
			Kubeconfig: options.Kubeconfig, ExpectedServer: options.ExpectedServer,
			ExpectedClusterUID: options.ExpectedClusterUID, Mode: coreFull,
		}, topology)
		if err != nil {
			return err
		}
		report.Nodes, fixture.nodes = topology.Nodes, topology.Nodes
		if err := gapCapacity(ctx, fixture.client, topology.Nodes); err != nil {
			return err
		}
		return gapGlobalPolicyConflicts(ctx, fixture)
	})
	setup := flow.Func("create-owned-gap-fixtures", fixture.create)
	execute := flow.Func("execute-all-gap-cases", func(ctx context.Context) error {
		return runGapCases(ctx, fixture, report)
	})
	cleanup := flow.Func("cleanup-owned-gap-fixtures", func(ctx context.Context) error {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Minute)
		defer cancel()
		return fixture.cleanup(cleanupCtx)
	})
	workflow := &flow.Workflow{SkipAsError: true, DontPanic: true}
	workflow.Add(flow.Step(cluster), flow.Step(setup).DependsOn(cluster), flow.Step(execute).DependsOn(setup),
		flow.Step(cleanup).DependsOn(execute).When(flow.Always))
	runErr := workflow.Do(ctx)
	for _, step := range []flow.Steper{cluster, setup, execute, cleanup} {
		if status := workflow.StateOf(step).GetStatus(); status != flow.Succeeded {
			runErr = errors.Join(runErr, fmt.Errorf("%w: gap step %s status %s", ErrGapCoverage, step, status))
		}
	}
	return runErr
}

func runGapCases(ctx context.Context, fixture *gapFixture, report *GapReport) error {
	var failures []error
	for index := range report.Inventory {
		spec, result := &report.Inventory[index], &report.Cases[index]
		if err := ctx.Err(); err != nil {
			return errors.Join(append(failures, err)...)
		}
		result.Started, fixture.current = time.Now().UTC(), result
		err := runGapCase(ctx, fixture, spec)
		result.Finished = time.Now().UTC()
		if err == nil {
			err = verifyGapAssertions(result, spec.Assertions)
		}
		result.State, result.Error = corePassed, gapErrorText(err)
		if err != nil {
			result.State = "failed"
			failures = append(failures, fmt.Errorf("%s: %w", spec.ID, err))
		}
	}
	fixture.current = nil
	return errors.Join(failures...)
}

func runGapCase(ctx context.Context, fixture *gapFixture, spec *GapScenario) error {
	if err := fixture.reset(ctx); err != nil {
		return err
	}
	if err := fixture.checkIdentity(ctx); err != nil {
		return err
	}
	handler, exists := gapHandlers()[spec.ID]
	if !exists {
		return fmt.Errorf("%w: no handler for gap scenario %q", ErrGapCoverage, spec.ID)
	}
	return errors.Join(handler(ctx, fixture), fixture.checkIdentity(ctx))
}

func gapCapacity(ctx context.Context, client kubernetes.Interface, nodes []string) error {
	pods, err := client.CoreV1().Pods("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return gapWrap("list node capacity consumers", err)
	}
	for index, name := range nodes[:2] {
		node, err := client.CoreV1().Nodes().Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return gapWrap("read fixture node capacity", err)
		}
		used := int64(0)
		for podIndex := range pods.Items {
			pod := &pods.Items[podIndex]
			if pod.Spec.NodeName == name && pod.Status.Phase != corev1.PodSucceeded && pod.Status.Phase != corev1.PodFailed {
				used++
			}
		}
		needed := int64(4)
		if index == 1 {
			needed = 3
		}
		capacity := node.Status.Allocatable.Pods().Value()
		if capacity-used < needed {
			return fmt.Errorf("%w: node %s has %d free pod slots; require %d including headroom", ErrPrerequisites, name, capacity-used, needed)
		}
	}
	return nil
}

func gapGlobalPolicyConflicts(ctx context.Context, fixture *gapFixture) error {
	client, err := dynamic.NewForConfig(fixture.config)
	if err != nil {
		return gapWrap("create policy collision client", err)
	}
	for _, resource := range []schema.GroupVersionResource{
		{Group: "policy.networking.k8s.io", Version: "v1beta1", Resource: "clusternetworkpolicies"},
		{Group: "policy.networking.k8s.io", Version: "v1alpha2", Resource: "clusternetworkpolicies"},
		{Group: "policy.networking.k8s.io", Version: "v1alpha1", Resource: "adminnetworkpolicies"},
		{Group: "policy.networking.k8s.io", Version: "v1alpha1", Resource: "baselineadminnetworkpolicies"},
	} {
		list, err := client.Resource(resource).List(ctx, metav1.ListOptions{})
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return gapWrap("inspect cluster policy collisions", err)
		}
		if len(list.Items) != 0 {
			return fmt.Errorf("%w: cluster policy %s may interfere with gap fixtures", ErrPrerequisites, resource.Resource)
		}
	}
	return nil
}

func gapProfileResults(report *GapReport) []GapProfileResult {
	var profiles []GapProfileResult
	indices := make(map[string]int)
	for index := range report.Inventory {
		spec := &report.Inventory[index]
		position, exists := indices[spec.Category]
		if !exists {
			position = len(profiles)
			indices[spec.Category] = position
			profiles = append(profiles, GapProfileResult{Category: spec.Category, Passed: true})
		}
		profile := &profiles[position]
		profile.Cases++
		profile.Assertions += len(spec.Assertions)
		profile.Passed = profile.Passed && report.Cases[index].State == corePassed &&
			report.Cases[index].Error == "" && verifyGapAssertions(&report.Cases[index], spec.Assertions) == nil
	}
	return profiles
}

func gapErrorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func writeGapReport(directory string, report *GapReport, fixture *gapFixture) error {
	fixtures := struct {
		Pods     []GapPodRecord               `json:"pod_incarnations"`
		Policies []networkingv1.NetworkPolicy `json:"stored_policy_objects"`
	}{fixture.records, fixture.policies}
	report.Artifacts = make(map[string]string)
	for name, object := range map[string]any{"cases.json": report.Cases, "fixtures.json": fixtures} {
		data, err := json.MarshalIndent(object, "", "  ")
		if err != nil {
			return gapWrap("encode gap artifact", err)
		}
		data = append(data, '\n')
		if err := os.WriteFile(filepath.Join(directory, name), data, 0o600); err != nil {
			return gapWrap("write gap artifact", err)
		}
		sum := sha256.Sum256(data)
		report.Artifacts[name] = hex.EncodeToString(sum[:])
	}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return gapWrap("encode gap evidence", err)
	}
	return gapWrap("write gap evidence", os.WriteFile(filepath.Join(directory, "evidence.json"), append(data, '\n'), 0o600))
}
