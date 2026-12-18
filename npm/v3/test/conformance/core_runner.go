package conformance

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	flow "github.com/Azure/go-workflow"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

type CoreOptions struct {
	Binary, Kubeconfig, ExpectedServer, ProviderEvidence, ReportDirectory string
	ExpectedClusterUID                                                    string
	Mode                                                                  string
	Disposable                                                            bool
	AllowSingleNode                                                       bool
}

type CoreRunReport struct {
	Passed            bool              `json:"verified_run_passed"`
	Scope             string            `json:"scope"`
	Mode              string            `json:"mode"`
	SelectedCases     int               `json:"selected_cases"`
	InventoryTotal    int               `json:"inventory_total"`
	SingleNode        bool              `json:"topology_single_node"`
	CrossNodeRequired bool              `json:"cross_node_per_case_required"`
	Version           string            `json:"kubernetes_version"`
	BinarySHA256      string            `json:"binary_sha256"`
	Server            string            `json:"server"`
	ClusterUID        string            `json:"cluster_namespace_uid"`
	Nodes             []string          `json:"ready_schedulable_linux_nodes"`
	ProviderEvidence  string            `json:"provider_operator_assertion"`
	Focus             string            `json:"focus"`
	Expected          []string          `json:"expected_cases"`
	Started           time.Time         `json:"started"`
	Finished          time.Time         `json:"finished"`
	ProcessError      string            `json:"process_error,omitempty"`
	VerificationError string            `json:"verification_error,omitempty"`
	WorkflowError     string            `json:"workflow_error,omitempty"`
	Coverage          *CoreCoverage     `json:"coverage"`
	Artifacts         map[string]string `json:"artifact_sha256"`
	Placements        []CorePlacement   `json:"pod_placements"`
}

// RunCore uses independent binary/cluster prerequisites before permitting upstream workload mutation.
func RunCore(ctx context.Context, options CoreOptions) (*CoreRunReport, error) {
	focus, err := validateCoreOptions(options)
	if err != nil {
		return nil, err
	}
	if err := os.Mkdir(options.ReportDirectory, 0o700); err != nil {
		return nil, fmt.Errorf("require fresh core report directory: %w", err)
	}
	report := &CoreRunReport{
		Scope:   "live Kubernetes core NetworkPolicy e2e; topology-scoped evidence, not proof of complete spec compliance",
		Version: CoreVersion, Server: options.ExpectedServer, ProviderEvidence: options.ProviderEvidence, Focus: focus,
		Mode: options.Mode, InventoryTotal: 50,
		CrossNodeRequired: options.Mode == coreFull && !options.AllowSingleNode,
	}
	staged := options
	staged.Binary = filepath.Join(options.ReportDirectory, "e2e.test")
	binary := flow.Func("verify-pinned-core-binary-and-inventory", func(ctx context.Context) error {
		if err := copyCoreBinary(options.Binary, staged.Binary); err != nil {
			return err
		}
		var err error
		report.BinarySHA256, report.Expected, err = prepareCoreBinary(ctx, staged.Binary, focus)
		report.SelectedCases = len(report.Expected)
		return err
	})
	cluster := flow.Func("verify-explicit-disposable-cluster", func(ctx context.Context) error {
		return prepareCoreCluster(ctx, options, report)
	})
	execute := flow.Func("execute-and-reconcile-core-e2e", func(ctx context.Context) error {
		return executeCore(ctx, staged, report)
	})
	workflow := &flow.Workflow{SkipAsError: true, DontPanic: true}
	workflow.Add(flow.Steps(binary, cluster), flow.Step(execute).DependsOn(binary, cluster))
	runErr := workflow.Do(ctx)
	for _, step := range []flow.Steper{binary, cluster, execute} {
		if status := workflow.StateOf(step).GetStatus(); status != flow.Succeeded {
			runErr = errors.Join(runErr, fmt.Errorf("%w: step %s status %s", ErrCoreCoverage, step, status))
		}
	}
	report.Passed = runErr == nil && report.Coverage != nil && report.Coverage.Passed
	if runErr != nil {
		report.WorkflowError = runErr.Error()
	}
	report.Scope = coreScope(report)
	return report, errors.Join(runErr, writeCoreReport(options.ReportDirectory, report))
}

func coreScope(report *CoreRunReport) string {
	scope := fmt.Sprintf("%s subset: %d of %d Kubernetes %s Netpol cases; not conformance certification",
		report.Mode, report.SelectedCases, report.InventoryTotal, CoreVersion)
	switch {
	case report.SingleNode:
		scope += "; single-node only, no cross-node coverage"
	case len(report.Placements) == 0:
		scope += "; actual pod placement unobserved"
	default:
		scope += "; per-case pod placement recorded, finite topology coverage only"
	}
	return scope
}

func validateCoreOptions(options CoreOptions) (string, error) {
	if runtime.GOOS != coreLinux || runtime.GOARCH != "amd64" {
		return "", fmt.Errorf("%w: the pinned core executable requires linux/amd64", ErrPrerequisites)
	}
	if !options.Disposable || strings.TrimSpace(options.ProviderEvidence) == "" || options.ExpectedServer == "" || options.ExpectedClusterUID == "" {
		return "", fmt.Errorf("%w: explicit disposable-cluster confirmation, server, cluster UID and provider evidence required", ErrPrerequisites)
	}
	for name, path := range map[string]string{"binary": options.Binary, "kubeconfig": options.Kubeconfig, "report directory": options.ReportDirectory} {
		if !filepath.IsAbs(path) {
			return "", fmt.Errorf("%w: %s must be an absolute path", ErrPrerequisites, name)
		}
	}
	switch options.Mode {
	case coreFull:
		return "Netpol", nil
	case "smoke":
		return coreSmoke, nil
	default:
		return "", fmt.Errorf("%w: core mode must be full or smoke", ErrPrerequisites)
	}
}

func copyCoreBinary(source, destination string) error {
	input, err := os.Open(source)
	if err != nil {
		return fmt.Errorf("open source core binary: %w", err)
	}
	output, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o500)
	if err != nil {
		return errors.Join(fmt.Errorf("create private core binary: %w", err), input.Close())
	}
	_, copyErr := io.Copy(output, input)
	return errors.Join(copyErr, input.Close(), output.Close())
}

func prepareCoreBinary(ctx context.Context, path, focus string) (digest string, cases []string, err error) {
	file, err := os.Open(path)
	if err != nil {
		return "", nil, fmt.Errorf("open core binary: %w", err)
	}
	hash := sha256.New()
	_, copyErr := io.Copy(hash, file)
	if closeErr := errors.Join(copyErr, file.Close()); closeErr != nil {
		return "", nil, fmt.Errorf("hash core binary: %w", closeErr)
	}
	digest = hex.EncodeToString(hash.Sum(nil))
	if digest != CoreSHA256 {
		return digest, nil, fmt.Errorf("%w: require pinned %s linux/amd64 e2e.test SHA256 %s, got %s", ErrPrerequisites, CoreVersion, CoreSHA256, digest)
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	output, err := coreCommand(ctx, path, "--list-tests", "--ginkgo.focus=Netpol").Output()
	if err != nil {
		return digest, nil, fmt.Errorf("list pinned core cases: %w", err)
	}
	cases, err = coreInventory(string(output), focus)
	return digest, cases, err
}

func coreInventory(output, focus string) ([]string, error) {
	var cases []string
	all := make(map[string]bool)
	pattern, err := regexp.Compile(focus)
	if err != nil {
		return nil, fmt.Errorf("parse core focus: %w", err)
	}
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		_, suffix, found := strings.Cut(scanner.Text(), ": [sig-network] Netpol ")
		if !found {
			continue
		}
		name := "[sig-network] Netpol " + strings.TrimSpace(suffix)
		if all[name] {
			return nil, fmt.Errorf("%w: duplicate core inventory case %q", ErrCoreCoverage, name)
		}
		all[name] = true
		if pattern.MatchString(name) {
			cases = append(cases, name)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan core inventory: %w", err)
	}
	if len(all) != 50 || (focus == coreSmoke && len(cases) != 3) {
		return nil, fmt.Errorf("%w: pinned inventory expected 50 total/3 smoke, found %d total/%d selected", ErrCoreCoverage, len(all), len(cases))
	}
	slices.Sort(cases)
	return cases, nil
}

func prepareCoreCluster(ctx context.Context, options CoreOptions, report *CoreRunReport) error {
	config, err := Config(options.Kubeconfig)
	if err != nil {
		return err
	}
	if config.Host != options.ExpectedServer {
		return fmt.Errorf("%w: configured server %q differs from confirmed server %q", ErrPrerequisites, config.Host, options.ExpectedServer)
	}
	client, err := kubernetes.NewForConfig(config)
	if err != nil {
		return fmt.Errorf("create core preflight client: %w", err)
	}
	version, err := client.Discovery().ServerVersion()
	if err != nil {
		return fmt.Errorf("read core cluster version: %w", err)
	}
	if version.GitVersion != CoreVersion {
		return fmt.Errorf("%w: require cluster %s, got %s", ErrPrerequisites, CoreVersion, version.GitVersion)
	}
	namespaces, err := client.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("list core cluster namespaces: %w", err)
	}
	if namespaceErr := inspectCoreNamespaces(namespaces.Items, options.ExpectedClusterUID, report); namespaceErr != nil {
		return namespaceErr
	}
	nodes, err := client.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("list core cluster nodes: %w", err)
	}
	return inspectCoreNodes(nodes.Items, options, report)
}

func inspectCoreNamespaces(namespaces []corev1.Namespace, expectedUID string, report *CoreRunReport) error {
	for index := range namespaces {
		namespace := &namespaces[index]
		if coreTestNamespace(namespace.Name) {
			return fmt.Errorf("%w: preexisting test namespace %s", ErrPrerequisites, namespace.Name)
		}
		if namespace.Name == "kube-system" {
			report.ClusterUID = string(namespace.UID)
		}
	}
	if report.ClusterUID != expectedUID {
		return fmt.Errorf("%w: cluster UID %q differs from confirmed UID %q", ErrPrerequisites, report.ClusterUID, expectedUID)
	}
	return nil
}

func inspectCoreNodes(nodes []corev1.Node, options CoreOptions, report *CoreRunReport) error {
	for index := range nodes {
		node := &nodes[index]
		if readyCoreNode(node) {
			report.Nodes = append(report.Nodes, node.Name)
		}
	}
	slices.Sort(report.Nodes)
	report.SingleNode = len(report.Nodes) == 1
	if report.SingleNode && options.Mode == coreFull && !options.AllowSingleNode {
		return fmt.Errorf("%w: full mode requires two nodes or explicit single-node scope", ErrPrerequisites)
	}
	if report.ClusterUID == "" || len(report.Nodes) == 0 {
		return fmt.Errorf("%w: require cluster identity and a ready schedulable Linux node", ErrPrerequisites)
	}
	return nil
}

func readyCoreNode(node *corev1.Node) bool {
	if node.Spec.Unschedulable || node.Status.NodeInfo.OperatingSystem != coreLinux {
		return false
	}

	for _, taint := range node.Spec.Taints {
		if taint.Effect == corev1.TaintEffectNoSchedule || taint.Effect == corev1.TaintEffectNoExecute {
			return false
		}
	}
	for _, condition := range node.Status.Conditions {
		if condition.Type == corev1.NodeReady && condition.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

// The pinned suite uses separate framework basenames for TCP, UDP and SCTP.
func coreTestNamespace(name string) bool {
	for _, prefix := range []string{"netpol-", "udp-network-policy-", "sctp-network-policy-"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func executeCore(ctx context.Context, options CoreOptions, report *CoreRunReport) error {
	recorder, err := startCorePlacements(ctx, options)
	if err != nil {
		return err
	}
	defer recorder.Close()
	console, err := os.OpenFile(filepath.Join(options.ReportDirectory, "console.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create core console artifact: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, 55*time.Minute)
	defer cancel()
	// This private executable was SHA256-verified before the workflow allowed this step.
	command := coreCommand(ctx, options.Binary,
		"--ginkgo.focus="+report.Focus, "--ginkgo.timeout=54m",
		"--ginkgo.json-report="+filepath.Join(options.ReportDirectory, "ginkgo.json"),
		"--ginkgo.junit-report="+filepath.Join(options.ReportDirectory, "junit.xml"),
		"--kubeconfig="+options.Kubeconfig, "--provider=local",
		"--host="+options.ExpectedServer,
		"--dump-logs-on-failure=false", "--disable-log-dump=true",
		"--report-dir="+options.ReportDirectory, "--report-complete-ginkgo=true")
	command.Stdout, command.Stderr = console, console
	report.Started = time.Now().UTC()
	runErr := command.Run()
	report.Finished = time.Now().UTC()
	recorder.Close()
	report.Placements, err = recorder.snapshot()
	if runErr != nil {
		report.ProcessError = runErr.Error()
	}
	// Reconcile and retain failed runs too; process success alone is never coverage evidence.
	verificationErr := errors.Join(readCoreCoverage(options.ReportDirectory, report), verifyCorePlacements(report, options))
	if verificationErr != nil {
		report.VerificationError = verificationErr.Error()
	}
	return errors.Join(runErr, err, console.Close(), verificationErr, hashCoreArtifacts(options.ReportDirectory, report))
}

func hashCoreArtifacts(directory string, report *CoreRunReport) error {
	report.Artifacts = make(map[string]string)
	var failures []error
	for _, name := range []string{"console.log", "ginkgo.json", "junit.xml"} {
		file, err := os.Open(filepath.Join(directory, name))
		if err != nil {
			failures = append(failures, fmt.Errorf("open %s artifact: %w", name, err))
			continue
		}
		hash := sha256.New()
		_, copyErr := io.Copy(hash, file)
		if closeErr := errors.Join(copyErr, file.Close()); closeErr != nil {
			failures = append(failures, fmt.Errorf("hash %s artifact: %w", name, closeErr))
			continue
		}
		report.Artifacts[name] = hex.EncodeToString(hash.Sum(nil))
	}
	return errors.Join(failures...)
}

func readCoreCoverage(directory string, report *CoreRunReport) error {
	file, err := os.Open(filepath.Join(directory, "ginkgo.json"))
	if err != nil {
		report.VerificationError = err.Error()
		return fmt.Errorf("open core execution report: %w", err)
	}
	report.Coverage, err = VerifyCoreReport(file, report.Expected, report.Focus)
	if err != nil {
		report.VerificationError = err.Error()
	}
	return errors.Join(err, file.Close())
}

func writeCoreReport(directory string, report *CoreRunReport) error {
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return fmt.Errorf("encode core evidence: %w", err)
	}
	if err := os.WriteFile(filepath.Join(directory, "evidence.json"), append(data, '\n'), 0o600); err != nil {
		return fmt.Errorf("write core evidence: %w", err)
	}
	return nil
}
