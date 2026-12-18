package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/Azure/azure-container-networking/npm/v3/internal/controller"
	"github.com/Azure/azure-container-networking/npm/v3/internal/datapath"
	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
	"github.com/Azure/azure-container-networking/npm/v3/internal/diagnostics"
	"github.com/Azure/azure-container-networking/npm/v3/internal/legacyiptables"
	"github.com/Azure/azure-container-networking/npm/v3/internal/lifecycle"
	"github.com/Azure/azure-container-networking/npm/v3/internal/nftables"
	"golang.org/x/sys/unix"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

var (
	errOptions       = errors.New("invalid agent options")
	errDataplane     = errors.New("dataplane must be ebpf or nftables; iptables is cleanup-only")
	errLocked        = errors.New("another node agent owns this state directory")
	errPodCIDRs      = errors.New("explicit exclusive PodCIDRs and a guaranteed host netfilter packet path are required")
	errEBPFPath      = errors.New("ebpf requires an explicit host netfilter packet-path guarantee and iptables or nftables Service proxy mode")
	errRelativeState = errors.New("state directory must be absolute")
	errHostNetwork   = errors.New("agent must run in the node's host network namespace")
	errMaintenance   = errors.New("cleanup requires --maintenance-drained and an unschedulable node without active regular pods")
)

const (
	dataplaneEBPF     = "ebpf"
	dataplaneNFTables = "nftables"
	operationCleanup  = "cleanup"
	operationInspect  = "inspect"
)

func wrap(operation string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", operation, err)
}

type options struct {
	nodeName, kubeconfig, pinPath, cgroupRoot, diagnostics, dataplane, stateDir string
	flows                                                                       uint
	blockRate, mutexRate                                                        int
	exclusivePodCIDRs, netfilterPath                                            bool
	ebpfNetfilterPath                                                           bool
	serviceProxy                                                                string
	operation                                                                   string
	maintenanceDrained                                                          bool
	cleanupCIDRs                                                                []netip.Prefix
}

func main() {
	if err := run(os.Args[1:]); err != nil && !errors.Is(err, flag.ErrHelp) {
		slog.Error("node policy agent stopped", "error", err)
		os.Exit(1)
	}
}

func parseOptions(args []string, output io.Writer) (options, error) {
	var o options
	flags := flag.NewFlagSet("npm-v3-agent", flag.ContinueOnError)
	flags.SetOutput(output)
	flags.StringVar(&o.nodeName, "node-name", os.Getenv("NODE_NAME"), "Kubernetes node name")
	flags.StringVar(&o.kubeconfig, "kubeconfig", "", "explicit kubeconfig; empty uses the in-cluster service account")
	flags.StringVar(&o.dataplane, "dataplane", dataplaneEBPF, "enforcement backend: ebpf (default) or native nftables; never silently downgraded")
	flags.StringVar(&o.operation, "operation", "run", "run, inspect, upgrade (compatible restart/adoption), or cleanup (drained maintenance only)")
	flags.BoolVar(&o.maintenanceDrained, "maintenance-drained", false, "confirm explicit drained-node maintenance before removing enforcement")
	flags.Func("cleanup-pod-cidr", "original exclusive node prefix for drained cleanup after allocation changes; repeatable", func(value string) error {
		prefix, parseErr := netip.ParsePrefix(value)
		if parseErr != nil {
			return fmt.Errorf("parse cleanup scope: %w", parseErr)
		}
		if !prefix.IsValid() || prefix != prefix.Masked() || prefix.Bits() == 0 || prefix.Addr().Is4In6() {
			return fmt.Errorf("%w: cleanup prefixes must be canonical, nondefault and unmapped", errOptions)
		}
		o.cleanupCIDRs = append(o.cleanupCIDRs, prefix)
		return nil
	})
	flags.StringVar(&o.pinPath, "pin-path", "/sys/fs/bpf/npm-v3/v3", "dedicated layout-versioned bpffs directory")
	flags.StringVar(&o.cgroupRoot, "cgroup-root", "", "host pod cgroup-v2 root; empty discovers it under /sys/fs/cgroup")
	flags.StringVar(&o.stateDir, "state-dir", "/run/npm-v3", "host-persistent directory for the exclusive agent lock")
	flags.StringVar(&o.diagnostics, "diagnostics-addr", "127.0.0.1:6060", "literal loopback pprof/readiness address")
	flags.UintVar(&o.flows, "conntrack-entries", 131072, "maximum node-local eBPF tracked flows")
	flags.IntVar(&o.blockRate, "block-profile-rate", 0, "optional runtime block profile rate; zero disables")
	flags.IntVar(&o.mutexRate, "mutex-profile-fraction", 0, "optional runtime mutex sample fraction; zero disables")
	flags.BoolVar(&o.exclusivePodCIDRs, "exclusive-pod-cidrs", false, "confirm PodCIDRs exclusively identify this node's regular pods")
	flags.BoolVar(&o.netfilterPath, "netfilter-path", false, "confirm pod IP traffic traverses host INPUT/FORWARD after DNAT without bypass/offload")
	flags.BoolVar(&o.ebpfNetfilterPath, "ebpf-netfilter-path", false, "confirm pod traffic traverses host netfilter after DNAT without bypass/offload; raw-source validation needs separate qualification")
	flags.StringVar(&o.serviceProxy, "ebpf-service-proxy", "", "explicit Service translation mode for eBPF: iptables or nftables; IPVS is unsupported")
	if err := flags.Parse(args); err != nil {
		return o, fmt.Errorf("parse agent flags: %w", err)
	}
	return o, o.validate(flags.NArg())
}

func (o options) validate(positional int) error {
	if o.nodeName == "" {
		return fmt.Errorf("%w: --node-name or NODE_NAME is required", errOptions)
	}
	if positional != 0 {
		return fmt.Errorf("%w: positional arguments are not accepted", errOptions)
	}
	if o.blockRate < 0 || o.mutexRate < 0 {
		return fmt.Errorf("%w: profiling rates must be nonnegative", errOptions)
	}
	if !filepath.IsAbs(o.stateDir) {
		return errRelativeState
	}
	if err := diagnostics.ValidateAddress(o.diagnostics); err != nil {
		return fmt.Errorf("diagnostics configuration: %w", err)
	}
	return o.validateDataplane()
}

func (o options) validateDataplane() error {
	if o.dataplane != dataplaneEBPF && o.dataplane != dataplaneNFTables {
		return errDataplane
	}
	if !validOperation(o.operation) {
		return fmt.Errorf("%w: operation must be run, inspect, upgrade or cleanup", errOptions)
	}
	if !o.exclusivePodCIDRs || (!o.netfilterPath && !o.ebpfNetfilterPath) {
		return errPodCIDRs
	}
	if o.needsServiceProxy() && !validServiceProxy(o.serviceProxy) {
		return errEBPFPath
	}
	return o.validateRuntime()
}

func validOperation(operation string) bool {
	switch operation {
	case "run", operationInspect, "upgrade", operationCleanup:
		return true
	}
	return false
}

func (o options) needsServiceProxy() bool {
	if o.operation == operationInspect || o.operation == operationCleanup {
		return false
	}
	return o.dataplane == dataplaneEBPF
}

func validServiceProxy(value string) bool {
	return value == datapath.ServiceProxyIPTables || value == datapath.ServiceProxyNFTables
}

func (o options) validateRuntime() error {
	if len(o.cleanupCIDRs) > 0 && o.operation != operationCleanup {
		return fmt.Errorf("%w: --cleanup-pod-cidr is only accepted for drained cleanup", errOptions)
	}
	if o.flows == 0 || uint64(o.flows) > math.MaxUint32 {
		return fmt.Errorf("%w: --conntrack-entries must be a positive uint32", errOptions)
	}
	if o.cgroupRoot != "" && !filepath.IsAbs(o.cgroupRoot) {
		return fmt.Errorf("%w: --cgroup-root must be absolute", errOptions)
	}
	return nil
}

func run(args []string) (result error) {
	o, err := parseOptions(args, os.Stderr)
	if err != nil {
		return err
	}
	lock, err := lockState(o.stateDir)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, lock.Close()) }()
	runtime.SetBlockProfileRate(o.blockRate)
	runtime.SetMutexProfileFraction(o.mutexRate)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	client, err := newClient(o.kubeconfig)
	if err != nil {
		return err
	}
	node, err := localNode(ctx, client, o.nodeName)
	if err != nil {
		return err
	}
	if namespaceErr := verifyHostNetwork(node); namespaceErr != nil {
		return namespaceErr
	}
	return runOperation(ctx, client, node, o)
}

func runOperation(ctx context.Context, client kubernetes.Interface, node *corev1.Node, o options) (result error) {
	drivers, err := configuredLifecycles(cleanupScope(node, o), o)
	if err != nil {
		return err
	}
	store, err := lifecycle.NewFileStore(filepath.Join(o.stateDir, "lifecycle.json"))
	if err != nil {
		return wrap("configure lifecycle journal", err)
	}
	if o.operation == operationInspect {
		installed, inspectErr := lifecycle.InspectAll(ctx, drivers)
		if inspectErr != nil {
			return wrap("inspect dataplane installations", inspectErr)
		}
		return wrap("write installation evidence", json.NewEncoder(os.Stdout).Encode(installed))
	}
	if o.operation == operationCleanup {
		if drainErr := verifyDrained(ctx, client, node, o.maintenanceDrained); drainErr != nil {
			return drainErr
		}
		return wrap("cleanup drained node", lifecycle.CleanupAll(ctx, drivers, store))
	}
	prepared, err := prepareController(ctx, client, o, drivers)
	if err != nil {
		return err
	}
	defer func() { prepared.source.Close(); result = errors.Join(result, prepared.observer.Close()) }()
	backend, err := lifecycle.Open(ctx, o.dataplane, drivers, store)
	if err != nil {
		return wrap("start dataplane lifecycle", err)
	}
	defer func() { result = errors.Join(result, backend.Close()) }()
	return runController(ctx, backend, o, prepared)
}

type preparedController struct {
	source   controller.Source
	observer dataplane.WorkloadObserver
	started  bool
}

func prepareController(ctx context.Context, client kubernetes.Interface, o options, drivers []dataplane.Lifecycle) (*preparedController, error) {
	observer, err := openObserver(o)
	if err != nil {
		return nil, err
	}
	source, err := controller.NewInformerSource(client, o.nodeName)
	if err != nil {
		return nil, errors.Join(err, observer.Close())
	}
	prepared := &preparedController{source: source, observer: observer}
	installed, err := lifecycle.InspectAll(ctx, drivers)
	if err != nil {
		return nil, errors.Join(err, observer.Close())
	}
	if verifyErr := lifecycle.VerifyInstallations(installed); verifyErr != nil {
		return nil, errors.Join(verifyErr, observer.Close())
	}
	for _, item := range installed {
		if item.Ownership == dataplane.InstallationCompatible &&
			(item.Coverage == dataplane.CoverageClosed || item.Coverage == dataplane.CoveragePolicy) {
			// Warm caches under verified predecessor coverage before attaching any replacement guard.
			if err := observer.Start(ctx); err != nil {
				return nil, errors.Join(err, observer.Close())
			}
			if err := source.Start(ctx); err != nil {
				source.Close()
				return nil, errors.Join(err, observer.Close())
			}
			prepared.started = true
			break
		}
	}
	return prepared, nil
}

func runController(ctx context.Context, backend dataplane.Backend, o options, prepared *preparedController) error {
	agent, err := controller.New(prepared.source, prepared.observer, controller.Compiler{}, backend,
		controller.Options{DiagnosticsAddress: o.diagnostics, Prestarted: prepared.started})
	if err != nil {
		return fmt.Errorf("create policy controller: %w", err)
	}
	slog.Info("starting CNI-agnostic policy agent", "node", o.nodeName, "dataplane", backend.Capabilities())
	if err := agent.Run(ctx); err != nil {
		return fmt.Errorf("run policy controller: %w", err)
	}
	return nil
}

func newClient(kubeconfig string) (kubernetes.Interface, error) {
	var config *rest.Config
	var err error
	if kubeconfig != "" {
		config, err = clientcmd.BuildConfigFromFlags("", kubeconfig)
	} else {
		config, err = rest.InClusterConfig()
	}
	if err != nil {
		return nil, fmt.Errorf("load Kubernetes credentials: %w", err)
	}
	config.QPS, config.Burst = 50, 100
	// Core and NetworkPolicy protobuf responses avoid buffering large JSON initial lists.
	config.ContentType = "application/vnd.kubernetes.protobuf"
	config.AcceptContentTypes = "application/vnd.kubernetes.protobuf,application/json"
	client, err := kubernetes.NewForConfig(config)
	if err != nil {
		return nil, fmt.Errorf("create Kubernetes client: %w", err)
	}
	return client, nil
}

func openObserver(o options) (dataplane.WorkloadObserver, error) {
	if o.dataplane == dataplaneNFTables {
		return controller.APIOnlyObserver{}, nil
	}
	root := o.cgroupRoot
	if root == "" {
		var err error
		root, err = controller.FindCgroupRoot("/sys/fs/cgroup")
		if err != nil {
			return nil, fmt.Errorf("discover pod cgroup root: %w", err)
		}
	}
	observer, err := controller.NewCgroupObserver(root)
	if err != nil {
		return nil, fmt.Errorf("create cgroup observer: %w", err)
	}
	return observer, nil
}

func configuredLifecycles(node *corev1.Node, o options) ([]dataplane.Lifecycle, error) {
	prefixes, err := controller.LocalPodCIDRs(node)
	if err != nil {
		return nil, wrap("read shared node scope", err)
	}
	root := o.cgroupRoot
	if root == "" && o.dataplane == dataplaneEBPF && o.operation != operationInspect && o.operation != operationCleanup {
		root, err = controller.FindCgroupRoot("/sys/fs/cgroup")
		if err != nil {
			return nil, wrap("discover eBPF lifecycle cgroup root", err)
		}
	}
	ebpfConfig, err := ebpfConfiguration(node, o, root)
	if err != nil {
		return nil, err
	}
	ebpfDriver, err := datapath.NewDriver(ebpfConfig)
	if err != nil {
		return nil, wrap("configure eBPF lifecycle", err)
	}
	native, err := nftables.NewDriver(nftables.Config{
		Owner: "npmv3", LocalPodCIDRs: prefixes,
		ExclusiveLocalPodCIDRs: o.exclusivePodCIDRs, NetfilterPathGuaranteed: o.netfilterPath || o.ebpfNetfilterPath,
	})
	if err != nil {
		return nil, wrap("configure native nftables lifecycle", err)
	}
	legacy, err := legacyiptables.NewDriver(legacyiptables.Config{Owner: "npmv3", LocalPodCIDRs: prefixes}, nil)
	if err != nil {
		return nil, wrap("configure legacy cleanup", err)
	}
	return []dataplane.Lifecycle{ebpfDriver, native, legacy}, nil
}

// Require explicit packet-path assumptions before attaching either side of the eBPF handoff.
func ebpfConfiguration(node *corev1.Node, o options, root string) (datapath.Options, error) {
	prefixes, err := controller.LocalPodCIDRs(node)
	if err != nil {
		return datapath.Options{}, fmt.Errorf("read eBPF local node PodCIDRs: %w", err)
	}
	flows := o.flows
	if len(prefixes) == 0 || flows == 0 || flows > math.MaxUint32 {
		return datapath.Options{}, fmt.Errorf("%w: eBPF requires local node PodCIDRs and a positive uint32 flow capacity", errOptions)
	}
	return datapath.Options{
		PinPath: o.pinPath, CgroupRoot: root, ConntrackEntries: uint32(flows),
		PodCIDRs: prefixes, HostNetfilterPath: o.ebpfNetfilterPath || o.netfilterPath, ServiceProxyMode: o.serviceProxy,
	}, nil
}

func verifyDrained(ctx context.Context, client kubernetes.Interface, node *corev1.Node, confirmed bool) error {
	if !confirmed || !node.Spec.Unschedulable {
		return errMaintenance
	}
	pods, err := client.CoreV1().Pods("").List(ctx, metav1.ListOptions{FieldSelector: "spec.nodeName=" + node.Name})
	if err != nil {
		return fmt.Errorf("verify drained node: %w", err)
	}
	for i := range pods.Items {
		pod := &pods.Items[i]
		if !pod.Spec.HostNetwork && pod.Status.Phase != corev1.PodSucceeded && pod.Status.Phase != corev1.PodFailed {
			return fmt.Errorf("%w: active pod %s/%s", errMaintenance, pod.Namespace, pod.Name)
		}
	}
	return nil
}

func localNode(ctx context.Context, client kubernetes.Interface, name string) (*corev1.Node, error) {
	// Validate the deployment before attaching host-wide programs, with bounded retries for transient API failures.
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var node *corev1.Node
	var lastErr error
	err := wait.ExponentialBackoffWithContext(ctx, wait.Backoff{
		Duration: 100 * time.Millisecond, Factor: 2, Steps: 6, Cap: time.Second,
	}, func(ctx context.Context) (bool, error) {
		node, lastErr = client.CoreV1().Nodes().Get(ctx, name, metav1.GetOptions{})
		if apierrors.IsForbidden(lastErr) || apierrors.IsUnauthorized(lastErr) || apierrors.IsNotFound(lastErr) {
			return false, fmt.Errorf("read local node: %w", lastErr)
		}
		return lastErr == nil, nil
	})
	if err != nil {
		return nil, fmt.Errorf("validate local node before installing enforcement: %w", errors.Join(err, lastErr))
	}
	return node, nil
}

func verifyHostNetwork(node *corev1.Node) error {
	addresses, err := controller.HostAddresses()
	if err != nil {
		return fmt.Errorf("validate host network namespace: %w", err)
	}
	local := make(map[netip.Addr]struct{}, len(addresses))
	for _, address := range addresses {
		local[address] = struct{}{}
	}
	for _, address := range node.Status.Addresses {
		if address.Type != corev1.NodeInternalIP && address.Type != corev1.NodeExternalIP {
			continue
		}
		ip, parseErr := netip.ParseAddr(address.Address)
		if parseErr != nil {
			return fmt.Errorf("parse node address %q: %w", address.Address, parseErr)
		}
		if _, exists := local[ip.Unmap()]; exists {
			return nil
		}
	}
	return errHostNetwork
}

func lockState(directory string) (*os.File, error) {
	// Serialize upgrades and restarts so two processes cannot publish competing revisions for the same node.
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return nil, fmt.Errorf("create agent state directory: %w", err)
	}
	fd, err := unix.Open(filepath.Join(directory, "agent.lock"), unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open agent lock: %w", err)
	}
	file := os.NewFile(uintptr(fd), "agent.lock")
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, errors.Join(errLocked, err, file.Close())
	}
	return file, nil
}
