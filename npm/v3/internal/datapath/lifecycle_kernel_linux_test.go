//go:build linux

package datapath

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

func lifecycleKernelFixture(t *testing.T) (*Backend, dataplane.Lifecycle) {
	t.Helper()
	isolatedNetworkNamespace(t)
	parent := os.Getenv("NPM_V3_KERNEL_PIN_ROOT")
	if parent == "" {
		t.Fatal("NPM_V3_KERNEL_PIN_ROOT must be a dedicated writable bpffs test parent")
	}
	options := Options{
		PinPath: filepath.Join(parent, fmt.Sprintf("npm-v3-lifecycle-%d", os.Getpid())), CgroupRoot: testCgroupDirectory(t),
		HostNetfilterPath: true, ServiceProxyMode: ServiceProxyIPTables,
		PodCIDRs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24"), netip.MustParsePrefix("fd00::/64")}, ConntrackEntries: 64,
	}
	lifecycle, err := NewDriver(options)
	if err != nil {
		t.Fatal(err)
	}
	b, err := openBackend(options)
	if err != nil {
		t.Fatal(err)
	}
	// Fixture-only cleanup is exact and never recursively removes foreign pins.
	t.Cleanup(func() {
		_ = b.Close()
		inventory := expectedPinInventory(b.spec)
		for _, directory := range []string{"links", "programs", "maps"} {
			for _, name := range inventory[directory] {
				_ = os.Remove(filepath.Join(b.path, directory, name))
			}
			_ = os.Remove(filepath.Join(b.path, directory))
		}
		_ = os.Remove(filepath.Join(b.path, retirementPin))
		_ = os.Remove(b.path)
	})
	return b, lifecycle
}

type lifecycleKernelState struct {
	Runtime        runtimeConfig
	Active, Serial uint32
}

func readLifecycleKernelState(t *testing.T, path string) lifecycleKernelState {
	t.Helper()
	var state lifecycleKernelState
	readLifecycleMap(t, path, "runtime", &state.Runtime)
	readLifecycleMap(t, path, "active", &state.Active)
	readLifecycleMap(t, path, "serial", &state.Serial)
	return state
}

func readLifecycleMap(t *testing.T, path, name string, value any) {
	t.Helper()
	m, err := ebpf.LoadPinnedMap(filepath.Join(path, "maps", name), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	if err := m.Lookup(uint32(0), value); err != nil {
		t.Fatal(err)
	}
}

func inspectCompatibleLifecycle(t *testing.T, lifecycle dataplane.Lifecycle) dataplane.Installation {
	t.Helper()
	result, err := lifecycle.Inspect(context.Background())
	if err != nil || result.Ownership != dataplane.InstallationCompatible || result.Fingerprint == "" {
		t.Fatalf("inspect compatible installation: %+v, %v", result, err)
	}
	if result.Coverage != dataplane.CoverageClosed && result.Coverage != dataplane.CoveragePolicy {
		t.Fatalf("complete guards lack verified enforcement coverage: %+v", result)
	}
	return result
}

func TestKernelLifecycleInspectAdoptAndCleanup(t *testing.T) {
	first, lifecycle := lifecycleKernelFixture(t)
	assertLifecycleCoverage(t, lifecycle, dataplane.CoverageClosed)
	publishLifecycleSnapshot(t, first)
	assertLifecycleCoverage(t, lifecycle, dataplane.CoveragePolicy)
	initial := inspectCompatibleLifecycle(t, lifecycle)
	before := readLifecycleKernelState(t, first.path)
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	// Existing schema-3 installations have no lifecycle journal.
	inactive, err := NewDriver(Options{
		PinPath: first.path, PodCIDRs: first.options.PodCIDRs, HostNetfilterPath: true, ConntrackEntries: defaultConntrackEntries,
	})
	if err != nil {
		t.Fatal(err)
	}
	recovered := inspectCompatibleLifecycle(t, inactive)
	if recovered.Fingerprint != initial.Fingerprint || readLifecycleKernelState(t, first.path) != before {
		t.Fatal("read-only recovery changed persistent kernel state")
	}
	restart, err := NewDriver(Options{PinPath: first.path, HostNetfilterPath: true})
	if err != nil {
		t.Fatal(err)
	}
	backend, err := restart.Open(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	reopened := inspectCompatibleLifecycle(t, restart)
	if reopened.Fingerprint != initial.Fingerprint {
		t.Fatal("restart replaced pinned objects instead of adopting them")
	}
	if err := restart.Cleanup(context.Background(), reopened); err == nil {
		t.Fatal("cleanup bypassed the active backend's exclusive lock")
	}
	if err := backend.Close(); err != nil {
		t.Fatal(err)
	}
	stale := recovered
	stale.Fingerprint = "different-installation"
	if cleanupErr := inactive.Cleanup(context.Background(), stale); cleanupErr == nil {
		t.Fatal("cleanup accepted stale ownership evidence")
	}
	if readLifecycleKernelState(t, first.path) != before {
		t.Fatal("stale ownership rejection changed enforcement")
	}
	verifyLifecycleCleanup(t, inactive, recovered)
}

func verifyLifecycleCleanup(t *testing.T, lifecycle dataplane.Lifecycle, owned dataplane.Installation) {
	t.Helper()
	ids := lifecycleLinkIDs(t, owned.Location)
	if err := lifecycle.Cleanup(context.Background(), owned); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		l, err := link.NewFromID(id)
		if err == nil {
			_ = l.Close()
			t.Errorf("cleanup left attached link %d", id)
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Errorf("check removed link %d: %v", id, err)
		}
	}
	if _, err := os.Stat(owned.Location); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("complete cleanup left pins: %v", err)
	}
	after, err := lifecycle.Inspect(context.Background())
	if err != nil || after.Ownership != dataplane.InstallationAbsent || after.Coverage != dataplane.CoverageNone {
		t.Fatalf("post-cleanup inspection is not absent: %+v, %v", after, err)
	}
	if err := lifecycle.Cleanup(context.Background(), owned); err != nil {
		t.Fatalf("cleanup is not idempotent: %v", err)
	}
}

func assertLifecycleCoverage(t *testing.T, lifecycle dataplane.Lifecycle, want dataplane.Coverage) {
	t.Helper()
	got := inspectCompatibleLifecycle(t, lifecycle)
	if got.Coverage != want {
		t.Fatalf("coverage: got %s, want %s", got.Coverage, want)
	}
}

func publishLifecycleSnapshot(t *testing.T, b *Backend) {
	t.Helper()
	snapshot, local, _ := snapshotFixture()
	for uid := range local {
		id, err := CgroupID(filepath.Join(b.options.CgroupRoot, string(uid)))
		if err != nil {
			t.Fatal(err)
		}
		local[uid] = id
		if err := b.Bind(uid, id); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.Apply(snapshot, local, nil); err != nil {
		t.Fatal(err)
	}
}

func lifecycleLinkIDs(t *testing.T, path string) []link.ID {
	t.Helper()
	ids := make([]link.ID, 0, len(hookPrograms)+len(netfilterHooks))
	spec, err := loadSpec()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range expectedPinInventory(spec)["links"] {
		l, err := link.LoadPinnedLink(filepath.Join(path, "links", name), nil)
		if err != nil {
			t.Fatal(err)
		}
		info, infoErr := l.Info()
		_ = l.Close()
		if infoErr != nil {
			t.Fatal(infoErr)
		}
		ids = append(ids, info.ID)
	}
	return ids
}

func TestKernelLifecycleIncompatiblePreservesEnforcement(t *testing.T) {
	b, lifecycle := lifecycleKernelFixture(t)
	owned := inspectCompatibleLifecycle(t, lifecycle)
	if err := b.collection.Maps["active"].Update(uint32(0), uint32(19), ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	before := readLifecycleKernelState(t, b.path)
	if err := b.collection.Maps["schema"].Update(uint32(0), pinSchema+1, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	result, err := lifecycle.Inspect(context.Background())
	if err != nil || result.Ownership != dataplane.InstallationIncompatible {
		t.Fatalf("incompatible schema accepted: %+v, %v", result, err)
	}
	refuseLifecycleMutation(t, lifecycle, owned, before)
}

func refuseLifecycleMutation(t *testing.T, lifecycle dataplane.Lifecycle, owned dataplane.Installation, before lifecycleKernelState) {
	t.Helper()
	if _, err := lifecycle.Open(context.Background()); err == nil {
		t.Fatal("Open accepted unverified pins")
	}
	if err := lifecycle.Cleanup(context.Background(), owned); err == nil {
		t.Fatal("Cleanup accepted unverified pins")
	}
	if after := readLifecycleKernelState(t, owned.Location); after != before {
		t.Fatalf("refusal changed enforcement: before=%+v after=%+v", before, after)
	}
	if got := lifecycleLinkIDs(t, owned.Location); len(got) != 6 {
		t.Fatalf("refusal removed owned links: %v", got)
	}
}

func TestKernelLifecycleUnknownPinsPreserved(t *testing.T) {
	b, lifecycle := lifecycleKernelFixture(t)
	owned := inspectCompatibleLifecycle(t, lifecycle)
	before := readLifecycleKernelState(t, b.path)
	foreign, err := ebpf.NewMap(&ebpf.MapSpec{Name: "foreign", Type: ebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = foreign.Close() }()
	path := filepath.Join(b.path, "maps", "foreign")
	if pinErr := foreign.Pin(path); pinErr != nil {
		t.Fatal(pinErr)
	}
	t.Cleanup(func() { _ = os.Remove(path) })
	if closeErr := b.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	result, err := lifecycle.Inspect(context.Background())
	if err != nil || result.Ownership != dataplane.InstallationUnverifiable {
		t.Fatalf("unknown map accepted: %+v, %v", result, err)
	}
	refuseLifecycleMutation(t, lifecycle, owned, before)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("foreign pin removed: %v", err)
	}
}

func TestKernelLifecycleRejectsForeignProgramMaps(t *testing.T) {
	b, lifecycle := lifecycleKernelFixture(t)
	owned := inspectCompatibleLifecycle(t, lifecycle)
	before := readLifecycleKernelState(t, b.path)
	foreign, err := ebpf.NewCollection(b.spec)
	if err != nil {
		t.Fatal(err)
	}
	defer foreign.Close()
	original := b.collection.Programs["host_policy"]
	if unpinErr := original.Unpin(); unpinErr != nil {
		t.Fatal(unpinErr)
	}
	if pinErr := foreign.Programs["host_policy"].Pin(filepath.Join(b.path, "programs", "host_policy")); pinErr != nil {
		t.Fatal(pinErr)
	}
	if closeErr := b.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	result, err := lifecycle.Inspect(context.Background())
	if err != nil || result.Ownership == dataplane.InstallationCompatible {
		t.Fatalf("same-tag program referring to foreign maps accepted: %+v, %v", result, err)
	}
	refuseLifecycleMutation(t, lifecycle, owned, before)
}

func TestKernelLifecycleBadNetfilterLinkDoesNotDisableDeferral(t *testing.T) {
	b, lifecycle := lifecycleKernelFixture(t)
	owned := inspectCompatibleLifecycle(t, lifecycle)
	before := readLifecycleKernelState(t, b.path)
	hook := netfilterHooks[0]
	if err := b.netfilterLinks[0].Unpin(); err != nil {
		t.Fatal(err)
	}
	foreign, err := link.AttachNetfilter(link.NetfilterOptions{
		Program: b.collection.Programs["host_policy"], ProtocolFamily: hook.family, HookNumber: hook.hook, Priority: netfilterPriority + 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = foreign.Close() }()
	if pinErr := foreign.Pin(filepath.Join(b.path, "links", hook.name)); pinErr != nil {
		t.Fatal(pinErr)
	}
	if closeErr := b.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	result, err := lifecycle.Inspect(context.Background())
	if err != nil || result.Ownership != dataplane.InstallationUnverifiable {
		t.Fatalf("wrong netfilter priority accepted: %+v, %v", result, err)
	}
	refuseLifecycleMutation(t, lifecycle, owned, before)
}

func TestKernelLifecycleRefusesStaleOwnershipAndRuntime(t *testing.T) {
	b, lifecycle := lifecycleKernelFixture(t)
	owned := inspectCompatibleLifecycle(t, lifecycle)
	before := readLifecycleKernelState(t, b.path)
	changed := before.Runtime
	changed.HostNetNSCookie++
	if err := b.collection.Maps["runtime"].Update(uint32(0), changed, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	result, err := lifecycle.Inspect(context.Background())
	if err != nil || result.Ownership != dataplane.InstallationIncompatible {
		t.Fatalf("foreign host-netns runtime accepted: %+v, %v", result, err)
	}
	before.Runtime = changed
	refuseLifecycleMutation(t, lifecycle, owned, before)
}

func TestKernelLifecycleRefusesChangedContracts(t *testing.T) {
	b, lifecycle := lifecycleKernelFixture(t)
	owned := inspectCompatibleLifecycle(t, lifecycle)
	before := readLifecycleKernelState(t, b.path)
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"root", "proxy", "ranges", "capacity"} {
		t.Log(field)
		options := b.options
		switch field {
		case "root":
			options.CgroupRoot = filepath.Join(options.CgroupRoot, "a")
		case "proxy":
			options.ServiceProxyMode = ServiceProxyNFTables
		case "ranges":
			options.PodCIDRs = []netip.Prefix{netip.MustParsePrefix("10.1.0.0/24")}
		case "capacity":
			options.ConntrackEntries = 128
		}
		changed, err := NewDriver(options)
		if err != nil {
			t.Fatal(err)
		}
		result, err := changed.Inspect(context.Background())
		if err != nil || result.Ownership != dataplane.InstallationIncompatible {
			t.Fatalf("changed %s accepted: %+v, %v", field, result, err)
		}
		refuseLifecycleMutation(t, changed, owned, before)
	}
}

func TestKernelLifecycleRefusesForeignMapABI(t *testing.T) {
	b, lifecycle := lifecycleKernelFixture(t)
	owned := inspectCompatibleLifecycle(t, lifecycle)
	before := readLifecycleKernelState(t, b.path)
	spec := b.spec.Maps["flows"].Copy()
	spec.ValueSize += 8
	foreign, err := ebpf.NewMap(spec)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = foreign.Close() }()
	if unpinErr := b.collection.Maps["flows"].Unpin(); unpinErr != nil {
		t.Fatal(unpinErr)
	}
	if pinErr := foreign.Pin(filepath.Join(b.path, "maps", "flows")); pinErr != nil {
		t.Fatal(pinErr)
	}
	if closeErr := b.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	result, err := lifecycle.Inspect(context.Background())
	if err != nil || result.Ownership != dataplane.InstallationIncompatible {
		t.Fatalf("foreign map ABI accepted: %+v, %v", result, err)
	}
	refuseLifecycleMutation(t, lifecycle, owned, before)
}

func TestKernelLifecycleMissingRequiredPinPreservesRemainingGuards(t *testing.T) {
	b, lifecycle := lifecycleKernelFixture(t)
	owned := inspectCompatibleLifecycle(t, lifecycle)
	before := readLifecycleKernelState(t, b.path)
	if err := b.netfilterLinks[3].Unpin(); err != nil {
		t.Fatal(err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	result, err := lifecycle.Inspect(context.Background())
	if err != nil || result.Ownership != dataplane.InstallationUnverifiable {
		t.Fatalf("partial pin inventory accepted: %+v, %v", result, err)
	}
	if _, err := lifecycle.Open(context.Background()); err == nil {
		t.Fatal("Open tried to repair an unverified partial installation")
	}
	if err := lifecycle.Cleanup(context.Background(), owned); err == nil {
		t.Fatal("cleanup accepted an unverified partial installation")
	}
	if readLifecycleKernelState(t, b.path) != before {
		t.Fatal("partial installation inspection/rejection changed enforcement")
	}
	for _, hook := range netfilterHooks[:3] {
		if _, err := os.Stat(filepath.Join(b.path, "links", hook.name)); err != nil {
			t.Fatalf("remaining guard removed: %v", err)
		}
	}
}

func TestKernelLifecycleRefusesFrozenMutableMap(t *testing.T) {
	b, lifecycle := lifecycleKernelFixture(t)
	owned := inspectCompatibleLifecycle(t, lifecycle)
	before := readLifecycleKernelState(t, b.path)
	if err := b.collection.Maps["runtime"].Freeze(); err != nil {
		t.Fatal(err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	result, err := lifecycle.Inspect(context.Background())
	if err != nil || result.Ownership != dataplane.InstallationIncompatible {
		t.Fatalf("frozen writable map accepted: %+v, %v", result, err)
	}
	refuseLifecycleMutation(t, lifecycle, owned, before)
}

var errLifecycleInterrupted = errors.New("injected retirement interruption")

func holdLifecycleState(t *testing.T, b *Backend) func() lifecycleKernelState {
	t.Helper()
	maps := make(map[string]*ebpf.Map, 3)
	for _, name := range []string{"runtime", "active", "serial"} {
		m, err := b.collection.Maps[name].Clone()
		if err != nil {
			t.Fatal(err)
		}
		maps[name] = m
		t.Cleanup(func() { _ = m.Close() })
	}
	return func() lifecycleKernelState {
		var state lifecycleKernelState
		err := errors.Join(
			maps["runtime"].Lookup(uint32(0), &state.Runtime),
			maps["active"].Lookup(uint32(0), &state.Active),
			maps["serial"].Lookup(uint32(0), &state.Serial),
		)
		if err != nil {
			t.Fatal(err)
		}
		return state
	}
}

func interruptLifecycleCleanup(t *testing.T, lifecycle dataplane.Lifecycle, owned dataplane.Installation, point string) {
	t.Helper()
	d := lifecycle.(*driver)
	reached := false
	d.cleanupHook = func(actual string) error {
		if actual == point {
			reached = true
			return errLifecycleInterrupted
		}
		return nil
	}
	defer func() { d.cleanupHook = nil }()
	if err := lifecycle.Cleanup(context.Background(), owned); !errors.Is(err, errLifecycleInterrupted) || !reached {
		t.Fatalf("interruption %s not reached: %v", point, err)
	}
}

func restartLifecycleDriver(t *testing.T, path string) dataplane.Lifecycle {
	t.Helper()
	lifecycle, err := NewDriver(Options{PinPath: path})
	if err != nil {
		t.Fatal(err)
	}
	return lifecycle
}

func inspectRetiringLifecycle(t *testing.T, lifecycle dataplane.Lifecycle) {
	t.Helper()
	got, err := lifecycle.Inspect(context.Background())
	if err != nil || got.Ownership != dataplane.InstallationCompatible || !got.CleanupSafe || got.Coverage != dataplane.CoverageNone {
		t.Fatalf("retirement is not ownership-proven cleanup-only state: %+v, %v", got, err)
	}
}

func assertLifecycleAbsent(t *testing.T, lifecycle dataplane.Lifecycle) {
	t.Helper()
	got, err := lifecycle.Inspect(context.Background())
	if err != nil || got.Ownership != dataplane.InstallationAbsent || got.Coverage != dataplane.CoverageNone {
		t.Fatalf("retirement did not finish: %+v, %v", got, err)
	}
}

func TestKernelLifecycleRetirementEveryBoundary(t *testing.T) {
	b, lifecycle := lifecycleKernelFixture(t)
	publishLifecycleSnapshot(t, b)
	owned := inspectCompatibleLifecycle(t, lifecycle)
	readHeld := holdLifecycleState(t, b)
	before := readHeld()
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	steps := []string{"retirement-proof"}
	for _, entry := range retirementPlan(b.spec) {
		steps = append(steps, entry.relative())
	}
	steps = append(steps, "retirement-proof-remove", "pin-root")
	for _, step := range steps {
		for _, edge := range []string{"before:", "after:"} {
			point := edge + step
			t.Log(point)
			interruptLifecycleCleanup(t, lifecycle, owned, point)
			if readHeld() != before {
				t.Fatalf("retirement rewrote the predecessor at %s", point)
			}
			lifecycle = restartLifecycleDriver(t, b.path)
			checkResumedLifecycle(t, lifecycle, b.path, owned.Fingerprint)
		}
	}
	if err := lifecycle.Cleanup(context.Background(), owned); err != nil {
		t.Fatal(err)
	}
	assertLifecycleAbsent(t, lifecycle)
	t.Logf("verified interruption/restart at %d persistent teardown boundaries", len(steps)*2)
}

func checkResumedLifecycle(t *testing.T, lifecycle dataplane.Lifecycle, path, fingerprint string) {
	t.Helper()
	got, err := lifecycle.Inspect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Ownership == dataplane.InstallationAbsent {
		return
	}
	if got.Ownership != dataplane.InstallationCompatible || !got.CleanupSafe || got.Fingerprint != fingerprint {
		t.Fatalf("resumed inspection lost ownership: %+v", got)
	}
	if _, err := os.Stat(filepath.Join(path, retirementPin)); err == nil {
		if got.Coverage != dataplane.CoverageNone {
			t.Fatal("retirement claimed active predecessor coverage")
		}
		if _, openErr := lifecycle.Open(context.Background()); openErr == nil {
			t.Fatal("Open adopted a retiring installation")
		}
	}
}

const lifecycleCrashPath = "NPM_V3_LIFECYCLE_CRASH_PATH"

func TestKernelLifecycleRetirementSurvivesProcessExit(t *testing.T) {
	if path := os.Getenv(lifecycleCrashPath); path != "" {
		crashLifecycleCleanup(t, path)
		return
	}
	b, lifecycle := lifecycleKernelFixture(t)
	publishLifecycleSnapshot(t, b)
	owned := inspectCompatibleLifecycle(t, lifecycle)
	readHeld := holdLifecycleState(t, b)
	before := readHeld()
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(executable, "-test.run=^TestKernelLifecycleRetirementSurvivesProcessExit$", "-test.v")
	cmd.Env = append(os.Environ(), lifecycleCrashPath+"="+b.path)
	output, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("cleanup child did not die mid-unpin: %s %v", output, err)
	}
	status, ok := exit.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatalf("unexpected cleanup child exit: %s %v", output, err)
	}
	if readHeld() != before {
		t.Fatal("killed cleanup rewrote predecessor enforcement")
	}
	lifecycle = restartLifecycleDriver(t, b.path)
	inspectRetiringLifecycle(t, lifecycle)
	if cleanupErr := lifecycle.Cleanup(context.Background(), owned); cleanupErr != nil {
		t.Fatal(cleanupErr)
	}
	assertLifecycleAbsent(t, lifecycle)
}

func crashLifecycleCleanup(t *testing.T, path string) {
	t.Helper()
	lifecycle := restartLifecycleDriver(t, path)
	owned := inspectCompatibleLifecycle(t, lifecycle)
	d := lifecycle.(*driver)
	d.cleanupHook = func(point string) error {
		if point == "after:links/ipv4_input" {
			return unix.Kill(os.Getpid(), unix.SIGKILL)
		}
		return nil
	}
	t.Fatalf("cleanup returned instead of process death: %v", lifecycle.Cleanup(context.Background(), owned))
}

func assertRetirementRefusesMutation(t *testing.T, lifecycle dataplane.Lifecycle, owned dataplane.Installation) {
	t.Helper()
	got, err := lifecycle.Inspect(context.Background())
	if err != nil || got.Ownership != dataplane.InstallationUnverifiable || got.CleanupSafe || got.Coverage != dataplane.CoverageNone {
		t.Fatalf("foreign retirement state accepted: %+v, %v", got, err)
	}
	if _, err := lifecycle.Open(context.Background()); err == nil {
		t.Fatal("Open accepted foreign retirement state")
	}
	if err := lifecycle.Cleanup(context.Background(), owned); err == nil {
		t.Fatal("cleanup removed ownership-unproven retirement state")
	}
}

func TestKernelLifecycleRetirementRefusesForeignMapID(t *testing.T) {
	b, lifecycle := lifecycleKernelFixture(t)
	publishLifecycleSnapshot(t, b)
	owned := inspectCompatibleLifecycle(t, lifecycle)
	readHeld := holdLifecycleState(t, b)
	before := readHeld()
	old, err := b.collection.Maps["active"].Clone()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = old.Close() }()
	if closeErr := b.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	interruptLifecycleCleanup(t, lifecycle, owned, "after:links/ipv4_input")
	replaceRetirementActive(t, b, lifecycle, owned, before.Active)
	if readHeld() != before {
		t.Fatal("foreign-object refusal changed predecessor maps")
	}
	if pinErr := old.Pin(filepath.Join(b.path, "maps", "active")); pinErr != nil {
		t.Fatal(pinErr)
	}
	inspectRetiringLifecycle(t, lifecycle)
	if cleanupErr := lifecycle.Cleanup(context.Background(), owned); cleanupErr != nil {
		t.Fatal(cleanupErr)
	}
	assertLifecycleAbsent(t, lifecycle)
}

func replaceRetirementActive(t *testing.T, b *Backend, lifecycle dataplane.Lifecycle, owned dataplane.Installation, active uint32) {
	t.Helper()
	path := filepath.Join(b.path, "maps", "active")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	foreign, err := ebpf.NewMap(b.spec.Maps["active"])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = foreign.Close() }()
	if updateErr := foreign.Update(uint32(0), active, ebpf.UpdateAny); updateErr != nil {
		t.Fatal(updateErr)
	}
	if pinErr := foreign.Pin(path); pinErr != nil {
		t.Fatal(pinErr)
	}
	assertRetirementRefusesMutation(t, lifecycle, owned)
	if _, statErr := os.Stat(path); statErr != nil {
		t.Fatalf("foreign map was removed: %v", statErr)
	}
	if unpinErr := foreign.Unpin(); unpinErr != nil {
		t.Fatal(unpinErr)
	}
}

func TestKernelLifecycleRetirementRefusesCopiedProof(t *testing.T) {
	b, lifecycle := lifecycleKernelFixture(t)
	owned := inspectCompatibleLifecycle(t, lifecycle)
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	interruptLifecycleCleanup(t, lifecycle, owned, "after:links/ipv4_input")
	path := filepath.Join(b.path, retirementPin)
	proof, err := ebpf.LoadPinnedMap(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proof.Close() }()
	var value [retirementValueSize]byte
	if readErr := proof.Lookup(uint32(0), &value); readErr != nil {
		t.Fatal(readErr)
	}
	if writeErr := proof.Update(uint32(0), value, ebpf.UpdateAny); writeErr == nil {
		t.Fatal("retirement proof was not immutable")
	}
	if unpinErr := proof.Unpin(); unpinErr != nil {
		t.Fatal(unpinErr)
	}
	testCopiedRetirementProof(t, lifecycle, owned, path, value)
	if pinErr := proof.Pin(path); pinErr != nil {
		t.Fatal(pinErr)
	}
	inspectRetiringLifecycle(t, lifecycle)
	if cleanupErr := lifecycle.Cleanup(context.Background(), owned); cleanupErr != nil {
		t.Fatal(cleanupErr)
	}
	assertLifecycleAbsent(t, lifecycle)
}

func testCopiedRetirementProof(t *testing.T, lifecycle dataplane.Lifecycle, owned dataplane.Installation, path string, value [retirementValueSize]byte) {
	t.Helper()
	foreign, err := ebpf.NewMap(retirementMapSpec())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = foreign.Close() }()
	if writeErr := foreign.Update(uint32(0), value, ebpf.UpdateAny); writeErr != nil {
		t.Fatal(writeErr)
	}
	if freezeErr := foreign.Freeze(); freezeErr != nil {
		t.Fatal(freezeErr)
	}
	if pinErr := foreign.Pin(path); pinErr != nil {
		t.Fatal(pinErr)
	}
	assertRetirementRefusesMutation(t, lifecycle, owned)
	if _, statErr := os.Stat(path); statErr != nil {
		t.Fatalf("foreign proof was removed: %v", statErr)
	}
	if unpinErr := foreign.Unpin(); unpinErr != nil {
		t.Fatal(unpinErr)
	}
}
