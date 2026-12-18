//go:build linux

package datapath

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

type driver struct {
	options     Options
	cleanupHook func(string) error
}

const (
	lifecycleCgroupMount = "/sys/fs/cgroup"
	retirementPin        = "retirement"
	retirementValueSize  = 32768
	retirementFormat     = 1
	lifecycleMapsDir     = "maps"
	lifecycleProgsDir    = "programs"
	lifecycleLinksDir    = "links"
)

var _ dataplane.Lifecycle = (*driver)(nil)

// NewDriver defers kernel requirements until pins exist or an enforcer is opened.
// Inactive backends need neither a cgroup root nor a service-proxy assertion.
func NewDriver(options Options) (dataplane.Lifecycle, error) {
	if !filepath.IsAbs(options.PinPath) || filepath.Clean(options.PinPath) == "/" {
		return nil, invalidStatef("PinPath must be an absolute, dedicated directory")
	}
	if options.CgroupRoot != "" && (!filepath.IsAbs(options.CgroupRoot) || filepath.Clean(options.CgroupRoot) == "/") {
		return nil, invalidStatef("CgroupRoot must be an absolute, dedicated directory")
	}
	options.PinPath = filepath.Clean(options.PinPath)
	options.PodCIDRs = slices.Clone(options.PodCIDRs)
	return &driver{options: options}, nil
}

func (*driver) Name() string { return "ebpf" }

// Inspect never opens a live Backend: even its error recovery can quarantine pins.
func (d *driver) Inspect(ctx context.Context) (dataplane.Installation, error) {
	installation, evidence, err := d.inspect(ctx)
	if evidence != nil {
		err = errors.Join(err, evidence.Close())
	}
	return inspectionResult(installation, err)
}

func inspectionResult(installation dataplane.Installation, err error) (dataplane.Installation, error) {
	if err != nil {
		installation.Ownership = dataplane.InstallationUnverifiable
		installation.Coverage = dataplane.CoverageNone
		installation.CleanupSafe = false
		if errors.Is(err, ErrMaintenanceRequired) || errors.Is(err, ebpf.ErrMapIncompatible) {
			installation.Ownership = dataplane.InstallationIncompatible
		}
		installation.Detail = err.Error()
	}
	if inspectionTransportError(err) {
		return installation, err
	}
	return installation, nil
}

func inspectionTransportError(err error) bool {
	for _, cause := range []error{
		context.Canceled, context.DeadlineExceeded, unix.EIO, unix.ESTALE,
		unix.ETIMEDOUT, unix.ECONNRESET, unix.ENOMEM, unix.EMFILE, unix.ENFILE,
	} {
		if errors.Is(err, cause) {
			return true
		}
	}
	return false
}

type installationEvidence struct {
	backend    *Backend
	objects    []string
	coverage   dataplane.Coverage
	retirement *retirementProof
	proofMap   *ebpf.Map
}

func (e *installationEvidence) Close() error {
	err := e.backend.Close()
	if e.proofMap != nil {
		err = errors.Join(err, e.proofMap.Close())
		e.proofMap = nil
	}
	return err
}

func (d *driver) inspect(ctx context.Context) (dataplane.Installation, *installationEvidence, error) {
	result := dataplane.Installation{
		Backend: d.Name(), Location: d.options.PinPath,
		Ownership: dataplane.InstallationAbsent, Coverage: dataplane.CoverageNone,
	}
	if err := ctx.Err(); err != nil {
		return result, nil, wrapError("inspect eBPF installation", err)
	}
	spec, err := loadSpec()
	if err != nil {
		return result, nil, err
	}
	present, err := inspectPinInventory(d.options.PinPath, spec)
	if err != nil || !present {
		return result, nil, err
	}
	b := &Backend{
		path: d.options.PinPath, options: d.options, spec: spec,
		collection: &ebpf.Collection{Maps: make(map[string]*ebpf.Map), Programs: make(map[string]*ebpf.Program)},
		bound:      make(map[[32]byte]boundEndpoint),
	}
	evidence := &installationEvidence{backend: b}
	if retiring, err := evidence.readRetirement(ctx); err != nil {
		return result, evidence, err
	} else if retiring {
		result.Version = strconv.FormatUint(uint64(pinSchema), 10)
		result.Ownership, result.CleanupSafe = dataplane.InstallationCompatible, true
		result.Fingerprint = evidence.retirement.Fingerprint
		result.Detail = "verified retirement in progress; cleanup only, never adopt as active"
		return result, evidence, nil
	}
	if err := evidence.readSchema(); err != nil {
		return result, evidence, err
	}
	result.Version = strconv.FormatUint(uint64(pinSchema), 10)
	if err := evidence.verify(ctx); err != nil {
		return result, evidence, err
	}
	result.Fingerprint = installationFingerprint(evidence.objects)
	result.Ownership = dataplane.InstallationCompatible
	result.Coverage = evidence.coverage
	result.CleanupSafe = true
	return result, evidence, nil
}

func installationFingerprint(objects []string) string {
	slices.Sort(objects)
	digest := sha256.Sum256([]byte(strings.Join(objects, "\n")))
	return hex.EncodeToString(digest[:])
}

func expectedPinInventory(spec *ebpf.CollectionSpec) map[string][]string {
	out := map[string][]string{"maps": {}, "programs": {}, "links": {}}
	for name := range spec.Maps {
		out["maps"] = append(out["maps"], name)
	}
	for name := range spec.Programs {
		out["programs"] = append(out["programs"], name)
	}
	out["links"] = append(out["links"], hookPrograms[:]...)
	for _, hook := range netfilterHooks {
		out["links"] = append(out["links"], hook.name)
	}
	return out
}

// Empty dedicated directories are absent; any unknown entry blocks adoption.
func inspectPinInventory(path string, spec *ebpf.CollectionSpec) (bool, error) {
	entries, err := readPinDirectory(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	inventory := expectedPinInventory(spec)
	total := 0
	for _, entry := range entries {
		if entry.Name() == retirementPin && !entry.IsDir() && entry.Type()&os.ModeSymlink == 0 {
			total++
			continue
		}
		expected, known := inventory[entry.Name()]
		if !known || !entry.IsDir() {
			return false, invalidStatef("unknown pin entry %s", filepath.Join(path, entry.Name()))
		}
		count, err := inspectObjectInventory(filepath.Join(path, entry.Name()), expected)
		if err != nil {
			return false, err
		}
		total += count
	}
	if total == 0 {
		return false, nil
	}
	return true, nil
}

func readPinDirectory(path string) ([]os.DirEntry, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, wrapError("stat pin directory", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, invalidStatef("pin directory is not a real directory: %s", path)
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, wrapError("resolve pin directory", err)
	}
	if resolved != path {
		return nil, invalidStatef("pin directory traverses symlinks: %s", path)
	}
	entries, err := os.ReadDir(path)
	return entries, wrapError("read pin directory", err)
}

func inspectObjectInventory(path string, expected []string) (int, error) {
	entries, err := readPinDirectory(path)
	if err != nil {
		return 0, err
	}
	for _, entry := range entries {
		if !slices.Contains(expected, entry.Name()) || entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			return 0, invalidStatef("unknown pin object %s", filepath.Join(path, entry.Name()))
		}
	}
	return len(entries), nil
}

func (e *installationEvidence) readSchema() error {
	b := e.backend
	m, err := ebpf.LoadPinnedMap(filepath.Join(b.path, "maps", "schema"), nil)
	if err != nil {
		return wrapError("inspect pin schema", err)
	}
	b.collection.Maps["schema"] = m
	if err := b.spec.Maps["schema"].Compatible(m); err != nil {
		return wrapError("inspect schema ABI", err)
	}
	var version uint32
	if err := m.Lookup(uint32(0), &version); err != nil {
		return wrapError("read pin schema", err)
	}
	if version != pinSchema {
		return maintenancef("pin schema %d is not %d; pins preserved", version, pinSchema)
	}
	return nil
}

func (e *installationEvidence) verify(ctx context.Context) error {
	if err := e.readMaps(); err != nil {
		return err
	}
	if err := e.verifyPrograms(ctx); err != nil {
		return err
	}
	if err := e.verifyRuntime(); err != nil {
		return err
	}
	if err := e.readLinks(); err != nil {
		return err
	}
	if err := e.resolveRoot(ctx); err != nil {
		return err
	}
	if err := e.verifyPersistentState(); err != nil {
		return err
	}
	if err := e.verifyLinks(); err != nil {
		return err
	}
	return wrapError("finish eBPF inspection", ctx.Err())
}

func (e *installationEvidence) readMaps() error {
	b := e.backend
	for name, spec := range b.spec.Maps {
		m := b.collection.Maps[name]
		if m == nil {
			var err error
			m, err = ebpf.LoadPinnedMap(filepath.Join(b.path, "maps", name), nil)
			if err != nil {
				return wrapError("inspect map "+name, err)
			}
			b.collection.Maps[name] = m
		}
		if err := e.verifyMap(name, spec, m); err != nil {
			return err
		}
	}
	return nil
}

func (e *installationEvidence) verifyMap(name string, spec *ebpf.MapSpec, m *ebpf.Map) error {
	info, err := m.Info()
	if err != nil {
		return wrapError("inspect map ABI "+name, err)
	}
	if info.Frozen() && name != "local_ranges" {
		return maintenancef("pinned mutable map %s is frozen", name)
	}
	if name == "flows" {
		if err := e.recoverFlowCapacity(info.MaxEntries); err != nil {
			return err
		}
		spec.MaxEntries = info.MaxEntries
	}
	if name == "bindings" {
		spec = bindingSpecForFlags(spec, info.Flags)
		e.backend.spec.Maps[name] = spec
	}
	if err := spec.Compatible(m); err != nil {
		return wrapError("verify map ABI "+name, err)
	}
	id, ok := info.ID()
	if !ok || id == 0 {
		return invalidStatef("map %s has no verifiable ID", name)
	}
	e.objects = append(e.objects, fmt.Sprintf("map:%s:%d", name, id))
	if spec.InnerMap != nil {
		return verifyGenerationABIs(m, spec.InnerMap)
	}
	return nil
}

func (e *installationEvidence) recoverFlowCapacity(capacity uint32) error {
	if capacity == 0 || capacity > maxConntrackEntries {
		return maintenancef("unsupported pinned flow capacity %d", capacity)
	}
	requested := e.backend.options.ConntrackEntries
	// With no proxy assertion, recover the inactive installation's own limits,
	// not the current CLI's default flow capacity.
	if requested != 0 && requested != capacity && e.backend.options.ServiceProxyMode != "" {
		return maintenancef("flow capacity differs: configured %d, pinned %d", requested, capacity)
	}
	e.backend.options.ConntrackEntries = capacity
	return nil
}

func verifyGenerationABIs(outer *ebpf.Map, template *ebpf.MapSpec) error {
	var key uint32
	var id ebpf.MapID
	it := outer.Iterate()
	for it.Next(&key, &id) {
		if key == 0 {
			return invalidStatef("zero pinned generation")
		}
		if err := verifyGenerationABI(id, template); err != nil {
			return err
		}
	}
	return wrapError("inspect generation maps", it.Err())
}

func verifyGenerationABI(id ebpf.MapID, template *ebpf.MapSpec) (err error) {
	m, err := ebpf.NewMapFromID(id)
	if err != nil {
		return wrapError("inspect generation map", err)
	}
	defer func() { err = errors.Join(err, m.Close()) }()
	info, err := m.Info()
	if err != nil {
		return wrapError("inspect generation map ABI", err)
	}
	if !info.Frozen() || info.MaxEntries == 0 || info.MaxEntries > template.MaxEntries {
		return maintenancef("generation map %d is mutable or exceeds its capacity", id)
	}
	spec := template.Copy()
	spec.MaxEntries = info.MaxEntries
	return wrapError("verify generation map ABI", spec.Compatible(m))
}

func (e *installationEvidence) verifyPrograms(ctx context.Context) (err error) {
	fresh, err := e.loadCompatibilityPrograms(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, closeCollection(fresh)) }()
	for name, program := range fresh.Programs {
		if err := e.verifyProgram(name, program); err != nil {
			return err
		}
	}
	return wrapError("finish eBPF program verification", ctx.Err())
}

func (e *installationEvidence) loadCompatibilityPrograms(ctx context.Context) (*ebpf.Collection, error) {
	b := e.backend
	if contextErr := ctx.Err(); contextErr != nil {
		return nil, wrapError("verify eBPF programs", contextErr)
	}
	// Replacements have no initializers or constant sections: loading only
	// creates unattached programs and clones FDs; it cannot populate/freeze pins.
	for name, spec := range b.spec.Maps {
		if len(spec.Contents) != 0 || spec.Pinning != ebpf.PinNone || strings.HasPrefix(spec.Name, ".") {
			return nil, invalidStatef("map %s cannot be verified without persistent writes", name)
		}
	}
	if len(b.collection.Maps) != len(b.spec.Maps) {
		return nil, invalidStatef("compatibility verification requires the complete original map inventory")
	}
	defer btf.FlushKernelSpec()
	fresh, err := ebpf.NewCollectionWithOptions(b.spec, ebpf.CollectionOptions{MapReplacements: b.collection.Maps})
	if err != nil {
		return nil, wrapError("load unattached compatibility programs", err)
	}
	return fresh, nil
}

func (e *installationEvidence) verifyProgram(name string, fresh *ebpf.Program) error {
	b := e.backend
	pinned, err := ebpf.LoadPinnedProgram(filepath.Join(b.path, "programs", name), nil)
	if err != nil {
		return wrapError("inspect pinned program "+name, err)
	}
	b.collection.Programs[name] = pinned
	return e.verifyProgramIdentity(name, pinned, fresh)
}

func (e *installationEvidence) verifyProgramIdentity(name string, pinned, fresh *ebpf.Program) error {
	oldInfo, oldErr := pinned.Info()
	newInfo, newErr := fresh.Info()
	if err := errors.Join(oldErr, newErr); err != nil {
		return err
	}
	if oldInfo.Type != newInfo.Type || oldInfo.Tag != newInfo.Tag {
		return maintenancef("pinned program %s differs from the frozen object", name)
	}
	if err := e.backend.verifyProgramMaps(pinned, fresh); err != nil {
		return err
	}
	id, ok := oldInfo.ID()
	if !ok || id == 0 {
		return invalidStatef("program %s has no verifiable ID", name)
	}
	e.objects = append(e.objects, fmt.Sprintf("program:%s:%d:%s", name, id, oldInfo.Tag))
	return nil
}

func (e *installationEvidence) verifyRuntime() error {
	b := e.backend
	var config runtimeConfig
	if err := b.collection.Maps["runtime"].Lookup(uint32(0), &config); err != nil {
		return wrapError("inspect runtime contract", err)
	}
	cookie, err := hostNetNSCookie()
	if err != nil {
		return err
	}
	if cookie != config.HostNetNSCookie {
		return maintenancef("host netns cookie differs from pins; inspect in their host netns")
	}
	if config.Pad != 0 || (config.NetfilterReady != 0 && config.NetfilterReady != 3) {
		return invalidStatef("unrecognized pinned runtime configuration")
	}
	prefixes, err := readLocalRanges(b.collection.Maps["local_ranges"])
	if err != nil {
		return err
	}
	if err := e.recoverPathContract(prefixes, config.PathContract); err != nil {
		return err
	}
	e.objects = append(e.objects, fmt.Sprintf("runtime:%d:%x", cookie, config.PathContract))
	return nil
}

func readLocalRanges(m *ebpf.Map) ([]netip.Prefix, error) {
	info, err := m.Info()
	if err != nil {
		return nil, wrapError("inspect local pod range map", err)
	}
	if !info.Frozen() {
		return nil, invalidStatef("pinned local pod ranges are not frozen")
	}
	var prefixes []netip.Prefix
	var key prefixKey
	var value uint8
	it := m.Iterate()
	for it.Next(&key, &value) {
		prefix, err := decodeLocalRange(key)
		if err != nil || value != 1 {
			return nil, errors.Join(err, invalidStatef("invalid pinned local pod range"))
		}
		prefixes = append(prefixes, prefix)
	}
	return prefixes, wrapError("inspect local pod ranges", it.Err())
}

func decodeLocalRange(key prefixKey) (netip.Prefix, error) {
	var address netip.Addr
	switch key.Family {
	case 4:
		address = netip.AddrFrom4([4]byte(key.Bytes[:4]))
	case 6:
		address = netip.AddrFrom16(key.Bytes)
	default:
		return netip.Prefix{}, invalidStatef("unknown local pod range family")
	}
	if key.Prefixlen < 64 || key.Prefixlen > 64+128 || key.Group != 0 {
		return netip.Prefix{}, invalidStatef("invalid local pod range key")
	}
	if int(key.Prefixlen-64) > address.BitLen() {
		return netip.Prefix{}, invalidStatef("invalid local pod range key")
	}
	prefix := netip.PrefixFrom(address, int(key.Prefixlen-64))
	keys, err := localRangeKeys([]netip.Prefix{prefix})
	if err != nil || keys[key] != 1 {
		return netip.Prefix{}, invalidStatef("noncanonical local pod range key")
	}
	return prefix, nil
}

func (e *installationEvidence) recoverPathContract(prefixes []netip.Prefix, contract [32]byte) error {
	b := e.backend
	options := b.options
	if len(options.PodCIDRs) == 0 {
		options.PodCIDRs = prefixes
	}
	modes := []string{options.ServiceProxyMode}
	if options.ServiceProxyMode == "" {
		modes = []string{ServiceProxyIPTables, ServiceProxyNFTables}
	}
	for _, mode := range modes {
		candidate := options
		candidate.ServiceProxyMode, candidate.HostNetfilterPath = mode, true
		candidate, err := validatePathOptions(candidate)
		if err != nil {
			return err
		}
		actual := candidate
		actual.PodCIDRs = prefixes
		actual, err = validatePathOptions(actual)
		if err != nil {
			return err
		}
		if pathContract(candidate) == contract && pathContract(actual) == contract {
			candidate.HostNetfilterPath = b.options.HostNetfilterPath
			b.options = candidate
			return nil
		}
	}
	return maintenancef("local PodCIDRs/service proxy contract differs or cannot be recovered from pins")
}

func (e *installationEvidence) readLinks() error {
	b := e.backend
	for hook, name := range hookPrograms {
		l, err := e.readLink(name)
		if err != nil {
			return err
		}
		b.links[hook] = l
	}
	for i, hook := range netfilterHooks {
		l, err := e.readLink(hook.name)
		if err != nil {
			return err
		}
		b.netfilterLinks[i] = l
	}
	return nil
}

func (e *installationEvidence) readLink(name string) (link.Link, error) {
	l, err := link.LoadPinnedLink(filepath.Join(e.backend.path, "links", name), nil)
	if err != nil {
		return nil, wrapError("inspect pinned link "+name, err)
	}
	info, err := l.Info()
	if err != nil {
		return nil, errors.Join(err, l.Close())
	}
	if info.ID == 0 {
		return nil, errors.Join(invalidStatef("link %s has no verifiable ID", name), l.Close())
	}
	e.objects = append(e.objects, fmt.Sprintf("link:%s:%d", name, info.ID))
	return l, nil
}

func (e *installationEvidence) resolveRoot(ctx context.Context) error {
	b := e.backend
	info, err := b.links[0].Info()
	if err != nil {
		return wrapError("inspect root cgroup link", err)
	}
	if info.Cgroup() == nil || info.Cgroup().CgroupId == 0 {
		return invalidStatef("pinned root guard has no cgroup target")
	}
	b.rootID = info.Cgroup().CgroupId
	root := b.options.CgroupRoot
	if root == "" {
		root, err = findPinnedCgroupRoot(ctx, b.rootID)
		if err != nil {
			return err
		}
	}
	id, err := CgroupID(root)
	if err != nil {
		return err
	}
	if id != b.rootID {
		return maintenancef("configured cgroup root differs from pinned root")
	}
	b.options.CgroupRoot = filepath.Clean(root)
	return nil
}

func findPinnedCgroupRoot(ctx context.Context, id uint64) (string, error) {
	var root string
	err := filepath.WalkDir(lifecycleCgroupMount, func(path string, entry fs.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return wrapError("discover pinned cgroup root", err)
		}
		if errors.Is(walkErr, os.ErrNotExist) {
			return nil
		}
		if walkErr != nil || !entry.IsDir() {
			return walkErr
		}
		actual, err := CgroupID(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if actual == id {
			root = path
			return fs.SkipAll
		}
		return nil
	})
	if err != nil {
		return "", wrapError("discover pinned cgroup root; supply CgroupRoot explicitly", err)
	}
	if root == "" || root == lifecycleCgroupMount {
		return "", invalidStatef("cannot recover dedicated cgroup root %d; supply CgroupRoot explicitly", id)
	}
	return root, nil
}

func (e *installationEvidence) verifyLinks() error {
	b := e.backend
	for hook, l := range b.links {
		if l == nil {
			continue
		}
		if err := b.verifyRootLink(l, hook); err != nil {
			return err
		}
	}
	// verifyPinnedNetfilter disables deferral on error. Use only its pure
	// per-link validation while inspecting another installation.
	for i, hook := range netfilterHooks {
		if b.netfilterLinks[i] == nil {
			continue
		}
		if err := b.verifyNetfilterLink(b.netfilterLinks[i], hook); err != nil {
			return err
		}
	}
	return nil
}

func (e *installationEvidence) verifyPersistentState() error {
	b := e.backend
	if err := b.restoreBindings(); err != nil {
		return err
	}
	var active, serial uint32
	if err := b.collection.Maps["active"].Lookup(uint32(0), &active); err != nil {
		return wrapError("inspect active generation", err)
	}
	if err := b.collection.Maps["serial"].Lookup(uint32(0), &serial); err != nil {
		return wrapError("inspect generation serial", err)
	}
	if active > serial {
		return invalidStatef("active generation exceeds persistent serial")
	}
	if active == 0 {
		e.coverage = dataplane.CoverageClosed
		return nil
	}
	for _, name := range generationMaps {
		var id ebpf.MapID
		if err := b.collection.Maps[name].Lookup(active, &id); err != nil {
			return wrapError("inspect active generation map "+name, err)
		}
		if id == 0 {
			return invalidStatef("active generation map %s has no ID", name)
		}
	}
	e.coverage = dataplane.CoveragePolicy
	return nil
}

func (d *driver) Open(ctx context.Context) (dataplane.Backend, error) {
	installation, evidence, err := d.inspect(ctx)
	if err != nil {
		if evidence != nil {
			err = errors.Join(err, evidence.Close())
		}
		return nil, err
	}
	options := d.options
	if evidence != nil {
		options = evidence.backend.options
		if err := evidence.Close(); err != nil {
			return nil, err
		}
		if evidence.retirement != nil {
			return nil, maintenancef("eBPF installation is retiring; finish verified cleanup before opening it")
		}
	}
	if installation.Ownership == dataplane.InstallationAbsent && options.CgroupRoot == "" {
		return nil, invalidStatef("CgroupRoot is required to open a new eBPF installation")
	}
	if err := ctx.Err(); err != nil {
		return nil, wrapError("open eBPF installation", err)
	}
	return Open(options)
}

func (d *driver) Cleanup(ctx context.Context, expected dataplane.Installation) (err error) {
	if expected.Backend != d.Name() || expected.Location != d.options.PinPath {
		return invalidStatef("cleanup requires eBPF evidence at the configured pin path")
	}
	if expected.Ownership != dataplane.InstallationCompatible && expected.Ownership != dataplane.InstallationAbsent {
		return invalidStatef("cleanup requires absent or verified owned-compatible evidence")
	}
	lock, err := lockInstallation(d.options.PinPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, lock.Close()) }()
	actual, evidence, err := d.inspect(ctx)
	if evidence != nil {
		defer func() { err = errors.Join(err, evidence.Close()) }()
	}
	if err != nil {
		return err
	}
	if actual.Ownership == dataplane.InstallationAbsent {
		if expected.Ownership == dataplane.InstallationCompatible {
			return d.removeEmptyPinDirectories()
		}
		return nil
	}
	if actual.Ownership != dataplane.InstallationCompatible || expected.Fingerprint == "" || actual.Fingerprint != expected.Fingerprint {
		return invalidStatef("eBPF installation changed since inspection; enforcement preserved")
	}
	if err := ctx.Err(); err != nil {
		return wrapError("clean up eBPF installation", err)
	}
	// The replacement is already enforcing (or the operator explicitly drained
	// this scope). Retirement must not rewrite the predecessor's policy.
	return d.retire(evidence, actual.Fingerprint)
}

func lockInstallation(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, wrapError("open eBPF pin directory lock", err)
	}
	lock := os.NewFile(uintptr(fd), path)
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, errors.Join(wrapError("lock eBPF installation", err), lock.Close())
	}
	return lock, nil
}

// This immutable, retirement-only pin records a fully verified installation.
// It changes neither the frozen datapath ABI nor any enforcement map. Older
// lifecycle drivers reject its unknown name, and this driver never opens it.
type retirementProof struct {
	Format      uint32            `json:"format"`
	Schema      uint32            `json:"schema"`
	ProofID     uint32            `json:"proofID"`
	Artifact    [32]byte          `json:"artifact"`
	RootID      uint64            `json:"rootID"`
	Options     retirementOptions `json:"options"`
	Runtime     retirementRuntime `json:"runtime"`
	Active      uint32            `json:"active"`
	Serial      uint32            `json:"serial"`
	MapIDs      map[string]uint32 `json:"maps"`
	ProgramIDs  map[string]uint32 `json:"programs"`
	ProgramTags map[string]string `json:"tags"`
	LinkIDs     map[string]uint32 `json:"links"`
	Fingerprint string            `json:"fingerprint"`
}

type retirementOptions struct {
	PinPath          string         `json:"pinPath"`
	CgroupRoot       string         `json:"cgroupRoot"`
	ConntrackEntries uint32         `json:"flowCapacity"`
	PodCIDRs         []netip.Prefix `json:"podCIDRs"`
	ServiceProxyMode string         `json:"proxy"`
}

func (o retirementOptions) options() Options {
	return Options{
		PinPath: o.PinPath, CgroupRoot: o.CgroupRoot, ConntrackEntries: o.ConntrackEntries,
		PodCIDRs: o.PodCIDRs, ServiceProxyMode: o.ServiceProxyMode, HostNetfilterPath: true,
	}
}

type retirementRuntime struct {
	HostNetNSCookie uint64   `json:"netns"`
	PathContract    [32]byte `json:"contract"`
	NetfilterReady  uint32   `json:"ready"`
	Pad             uint32   `json:"pad"`
}

func retirementMapSpec() *ebpf.MapSpec {
	return &ebpf.MapSpec{
		Name: "npm_retire_v1", Type: ebpf.Array, KeySize: 4, ValueSize: retirementValueSize,
		MaxEntries: 1, Flags: unix.BPF_F_RDONLY_PROG,
	}
}

func (e *installationEvidence) retirementSnapshot(fingerprint string) (*retirementProof, error) {
	b := e.backend
	p := &retirementProof{
		Format: retirementFormat, Schema: pinSchema, Artifact: sha256.Sum256(_DatapathBytes),
		RootID: b.rootID, Fingerprint: fingerprint,
		Options: retirementOptions{
			PinPath: b.options.PinPath, CgroupRoot: b.options.CgroupRoot, ConntrackEntries: b.options.ConntrackEntries,
			PodCIDRs: b.options.PodCIDRs, ServiceProxyMode: b.options.ServiceProxyMode,
		},
		MapIDs: make(map[string]uint32), ProgramIDs: make(map[string]uint32),
		ProgramTags: make(map[string]string), LinkIDs: make(map[string]uint32),
	}
	for name, m := range b.collection.Maps {
		info, err := m.Info()
		if err != nil {
			return nil, wrapError("record retirement map", err)
		}
		id, _ := info.ID()
		p.MapIDs[name] = uint32(id)
	}
	for name, program := range b.collection.Programs {
		info, err := program.Info()
		if err != nil {
			return nil, wrapError("record retirement program", err)
		}
		id, _ := info.ID()
		p.ProgramIDs[name], p.ProgramTags[name] = uint32(id), info.Tag
	}
	for _, entry := range retirementPlan(b.spec) {
		if entry.directory == lifecycleLinksDir {
			info, err := e.retirementLink(entry.name).Info()
			if err != nil {
				return nil, wrapError("record retirement link", err)
			}
			p.LinkIDs[entry.name] = uint32(info.ID)
		}
	}
	err := errors.Join(
		b.collection.Maps["runtime"].Lookup(uint32(0), &p.Runtime),
		b.collection.Maps["active"].Lookup(uint32(0), &p.Active),
		b.collection.Maps["serial"].Lookup(uint32(0), &p.Serial),
	)
	return p, wrapError("record retirement state", err)
}

func (d *driver) persistRetirement(e *installationEvidence, fingerprint string) error {
	p, err := e.retirementSnapshot(fingerprint)
	if err != nil {
		return err
	}
	m, err := ebpf.NewMap(retirementMapSpec())
	if err != nil {
		return wrapError("create retirement proof", err)
	}
	e.proofMap = m
	info, err := m.Info()
	if err != nil {
		return wrapError("inspect retirement proof ID", err)
	}
	id, ok := info.ID()
	if !ok || id == 0 {
		return invalidStatef("retirement proof has no kernel ID")
	}
	p.ProofID = uint32(id)
	if validationErr := p.validate(e.backend.spec, e.backend.path); validationErr != nil {
		return validationErr
	}
	payload, err := json.Marshal(p)
	if err != nil {
		return wrapError("encode retirement proof", err)
	}
	if len(payload) > retirementValueSize {
		return invalidStatef("retirement proof exceeds its fixed ABI")
	}
	var value [retirementValueSize]byte
	copy(value[:], payload)
	if err := m.Update(uint32(0), value, ebpf.UpdateAny); err != nil {
		return wrapError("write retirement proof", err)
	}
	if err := m.Freeze(); err != nil {
		return wrapError("freeze retirement proof", err)
	}
	if err := d.cleanupStep("retirement-proof", func() error {
		return wrapError("pin retirement proof", m.Pin(filepath.Join(e.backend.path, retirementPin)))
	}); err != nil {
		return err
	}
	e.retirement = p
	return nil
}

func (e *installationEvidence) readRetirement(ctx context.Context) (bool, error) {
	m, err := ebpf.LoadPinnedMap(filepath.Join(e.backend.path, retirementPin), nil)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, wrapError("load retirement proof", err)
	}
	e.proofMap = m
	if compatibilityErr := retirementMapSpec().Compatible(m); compatibilityErr != nil {
		return false, wrapError("verify retirement proof ABI", compatibilityErr)
	}
	info, err := m.Info()
	if err != nil {
		return false, wrapError("inspect retirement proof", err)
	}
	if !info.Frozen() || info.Name != retirementMapSpec().Name {
		return false, invalidStatef("retirement proof is mutable or foreign")
	}
	var value [retirementValueSize]byte
	if readErr := m.Lookup(uint32(0), &value); readErr != nil {
		return false, wrapError("read retirement proof", readErr)
	}
	payload := bytes.TrimRight(value[:], "\x00")
	var p retirementProof
	if decodeErr := json.Unmarshal(payload, &p); decodeErr != nil {
		return false, invalidStatef("malformed retirement proof: %v", decodeErr)
	}
	canonical, err := json.Marshal(&p)
	if err != nil || !bytes.Equal(canonical, payload) {
		return false, invalidStatef("noncanonical retirement proof")
	}
	id, ok := info.ID()
	if !ok || id == 0 || uint32(id) != p.ProofID {
		return false, invalidStatef("retirement proof kernel ID differs")
	}
	e.retirement = &p
	return true, e.verifyRetirement(ctx)
}

func (p *retirementProof) validate(spec *ebpf.CollectionSpec, path string) error {
	if p.Format != retirementFormat || p.Schema != pinSchema || p.Artifact != sha256.Sum256(_DatapathBytes) {
		return maintenancef("retirement proof format/schema/frozen object differs")
	}
	if p.ProofID == 0 || p.RootID == 0 || p.Options.PinPath != path {
		return invalidStatef("retirement proof is not bound to this installation")
	}
	if err := p.validateContract(); err != nil {
		return err
	}
	if err := p.validateInventory(expectedPinInventory(spec)); err != nil {
		return err
	}
	if p.Fingerprint != p.fingerprint() {
		return invalidStatef("retirement proof fingerprint differs from its kernel IDs")
	}
	return nil
}

func (p *retirementProof) validateContract() error {
	options, err := validateOptions(p.Options.options())
	if err != nil {
		return err
	}
	if options.ConntrackEntries != p.Options.ConntrackEntries || pathContract(options) != p.Runtime.PathContract {
		return invalidStatef("retirement proof node contract differs")
	}
	if p.Runtime.HostNetNSCookie == 0 || p.Runtime.Pad != 0 || (p.Runtime.NetfilterReady != 0 && p.Runtime.NetfilterReady != 3) {
		return invalidStatef("retirement proof runtime is invalid")
	}
	if p.Active > p.Serial {
		return invalidStatef("retirement proof generation is invalid")
	}
	return nil
}

func (p *retirementProof) validateInventory(inventory map[string][]string) error {
	for kind, ids := range map[string]map[string]uint32{"maps": p.MapIDs, "programs": p.ProgramIDs, "links": p.LinkIDs} {
		if err := validateRetirementIDs(ids, inventory[kind]); err != nil {
			return err
		}
	}
	if len(p.ProgramTags) != len(p.ProgramIDs) {
		return invalidStatef("retirement proof program tag inventory differs")
	}
	for name := range p.ProgramIDs {
		tag, err := hex.DecodeString(p.ProgramTags[name])
		if err != nil || len(tag) != 8 {
			return invalidStatef("retirement proof program %s has an invalid tag", name)
		}
	}
	return nil
}

func validateRetirementIDs(ids map[string]uint32, names []string) error {
	if len(ids) != len(names) {
		return invalidStatef("retirement proof kernel inventory differs")
	}
	seen := make(map[uint32]bool, len(ids))
	for _, name := range names {
		id := ids[name]
		if id == 0 || seen[id] {
			return invalidStatef("retirement proof has a missing or aliased object %s", name)
		}
		seen[id] = true
	}
	return nil
}

func (p *retirementProof) fingerprint() string {
	objects := make([]string, 0, len(p.MapIDs)+len(p.ProgramIDs)+len(p.LinkIDs)+1)
	for name, id := range p.MapIDs {
		objects = append(objects, fmt.Sprintf("map:%s:%d", name, id))
	}
	for name, id := range p.ProgramIDs {
		objects = append(objects, fmt.Sprintf("program:%s:%d:%s", name, id, p.ProgramTags[name]))
	}
	for name, id := range p.LinkIDs {
		objects = append(objects, fmt.Sprintf("link:%s:%d", name, id))
	}
	objects = append(objects, fmt.Sprintf("runtime:%d:%x", p.Runtime.HostNetNSCookie, p.Runtime.PathContract))
	return installationFingerprint(objects)
}

type retirementEntry struct {
	directory, name string
}

func (entry retirementEntry) relative() string { return filepath.Join(entry.directory, entry.name) }

// Every interruption leaves a suffix of this exact plan. Schema and the
// runtime/range anchors survive until all links, programs and other maps go.
func retirementPlan(spec *ebpf.CollectionSpec) []retirementEntry {
	inventory := expectedPinInventory(spec)
	plan := make([]retirementEntry, 0, len(spec.Maps)+len(spec.Programs)+len(inventory["links"])+3)
	for _, hook := range netfilterHooks {
		plan = append(plan, retirementEntry{"links", hook.name})
	}
	for _, name := range hookPrograms {
		plan = append(plan, retirementEntry{"links", name})
	}
	slices.Sort(inventory["programs"])
	for _, name := range inventory["programs"] {
		plan = append(plan, retirementEntry{"programs", name})
	}
	slices.Sort(inventory["maps"])
	for _, name := range inventory["maps"] {
		if name != "schema" && name != "runtime" && name != "local_ranges" {
			plan = append(plan, retirementEntry{"maps", name})
		}
	}
	for _, name := range []string{"local_ranges", "runtime", "schema"} {
		plan = append(plan, retirementEntry{"maps", name})
	}
	for _, name := range []string{"links", "programs", "maps"} {
		plan = append(plan, retirementEntry{"", name})
	}
	return plan
}

func (e *installationEvidence) verifyRetirement(ctx context.Context) error {
	if err := e.retirement.validate(e.backend.spec, e.backend.path); err != nil {
		return err
	}
	if err := e.readRetirementObjects(); err != nil {
		return err
	}
	if err := e.verifyRetirementContract(); err != nil {
		return err
	}
	for name, m := range e.backend.collection.Maps {
		if err := e.verifyMap(name, e.backend.spec.Maps[name], m); err != nil {
			return err
		}
	}
	if err := e.verifyRetirementContents(); err != nil {
		return err
	}
	if err := e.verifyRetirementPrograms(ctx); err != nil {
		return err
	}
	if err := e.verifyLinks(); err != nil {
		return err
	}
	return wrapError("finish retirement inspection", ctx.Err())
}

func (e *installationEvidence) readRetirementObjects() error {
	remaining := false
	for _, entry := range retirementPlan(e.backend.spec) {
		_, err := os.Lstat(filepath.Join(e.backend.path, entry.relative()))
		if errors.Is(err, os.ErrNotExist) {
			if remaining {
				return invalidStatef("retirement inventory has an out-of-order gap at %s", entry.relative())
			}
			continue
		}
		if err != nil {
			return wrapError("inspect retirement inventory", err)
		}
		remaining = true
		if err := e.readRetirementObject(entry); err != nil {
			return err
		}
	}
	return nil
}

func (e *installationEvidence) readRetirementObject(entry retirementEntry) error {
	b, p := e.backend, e.retirement
	path := filepath.Join(b.path, entry.relative())
	switch entry.directory {
	case lifecycleMapsDir:
		m, err := ebpf.LoadPinnedMap(path, nil)
		if err != nil {
			return wrapError("load retiring map", err)
		}
		b.collection.Maps[entry.name] = m
		info, err := m.Info()
		if err != nil {
			return wrapError("inspect retiring map ID", err)
		}
		id, ok := info.ID()
		if !ok || uint32(id) != p.MapIDs[entry.name] {
			return invalidStatef("retiring map %s is foreign", entry.name)
		}
	case lifecycleProgsDir:
		program, err := ebpf.LoadPinnedProgram(path, nil)
		if err != nil {
			return wrapError("load retiring program", err)
		}
		b.collection.Programs[entry.name] = program
		info, err := program.Info()
		if err != nil {
			return wrapError("inspect retiring program ID", err)
		}
		id, ok := info.ID()
		if !ok || uint32(id) != p.ProgramIDs[entry.name] || info.Tag != p.ProgramTags[entry.name] {
			return invalidStatef("retiring program %s is foreign", entry.name)
		}
	case lifecycleLinksDir:
		return e.readRetirementLink(entry.name)
	}
	return nil
}

func (e *installationEvidence) readRetirementLink(name string) error {
	l, err := e.readLink(name)
	if err != nil {
		return err
	}
	for i, hook := range hookPrograms {
		if name == hook {
			e.backend.links[i] = l
		}
	}
	for i, hook := range netfilterHooks {
		if name == hook.name {
			e.backend.netfilterLinks[i] = l
		}
	}
	info, err := l.Info()
	if err != nil {
		return wrapError("inspect retiring link ID", err)
	}
	if uint32(info.ID) != e.retirement.LinkIDs[name] {
		return invalidStatef("retiring link %s is foreign", name)
	}
	return nil
}

func (e *installationEvidence) verifyRetirementContract() error {
	b, p := e.backend, e.retirement
	cookie, err := hostNetNSCookie()
	if err != nil {
		return err
	}
	if cookie != p.Runtime.HostNetNSCookie {
		return maintenancef("retirement host network namespace differs")
	}
	if capacityErr := e.recoverFlowCapacity(p.Options.ConntrackEntries); capacityErr != nil {
		return capacityErr
	}
	b.spec.Maps["flows"].MaxEntries = p.Options.ConntrackEntries
	if contractErr := e.recoverPathContract(p.Options.PodCIDRs, p.Runtime.PathContract); contractErr != nil {
		return contractErr
	}
	if b.options.CgroupRoot != "" && filepath.Clean(b.options.CgroupRoot) != p.Options.CgroupRoot {
		return maintenancef("retirement cgroup root contract differs")
	}
	b.options.CgroupRoot, b.rootID = p.Options.CgroupRoot, p.RootID
	id, err := CgroupID(b.options.CgroupRoot)
	if errors.Is(err, os.ErrNotExist) && b.links[0] == nil && b.links[1] == nil {
		return nil
	}
	if err != nil {
		return err
	}
	if id != b.rootID {
		return maintenancef("retirement cgroup root ID differs")
	}
	return nil
}

func (e *installationEvidence) verifyRetirementContents() error {
	b, p := e.backend, e.retirement
	if m := b.collection.Maps["schema"]; m != nil {
		var version uint32
		if err := m.Lookup(uint32(0), &version); err != nil {
			return wrapError("inspect retiring schema", err)
		}
		if version != p.Schema {
			return maintenancef("retiring schema changed")
		}
	}
	if m := b.collection.Maps["runtime"]; m != nil {
		var config runtimeConfig
		if err := m.Lookup(uint32(0), &config); err != nil {
			return wrapError("inspect retiring runtime", err)
		}
		if config != runtimeConfig(p.Runtime) {
			return invalidStatef("retiring runtime contract changed")
		}
	}
	if m := b.collection.Maps["local_ranges"]; m != nil {
		prefixes, err := readLocalRanges(m)
		if err != nil {
			return err
		}
		if err := e.recoverPathContract(prefixes, p.Runtime.PathContract); err != nil {
			return err
		}
	}
	return e.verifyRetirementGenerations()
}

func (e *installationEvidence) verifyRetirementGenerations() error {
	for name, expected := range map[string]uint32{"active": e.retirement.Active, "serial": e.retirement.Serial} {
		m := e.backend.collection.Maps[name]
		if m == nil {
			continue
		}
		var actual uint32
		if err := m.Lookup(uint32(0), &actual); err != nil {
			return wrapError("inspect retiring generation", err)
		}
		if actual != expected {
			return invalidStatef("retiring %s generation changed", name)
		}
	}
	return nil
}

func (e *installationEvidence) verifyRetirementPrograms(ctx context.Context) (err error) {
	if len(e.backend.collection.Programs) == 0 {
		return nil
	}
	fresh, err := e.loadCompatibilityPrograms(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, closeCollection(fresh)) }()
	for name, pinned := range e.backend.collection.Programs {
		if err := e.verifyProgramIdentity(name, pinned, fresh.Programs[name]); err != nil {
			return err
		}
	}
	return nil
}

type pinnedRetirementObject interface {
	Unpin() error
	Close() error
}

func (e *installationEvidence) retirementLink(name string) link.Link {
	for i, hook := range hookPrograms {
		if hook == name {
			return e.backend.links[i]
		}
	}
	for i, hook := range netfilterHooks {
		if hook.name == name {
			return e.backend.netfilterLinks[i]
		}
	}
	return nil
}

func (e *installationEvidence) retirementObject(entry retirementEntry) pinnedRetirementObject {
	switch entry.directory {
	case lifecycleMapsDir:
		if m := e.backend.collection.Maps[entry.name]; m != nil {
			return m
		}
	case lifecycleProgsDir:
		if p := e.backend.collection.Programs[entry.name]; p != nil {
			return p
		}
	case lifecycleLinksDir:
		return e.retirementLink(entry.name)
	}
	return nil
}

func (e *installationEvidence) forgetRetirementObject(entry retirementEntry) {
	switch entry.directory {
	case lifecycleMapsDir:
		delete(e.backend.collection.Maps, entry.name)
	case lifecycleProgsDir:
		delete(e.backend.collection.Programs, entry.name)
	case lifecycleLinksDir:
		for i, name := range hookPrograms {
			if name == entry.name {
				e.backend.links[i] = nil
			}
		}
		for i, hook := range netfilterHooks {
			if hook.name == entry.name {
				e.backend.netfilterLinks[i] = nil
			}
		}
	}
}

func (d *driver) retire(e *installationEvidence, fingerprint string) error {
	if e.retirement == nil {
		if err := d.persistRetirement(e, fingerprint); err != nil {
			return err
		}
	}
	for _, entry := range retirementPlan(e.backend.spec) {
		if err := d.retireEntry(e, entry); err != nil {
			return err
		}
	}
	if err := d.cleanupStep("retirement-proof-remove", func() error {
		if err := e.proofMap.Unpin(); err != nil {
			return wrapError("unpin retirement proof last", err)
		}
		m := e.proofMap
		e.proofMap = nil
		return wrapError("close retirement proof", m.Close())
	}); err != nil {
		return err
	}
	return d.removeEmptyPinDirectories()
}

func (d *driver) retireEntry(e *installationEvidence, entry retirementEntry) error {
	if entry.directory == "" {
		return d.removeEmptyDirectory(entry.name)
	}
	object := e.retirementObject(entry)
	if object == nil {
		return nil
	}
	return d.cleanupStep(entry.relative(), func() error {
		if err := object.Unpin(); err != nil {
			return wrapError("unpin verified retiring object", err)
		}
		e.forgetRetirementObject(entry)
		return wrapError("close verified retiring object", object.Close())
	})
}

func (d *driver) cleanupStep(name string, action func() error) error {
	if d.cleanupHook != nil {
		if err := d.cleanupHook("before:" + name); err != nil {
			return err
		}
	}
	if err := action(); err != nil {
		return err
	}
	if d.cleanupHook != nil {
		return d.cleanupHook("after:" + name)
	}
	return nil
}

func (d *driver) removeEmptyDirectory(name string) error {
	path := filepath.Join(d.options.PinPath, name)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return wrapError("inspect empty retirement directory", err)
	}
	step := name
	if step == "" {
		step = "pin-root"
	}
	return d.cleanupStep(step, func() error {
		return wrapError("remove empty retirement directory", os.Remove(path))
	})
}

func (d *driver) removeEmptyPinDirectories() error {
	for _, name := range []string{"links", "programs", "maps", ""} {
		if err := d.removeEmptyDirectory(name); err != nil {
			return err
		}
	}
	return nil
}
