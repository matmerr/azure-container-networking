//go:build linux

// Package datapath implements shared, pinned post-DNAT policy enforcement.
package datapath

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
	"k8s.io/apimachinery/pkg/types"
)

type Options struct {
	PinPath           string
	CgroupRoot        string
	ConntrackEntries  uint32
	PodCIDRs          []netip.Prefix
	HostNetfilterPath bool
	ServiceProxyMode  ServiceProxyMode
}

type Backend struct {
	mu             sync.Mutex
	path           string
	rootID         uint64
	rootDepth      int
	lock           *os.File
	collection     *ebpf.Collection
	spec           *ebpf.CollectionSpec
	bound          map[[32]byte]boundEndpoint
	links          [2]link.Link
	netfilterLinks [4]link.Link
	options        Options
	owned          bool
	hostPolicyID   ebpf.ProgramID
	generations    generationStore
	conditions     []dataplane.Condition
	closed         bool
}

type runtimeConfig struct {
	HostNetNSCookie uint64
	PathContract    [32]byte
	NetfilterReady  uint32
	Pad             uint32
}

var (
	generationMaps = []string{"endpoints", "classes", "rules", "addresses", "members", "prefixes", "named_ports", "hosts", "own_addresses", "local_addresses"}
	hookPrograms   = [2]string{"pod_egress", "pod_ingress"}
	hookTypes      = [2]ebpf.AttachType{ebpf.AttachCGroupInetEgress, ebpf.AttachCGroupInetIngress}
)

func validateOptions(options Options) (Options, error) {
	for name, path := range map[string]string{"PinPath": options.PinPath, "CgroupRoot": options.CgroupRoot} {
		if !filepath.IsAbs(path) || filepath.Clean(path) == "/" {
			return options, invalidStatef("%s must be an absolute, dedicated directory", name)
		}
	}
	options.PinPath, options.CgroupRoot = filepath.Clean(options.PinPath), filepath.Clean(options.CgroupRoot)
	if options.ConntrackEntries == 0 {
		options.ConntrackEntries = defaultConntrackEntries
	}
	if options.ConntrackEntries > maxConntrackEntries {
		return options, invalidStatef("ConntrackEntries exceeds %d", maxConntrackEntries)
	}
	return validatePathOptions(options)
}

// CgroupID returns the kernel cgroup-v2 identifier (also used by BPF helpers).
// It uses the file handle, not a namespace-relative path or a guessed inode.
func CgroupID(path string) (uint64, error) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, wrapError("stat cgroup", err)
	}
	if !info.IsDir() {
		return 0, invalidStatef("cgroup path must be a directory")
	}
	var fs unix.Statfs_t
	if statErr := unix.Statfs(path, &fs); statErr != nil {
		return 0, wrapError("inspect cgroup filesystem", statErr)
	}
	if fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return 0, invalidStatef("cgroup path is not on cgroup v2")
	}
	handle, _, err := unix.NameToHandleAt(unix.AT_FDCWD, path, 0)
	if err != nil {
		return 0, fmt.Errorf("cgroup file handle: %w", err)
	}
	bytes := handle.Bytes()
	if len(bytes) != 8 {
		return 0, invalidStatef("unexpected cgroup handle length %d", len(bytes))
	}
	id := binary.NativeEndian.Uint64(bytes)
	if id == 0 {
		return 0, invalidStatef("cgroup ID zero is reserved")
	}
	return id, nil
}

func hostNetNSCookie() (cookie uint64, err error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, wrapError("open netns cookie socket", err)
	}
	defer func() { err = errors.Join(err, unix.Close(fd)) }()
	cookie, err = unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
	if err == nil && cookie == 0 {
		err = invalidStatef("host network namespace cookie is zero")
	}
	return cookie, wrapError("read host netns cookie", err)
}

func loadSpec() (*ebpf.CollectionSpec, error) {
	spec, err := loadDatapath()
	if err != nil {
		return nil, err
	}
	for name := range spec.Maps {
		if strings.HasSuffix(name, "_template") {
			delete(spec.Maps, name)
		}
	}
	return spec, nil
}

// Open must run in the node host network namespace. Root guards deny unknown
// socket cgroups; netfilter authorizes backend tuples after host PREROUTING DNAT.
func openBackend(options Options) (_ *Backend, err error) {
	options, err = validateOptions(options)
	if err != nil {
		return nil, err
	}
	id, err := CgroupID(options.CgroupRoot)
	if err != nil {
		return nil, err
	}
	cookie, err := hostNetNSCookie()
	if err != nil {
		return nil, err
	}
	// CO-RE needs kernel BTF only while loading, not for steady-state publication.
	defer btf.FlushKernelSpec()
	b := &Backend{path: options.PinPath, rootID: id, options: options, bound: make(map[[32]byte]boundEndpoint)}
	defer func() {
		if err != nil {
			err = b.closeAfterOpenError(err)
		}
	}()
	if openErr := b.openPinDirectory(); openErr != nil {
		return nil, openErr
	}
	if openErr := b.openCollection(options.ConntrackEntries); openErr != nil {
		return nil, openErr
	}
	if configErr := b.configureRuntime(cookie); configErr != nil {
		return nil, configErr
	}
	if restoreErr := b.restoreBindings(); restoreErr != nil {
		return nil, restoreErr
	}
	if restoreErr := b.restoreGenerations(); restoreErr != nil {
		return nil, restoreErr
	}
	if b.rootDepth, err = checkCgroupHierarchy(options.CgroupRoot, b.rootID); err != nil {
		return nil, err
	}
	if attachErr := b.checkRootPrograms(options.CgroupRoot); attachErr != nil {
		return nil, attachErr
	}
	if attachErr := b.attachNetfilter(); attachErr != nil {
		return nil, attachErr
	}
	if attachErr := b.attachRoot(options.CgroupRoot); attachErr != nil {
		return nil, attachErr
	}
	if err := b.enableNetfilter(); err != nil {
		return nil, err
	}
	return b, nil
}

func (b *Backend) failClosedOpenError() error {
	if !b.owned {
		return nil
	}
	if b.collection != nil {
		return b.quarantine()
	}
	// A lock failure belongs to another live writer; do not mutate its state.
	if b.lock == nil {
		return nil
	}
	m, err := ebpf.LoadPinnedMap(filepath.Join(b.path, "maps", "active"), nil)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return wrapError("load quarantine map", err)
	}
	return errors.Join(m.Update(uint32(0), uint32(0), ebpf.UpdateAny), m.Close())
}

func (b *Backend) openPinDirectory() error {
	if err := os.MkdirAll(b.path, 0o700); err != nil {
		return wrapError("create pin directory", err)
	}
	lock, err := os.Open(b.path)
	if err != nil {
		return wrapError("open pin directory", err)
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return errors.Join(err, lock.Close())
	}
	b.lock = lock
	if err := b.checkPinSchema(); err != nil {
		return err
	}
	for _, directory := range []string{"maps", "programs", "links"} {
		if err := os.MkdirAll(filepath.Join(b.path, directory), 0o700); err != nil {
			return wrapError("create object pin directory", err)
		}
	}
	return b.createPinSchema()
}

func (b *Backend) openCollection(entries uint32) (err error) {
	b.spec, err = loadSpec()
	if err != nil {
		return err
	}
	b.spec.Maps["flows"].MaxEntries = entries
	replacements, err := b.loadPinnedMaps()
	if err != nil {
		return err
	}
	defer func() {
		for _, m := range replacements {
			err = errors.Join(err, m.Close())
		}
	}()
	b.collection, err = ebpf.NewCollectionWithOptions(b.spec, ebpf.CollectionOptions{MapReplacements: replacements})
	if err != nil {
		return fmt.Errorf("load post-DNAT BPF (requires Linux 6.15+, netfilter BPF/dynptr/BTF, CONFIG_CGROUP_BPF/SOCK_CGROUP_DATA and BPF privileges): %w", err)
	}
	for name, m := range b.collection.Maps {
		if replacements[name] == nil {
			if pinErr := m.Pin(filepath.Join(b.path, "maps", name)); pinErr != nil {
				return wrapError("pin map "+name, pinErr)
			}
		}
	}
	for name, program := range b.collection.Programs {
		if reuseErr := b.reuseProgram(name, program); reuseErr != nil {
			return reuseErr
		}
	}
	return nil
}

func (b *Backend) loadPinnedMaps() (out map[string]*ebpf.Map, err error) {
	out = make(map[string]*ebpf.Map)
	loaded := out
	defer func() {
		if err != nil {
			for _, m := range loaded {
				err = errors.Join(err, m.Close())
			}
		}
	}()
	for name, spec := range b.spec.Maps {
		m, loadErr := ebpf.LoadPinnedMap(filepath.Join(b.path, "maps", name), nil)
		if errors.Is(loadErr, os.ErrNotExist) {
			continue
		}
		if loadErr != nil {
			return nil, fmt.Errorf("load map %s: %w", name, loadErr)
		}
		out[name] = m
		if name == "bindings" {
			info, infoErr := m.Info()
			if infoErr != nil {
				return nil, wrapError("inspect pinned bindings", infoErr)
			}
			spec = bindingSpecForFlags(spec, info.Flags)
			b.spec.Maps[name] = spec
		}
		if err = spec.Compatible(m); err != nil {
			return nil, errors.Join(maintenancef("incompatible map %s", name), err)
		}
	}
	return out, nil
}

func (b *Backend) reuseProgram(name string, fresh *ebpf.Program) error {
	path := filepath.Join(b.path, "programs", name)
	pinned, err := ebpf.LoadPinnedProgram(path, nil)
	if errors.Is(err, os.ErrNotExist) {
		return wrapError("pin program "+name, fresh.Pin(path))
	}
	if err != nil {
		return wrapError("load pinned program "+name, err)
	}
	oldInfo, oldErr := pinned.Info()
	newInfo, newErr := fresh.Info()
	if oldErr != nil || newErr != nil {
		return errors.Join(oldErr, newErr, pinned.Close())
	}
	if oldInfo.Tag != newInfo.Tag || oldInfo.Type != newInfo.Type {
		return errors.Join(maintenancef("program %s changed; explicit upgrade required", name), pinned.Close())
	}
	if err := b.verifyProgramMaps(pinned, fresh); err != nil {
		return errors.Join(err, pinned.Close())
	}
	if err := fresh.Close(); err != nil {
		return errors.Join(err, pinned.Close())
	}
	b.collection.Programs[name] = pinned
	return nil
}

func (b *Backend) verifyProgramMaps(program, fresh *ebpf.Program) error {
	info, err := program.Info()
	if err != nil {
		return wrapError("inspect pinned program", err)
	}
	ids, ok := info.MapIDs()
	if !ok {
		return invalidStatef("kernel did not report program map IDs")
	}
	freshInfo, err := fresh.Info()
	if err != nil {
		return wrapError("inspect fresh program maps", err)
	}
	freshIDs, ok := freshInfo.MapIDs()
	if !ok {
		return invalidStatef("kernel did not report fresh program map IDs")
	}
	want := make(map[ebpf.MapID]bool, len(freshIDs))
	for _, id := range freshIDs {
		want[id] = true
	}
	for _, id := range ids {
		if !want[id] {
			return invalidStatef("program refers to unowned map %d", id)
		}
	}
	if len(ids) != len(want) {
		return invalidStatef("pinned program map set differs")
	}
	return nil
}

func (b *Backend) configureRuntime(cookie uint64) error {
	var config runtimeConfig
	if err := b.collection.Maps["runtime"].Lookup(uint32(0), &config); err != nil {
		return wrapError("read runtime configuration", err)
	}
	contract := pathContract(b.options)
	if config.HostNetNSCookie != 0 && config.HostNetNSCookie != cookie {
		return maintenancef("host netns cookie differs from pins; Open must run in the node host netns")
	}
	if config.HostNetNSCookie != 0 && config.PathContract != contract {
		return maintenancef("local PodCIDRs/service proxy contract differs from pins")
	}
	if config.HostNetNSCookie == cookie {
		if config.NetfilterReady == 0 {
			return nil
		}
		if err := b.verifyPinnedNetfilter(); err != nil {
			return err
		}
		return b.verifyPinnedRoots()
	}
	if err := b.configureLocalRanges(); err != nil {
		return err
	}
	return wrapError("write runtime configuration", b.collection.Maps["runtime"].Update(uint32(0), runtimeConfig{HostNetNSCookie: cookie, PathContract: contract}, ebpf.UpdateAny))
}

func (b *Backend) restoreBindings() error {
	var id uint64
	var value binding
	it := b.collection.Maps["bindings"].Iterate()
	for it.Next(&id, &value) {
		if id == 0 || id == b.rootID || value.Token == 0 {
			return invalidStatef("invalid pinned cgroup binding")
		}
		if _, exists := b.bound[value.UID]; exists {
			return invalidStatef("duplicate UID in pinned bindings")
		}
		b.bound[value.UID] = boundEndpoint{id, value}
	}
	return wrapError("iterate pinned bindings", it.Err())
}

func (b *Backend) restoreGenerations() error {
	var active, serial uint32
	err := errors.Join(b.collection.Maps["active"].Lookup(uint32(0), &active), b.collection.Maps["serial"].Lookup(uint32(0), &serial))
	if err != nil {
		return err
	}
	if active > serial {
		return invalidStatef("active generation exceeds persistent serial")
	}
	return b.collectGenerations(active)
}

func (b *Backend) attachRoot(path string) error {
	for hook := range b.links {
		pin := filepath.Join(b.path, "links", hookPrograms[hook])
		l, err := link.LoadPinnedLink(pin, nil)
		if errors.Is(err, os.ErrNotExist) {
			l, err = link.AttachCgroup(link.CgroupOptions{Path: path, Attach: hookTypes[hook], Program: b.collection.Programs[hookPrograms[hook]]})
			if err != nil {
				return wrapError("attach root cgroup hook", err)
			}
			if err = l.Pin(pin); err != nil {
				return errors.Join(err, l.Close())
			}
		} else if err != nil {
			return wrapError("load root cgroup hook", err)
		}
		b.links[hook] = l
		if err := b.verifyRootLink(l, hook); err != nil {
			return err
		}
	}
	return nil
}

func (b *Backend) verifyRootLink(l link.Link, hook int) error {
	info, err := l.Info()
	if err != nil {
		return wrapError("inspect root cgroup hook", err)
	}
	pi, err := b.collection.Programs[hookPrograms[hook]].Info()
	if err != nil {
		return wrapError("inspect root hook program", err)
	}
	id, ok := pi.ID()
	cgroup := info.Cgroup()
	if !ok || cgroup == nil || info.Program != id || uint32(cgroup.AttachType) != uint32(hookTypes[hook]) {
		return invalidStatef("unexpected pinned cgroup root/program/hook for %s", hookPrograms[hook])
	}
	if cgroup.CgroupId != b.rootID {
		return maintenancef("configured cgroup root differs from pinned %s root", hookPrograms[hook])
	}
	return nil
}

func (b *Backend) checkOpen() error {
	if b.closed || b.collection == nil {
		return invalidStatef("datapath backend is closed")
	}
	return nil
}

func (b *Backend) quarantine() error {
	b.conditions = nil
	return wrapError("quarantine active generation", b.collection.Maps["active"].Update(uint32(0), uint32(0), ebpf.UpdateAny))
}

// FailClosed quarantines managed socket traffic and host packets touching local
// pod ranges, except recognized neighbor discovery, until a successful Apply.
func (b *Backend) FailClosed() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.checkOpen(); err != nil {
		return err
	}
	return b.quarantine()
}

func newToken() (uint64, error) {
	var bytes [8]byte
	for {
		if _, err := rand.Read(bytes[:]); err != nil {
			return 0, wrapError("generate binding token", err)
		}
		if token := binary.LittleEndian.Uint64(bytes[:]); token != 0 {
			return token, nil
		}
	}
}

// Bind registers a pod cgroup. Unknown and newly registered cgroups are denied
// before any snapshot publication; healthy idempotent binds preserve their token.
func (b *Backend) Bind(uid types.UID, cgroupID uint64) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.checkOpen(); err != nil {
		return err
	}
	if uid == "" || cgroupID == 0 || cgroupID == b.rootID {
		return invalidStatef("Bind requires a UID and non-root pod cgroup ID")
	}
	key := uidKey(uid)
	if old, ok := b.bound[key]; ok {
		if old.CgroupID == cgroupID {
			return b.verifyBinding(old)
		}
		if err := b.unbindRecord(old); err != nil {
			return errors.Join(err, b.quarantine())
		}
		delete(b.bound, key)
	}
	token, err := newToken()
	if err != nil {
		return err
	}
	record := boundEndpoint{cgroupID, binding{key, token}}
	if err := b.collection.Maps["bindings"].Update(cgroupID, record.Binding, ebpf.UpdateAny); err != nil {
		return errors.Join(err, b.quarantine())
	}
	for hash, old := range b.bound {
		if old.CgroupID == cgroupID {
			delete(b.bound, hash)
		}
	}
	b.bound[key] = record
	return nil
}

func (b *Backend) verifyBinding(record boundEndpoint) error {
	var current binding
	if err := b.collection.Maps["bindings"].Lookup(record.CgroupID, &current); err != nil {
		return errors.Join(err, b.quarantine())
	}
	if current != record.Binding {
		return errors.Join(invalidStatef("pinned binding changed unexpectedly"), b.quarantine())
	}
	return nil
}

func (b *Backend) unbindRecord(record boundEndpoint) error {
	err := b.collection.Maps["bindings"].Delete(record.CgroupID)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return wrapError("remove cgroup binding", err)
}

// Unbind removes authorization only; the two root hooks always remain attached,
// so removed/unknown cgroups immediately return to default deny.
func (b *Backend) Unbind(uid types.UID) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.checkOpen(); err != nil {
		return err
	}
	key := uidKey(uid)
	record, ok := b.bound[key]
	if !ok {
		return nil
	}
	if err := b.unbindRecord(record); err != nil {
		return errors.Join(err, b.quarantine())
	}
	delete(b.bound, key)
	return nil
}

func (b *Backend) Apply(snapshot *policy.Snapshot, local map[types.UID]uint64, hosts []netip.Addr) (err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if checkErr := b.checkOpen(); checkErr != nil {
		return checkErr
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, b.quarantine())
		}
	}()
	if b.owned {
		if verifyErr := b.verifyPinnedNetfilter(); verifyErr != nil {
			return verifyErr
		}
	}
	data, err := encode(snapshot, local, b.bound, hosts)
	if err != nil {
		return err
	}
	if validateErr := b.validateLocalAddresses(snapshot, local); validateErr != nil {
		return validateErr
	}
	generation, err := b.nextGeneration()
	if err != nil {
		return err
	}
	if prepareErr := b.prepareGeneration(generation, data); prepareErr != nil {
		return prepareErr
	}
	if publishErr := b.collection.Maps["active"].Update(uint32(0), generation, ebpf.UpdateAny); publishErr != nil {
		return wrapError("publish active generation", publishErr)
	}
	if finishErr := errors.Join(b.pruneBindings(local), b.collectGenerations(generation)); finishErr != nil {
		return finishErr
	}
	b.conditions = classLimitConditions(snapshot, local)
	return nil
}

func (b *Backend) nextGeneration() (uint32, error) {
	var current, serial uint32
	if err := b.collection.Maps["active"].Lookup(uint32(0), &current); err != nil {
		return 0, wrapError("read active generation", err)
	}
	if err := b.collectGenerations(current); err != nil {
		return 0, err
	}
	if err := b.collection.Maps["serial"].Lookup(uint32(0), &serial); err != nil {
		return 0, wrapError("read generation serial", err)
	}
	if serial == ^uint32(0) {
		return 0, invalidStatef("generation serial exhausted; explicit maintenance required")
	}
	serial++
	return serial, wrapError("write generation serial", b.collection.Maps["serial"].Update(uint32(0), serial, ebpf.UpdateAny))
}

func (b *Backend) pruneBindings(local map[types.UID]uint64) error {
	desired := make(map[[32]byte]uint64, len(local))
	for uid, id := range local {
		desired[uidKey(uid)] = id
	}
	var errs []error
	for hash, record := range b.bound {
		if desired[hash] == record.CgroupID {
			continue
		}
		if err := b.unbindRecord(record); err != nil {
			errs = append(errs, err)
			continue
		}
		delete(b.bound, hash)
	}
	return errors.Join(errs...)
}

func populate(m *ebpf.Map, batch rows) error {
	if batch.count != 0 {
		n, err := m.BatchUpdate(batch.keys, batch.values, nil)
		if err != nil || n != batch.count {
			return errors.Join(invalidStatef("batch wrote %d/%d", n, batch.count), err)
		}
	}
	return wrapError("freeze generation map", m.Freeze())
}

func (b *Backend) prepareGeneration(generation uint32, data encoded) (err error) {
	inner := make([]*ebpf.Map, 0, len(generationMaps))
	defer func() {
		for _, m := range inner {
			err = errors.Join(err, m.Close())
		}
	}()
	for _, name := range generationMaps {
		batch, ok := data[name]
		if !ok {
			return invalidStatef("missing encoded map %s", name)
		}
		spec, specErr := generationMapSpec(name, b.spec.Maps[name].InnerMap, batch.count)
		if specErr != nil {
			return specErr
		}
		m, createErr := ebpf.NewMap(spec)
		if createErr != nil {
			return fmt.Errorf("create %s: %w", name, createErr)
		}
		inner = append(inner, m)
		if err = populate(m, batch); err != nil {
			return fmt.Errorf("populate %s: %w", name, err)
		}
	}
	// Independent map-in-map syscalls share RCU waits; publication still waits for all.
	store := b.generationStore()
	return parallelGenerationMaps(func(i int, name string) error {
		return store.install(name, generation, inner[i])
	})
}

func (b *Backend) collectGenerations(keep uint32) error {
	store := b.generationStore()
	return parallelGenerationMaps(func(_ int, name string) error {
		return store.collect(name, keep)
	})
}

func parallelGenerationMaps(operation func(int, string) error) error {
	var workers sync.WaitGroup
	errs := make([]error, len(generationMaps))
	// This fixed schema bounds fan-out to ten maps, never to endpoint count.
	for i, name := range generationMaps {
		workers.Add(1)
		go func() {
			defer workers.Done()
			errs[i] = operation(i, name)
		}()
	}
	workers.Wait()
	return errors.Join(errs...)
}

func collectMapGenerations(m *ebpf.Map, keep uint32) error {
	var key, id uint32
	var remove []uint32
	it := m.Iterate()
	for it.Next(&key, &id) {
		if key != keep || keep == 0 {
			remove = append(remove, key)
		}
	}
	errs := []error{it.Err()}
	for _, key := range remove {
		if err := m.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Close releases userspace FDs only. All cgroup/netfilter links and referenced
// policy state remain pinned, including default deny for unknown workloads.
func (b *Backend) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil
	}
	b.closed = true
	var errs []error
	for _, l := range b.links {
		if l != nil {
			errs = append(errs, l.Close())
		}
	}
	for _, l := range b.netfilterLinks {
		if l != nil {
			errs = append(errs, l.Close())
		}
	}
	if b.collection != nil {
		errs = append(errs, closeCollection(b.collection))
	}
	if b.lock != nil {
		errs = append(errs, b.lock.Close())
	}
	return errors.Join(errs...)
}
