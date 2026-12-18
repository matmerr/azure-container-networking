//go:build linux

package datapath

import (
	"crypto/sha256"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
	"k8s.io/apimachinery/pkg/types"
)

const pinSchema = uint32(3)

type ServiceProxyMode = string

const (
	ServiceProxyIPTables ServiceProxyMode = "iptables"
	ServiceProxyNFTables ServiceProxyMode = "nftables"
)

type netfilterHook struct {
	name         string
	family, hook uint32
}

var netfilterHooks = [4]netfilterHook{
	{"ipv4_input", unix.AF_INET, 1},
	{"ipv4_forward", unix.AF_INET, 2},
	{"ipv6_input", unix.AF_INET6, 1},
	{"ipv6_forward", unix.AF_INET6, 2},
}

// FORWARD/INPUT follow PREROUTING DNAT and precede POSTROUTING SNAT.
const netfilterPriority = int32(10)

func validatePathOptions(options Options) (Options, error) {
	if !options.HostNetfilterPath {
		return options, invalidStatef("HostNetfilterPath must assert host INPUT/FORWARD coverage, source validation and no bypass")
	}
	if options.ServiceProxyMode != ServiceProxyIPTables && options.ServiceProxyMode != ServiceProxyNFTables {
		return options, invalidStatef("ServiceProxyMode must be iptables or nftables; IPVS and unknown NAT paths are unsupported")
	}
	if len(options.PodCIDRs) == 0 || len(options.PodCIDRs) > 64 {
		return options, invalidStatef("PodCIDRs requires 1..64 local-node pod prefixes")
	}
	options.PodCIDRs = slices.Clone(options.PodCIDRs)
	for _, prefix := range options.PodCIDRs {
		if !prefix.IsValid() || prefix.Bits() == 0 || prefix != prefix.Masked() || prefix.Addr().Is4In6() {
			return options, invalidStatef("PodCIDRs must be canonical, non-default, unmapped prefixes: %s", prefix)
		}
	}
	slices.SortFunc(options.PodCIDRs, func(a, b netip.Prefix) int { return strings.Compare(a.String(), b.String()) })
	options.PodCIDRs = slices.Compact(options.PodCIDRs)
	return options, nil
}

func pathContract(options Options) [32]byte {
	var text strings.Builder
	text.WriteString(string(options.ServiceProxyMode))
	for _, prefix := range options.PodCIDRs {
		text.WriteByte('\n')
		text.WriteString(prefix.String())
	}
	return sha256.Sum256([]byte(text.String()))
}

func (b *Backend) validateLocalAddresses(snapshot *policy.Snapshot, local map[types.UID]uint64) error {
	for uid := range local {
		for _, addr := range snapshot.Pods[uid].Addresses {
			if !slices.ContainsFunc(b.options.PodCIDRs, func(prefix netip.Prefix) bool { return prefix.Contains(addr.Unmap()) }) {
				return invalidStatef("local pod %q address %s is outside configured local PodCIDRs", uid, addr)
			}
		}
	}
	return nil
}

func localRangeKeys(prefixes []netip.Prefix) (map[prefixKey]uint8, error) {
	keys := make(map[prefixKey]uint8, len(prefixes))
	for _, prefix := range prefixes {
		bits := prefix.Bits()
		if bits < 0 || bits > 128 {
			return nil, invalidStatef("invalid pod prefix bits: %d", bits)
		}
		addr, err := encodeAddress(prefix.Addr())
		if err != nil {
			return nil, err
		}
		// #nosec G115 -- Prefix bits were bounded to [0, 128] above.
		keys[prefixKey{Prefixlen: 64 + uint32(bits), Family: addr.Family, Bytes: addr.Bytes}] = 1
	}
	return keys, nil
}

func (b *Backend) configureLocalRanges() error {
	pending, err := localRangeKeys(b.options.PodCIDRs)
	if err != nil {
		return err
	}
	var key prefixKey
	var value uint8
	it := b.collection.Maps["local_ranges"].Iterate()
	for it.Next(&key, &value) {
		if pending[key] != value || value != 1 {
			return invalidStatef("existing local pod ranges differ from startup contract")
		}
		delete(pending, key)
	}
	if iterateErr := it.Err(); iterateErr != nil {
		return wrapError("iterate local pod ranges", iterateErr)
	}
	for key := range pending {
		if updateErr := b.collection.Maps["local_ranges"].Update(key, uint8(1), ebpf.UpdateAny); updateErr != nil {
			return wrapError("configure local pod ranges", updateErr)
		}
	}
	info, err := b.collection.Maps["local_ranges"].Info()
	if err != nil {
		return wrapError("inspect local pod ranges", err)
	}
	if !info.Frozen() {
		return wrapError("freeze local pod ranges", b.collection.Maps["local_ranges"].Freeze())
	}
	return nil
}

func (b *Backend) checkPinSchema() error {
	m, err := ebpf.LoadPinnedMap(filepath.Join(b.path, "maps", "schema"), nil)
	if errors.Is(err, os.ErrNotExist) {
		return b.requireEmptyPins()
	}
	if err != nil {
		return wrapError("read pin schema", err)
	}
	defer func() { _ = m.Close() }()
	var version uint32
	if err := m.Lookup(uint32(0), &version); err != nil {
		return wrapError("read pin schema version", err)
	}
	if version != pinSchema {
		return maintenancef("pin schema %d is not %d; explicit drained-node maintenance required", version, pinSchema)
	}
	b.owned = true
	return nil
}

func (b *Backend) requireEmptyPins() error {
	for _, name := range []string{"maps", "programs", "links"} {
		entries, err := os.ReadDir(filepath.Join(b.path, name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return wrapError("inspect existing pins", err)
		}
		if len(entries) != 0 {
			return maintenancef("legacy/unknown pins in %s; unchanged, explicit drained-node maintenance required", b.path)
		}
	}
	return nil
}

func (b *Backend) createPinSchema() (err error) {
	if b.owned {
		return nil
	}
	m, err := ebpf.NewMap(&ebpf.MapSpec{Name: "schema", Type: ebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: 1})
	if err != nil {
		return wrapError("create pin schema", err)
	}
	defer func() { err = errors.Join(err, m.Close()) }()
	if err := m.Update(uint32(0), pinSchema, ebpf.UpdateAny); err != nil {
		return wrapError("write pin schema", err)
	}
	if err := m.Pin(filepath.Join(b.path, "maps", "schema")); err != nil {
		return wrapError("pin schema", err)
	}
	b.owned = true
	return nil
}

func (b *Backend) attachNetfilter() error {
	for i, hook := range netfilterHooks {
		l, err := b.openNetfilterLink(hook)
		if err != nil {
			return err
		}
		b.netfilterLinks[i] = l
		if err := b.verifyNetfilterLink(l, hook); err != nil {
			return err
		}
	}
	return nil
}

func (b *Backend) openNetfilterLink(hook netfilterHook) (link.Link, error) {
	pin := filepath.Join(b.path, "links", hook.name)
	l, err := link.LoadPinnedLink(pin, nil)
	if err == nil {
		return l, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, wrapError("load netfilter link", err)
	}
	l, err = link.AttachNetfilter(link.NetfilterOptions{
		Program: b.collection.Programs["host_policy"], ProtocolFamily: hook.family,
		HookNumber: hook.hook, Priority: netfilterPriority,
	})
	if err != nil {
		return nil, wrapError("attach post-DNAT netfilter hook (requires host netns and CONFIG_NETFILTER_BPF_LINK)", err)
	}
	if err := l.Pin(pin); err != nil {
		return nil, errors.Join(err, l.Close())
	}
	return l, nil
}

func (b *Backend) verifyNetfilterLink(l link.Link, hook netfilterHook) error {
	info, err := l.Info()
	if err != nil {
		return wrapError("inspect netfilter link", err)
	}
	id, err := b.netfilterProgramID()
	if err != nil {
		return err
	}
	nf := info.Netfilter()
	if nf == nil || info.Program != id || nf.Pf != hook.family || nf.Hooknum != hook.hook ||
		nf.Priority != netfilterPriority || nf.Flags != 0 {
		return invalidStatef("unexpected pinned netfilter program/family/hook/priority for %s", hook.name)
	}
	return nil
}

func (b *Backend) netfilterProgramID() (ebpf.ProgramID, error) {
	if b.hostPolicyID != 0 {
		return b.hostPolicyID, nil
	}
	info, err := b.collection.Programs["host_policy"].Info()
	if err != nil {
		return 0, wrapError("inspect netfilter program", err)
	}
	id, ok := info.ID()
	if !ok || id == 0 {
		return 0, invalidStatef("kernel did not report netfilter program ID")
	}
	// Program IDs are immutable for this collection's lifetime; links are rechecked.
	b.hostPolicyID = id
	return id, nil
}

func (b *Backend) enableNetfilter() error {
	var config runtimeConfig
	if err := b.collection.Maps["runtime"].Lookup(uint32(0), &config); err != nil {
		return wrapError("read netfilter enable configuration", err)
	}
	config.NetfilterReady = 3
	return wrapError("enable verified post-DNAT families", b.collection.Maps["runtime"].Update(uint32(0), config, ebpf.UpdateAny))
}

func (b *Backend) verifyPinnedNetfilter() error {
	for _, hook := range netfilterHooks {
		if err := b.verifyPinnedNetfilterHook(hook); err != nil {
			return errors.Join(err, b.disableNetfilter())
		}
	}
	return nil
}

func (b *Backend) verifyPinnedNetfilterHook(hook netfilterHook) (err error) {
	l, err := link.LoadPinnedLink(filepath.Join(b.path, "links", hook.name), nil)
	if err != nil {
		return wrapError("load required netfilter link "+hook.name, err)
	}
	defer func() { err = errors.Join(err, l.Close()) }()
	return b.verifyNetfilterLink(l, hook)
}

func (b *Backend) disableNetfilter() error {
	var config runtimeConfig
	if err := b.collection.Maps["runtime"].Lookup(uint32(0), &config); err != nil {
		return wrapError("read netfilter disable configuration", err)
	}
	config.NetfilterReady = 0
	return wrapError("disable unverified netfilter deferral", b.collection.Maps["runtime"].Update(uint32(0), config, ebpf.UpdateAny))
}

func (b *Backend) checkRootPrograms(root string) error {
	for path := root; ; path = filepath.Dir(path) {
		if err := b.checkCgroupPrograms(path, root); err != nil {
			return err
		}
		if path == "/sys/fs/cgroup" {
			return nil
		}
		if path == "/" {
			return invalidStatef("configured cgroup root is not beneath /sys/fs/cgroup")
		}
	}
}

func (b *Backend) checkCgroupPrograms(path, root string) (err error) {
	f, err := os.Open(path)
	if err != nil {
		return wrapError("open inherited cgroup", err)
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	for hook, attach := range hookTypes {
		result, err := link.QueryPrograms(link.QueryOptions{Target: int(f.Fd()), Attach: attach})
		if err != nil {
			return wrapError("query inherited cgroup hooks", err)
		}
		for _, program := range result.Programs {
			if path != root {
				return maintenancef("unexpected inherited cgroup program %d on %s", program.ID, path)
			}
			if err := b.requireOwnedRootProgram(hook, program.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

func (b *Backend) requireOwnedRootProgram(hook int, program ebpf.ProgramID) (err error) {
	l, err := link.LoadPinnedLink(filepath.Join(b.path, "links", hookPrograms[hook]), nil)
	if err != nil {
		return errors.Join(maintenancef("unowned root cgroup program %d", program), err)
	}
	defer func() { err = errors.Join(err, l.Close()) }()
	if verifyErr := b.verifyRootLink(l, hook); verifyErr != nil {
		return verifyErr
	}
	info, err := l.Info()
	if err == nil && info.Program != program {
		return maintenancef("unexpected additional root cgroup program %d", program)
	}
	return wrapError("inspect owned root link", err)
}
