package policy

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/validation"
)

type portName struct {
	name     string
	protocol uint8
}

type identity struct {
	namespace string
	labels    labels.Set
	ports     map[portName]uint16
}

type peerSpec struct {
	pods       labels.Selector
	namespaces labels.Selector
	prefixes   []netip.Prefix
}

type portSpec struct {
	protocol uint8
	first    uint16
	last     uint16
	name     string
}

type ruleSpec struct {
	peers []peerSpec
	ports []portSpec
	group uint32
}

type policySpec struct {
	namespace string
	target    labels.Selector
	ingress   bool
	egress    bool
	in        []ruleSpec
	out       []ruleSpec
}

type builder struct {
	hash       func(string, string) uint32
	snapshot   *Snapshot
	namespaces map[string]labels.Set
	policies   []policySpec
	labelKeys  map[string]struct{}
	portNames  map[portName]struct{}
	names      *contentTable[string]
	identities *contentTable[identity]
	groups     *contentTable[Group]
	classes    *contentTable[Class]
}

// Build compiles built-in networking.k8s.io/v1 policies into an owned snapshot.
// Pods contains only regular, nonterminal local endpoints (all nodes if NodeName
// is empty); Addresses and peer identities include regular pods on every node.
// Host-network and terminal pods are deliberately excluded. Missing namespace
// objects have no labels except kubernetes.io/metadata.name.
// A present WorkloadAddresses entry replaces Pod status addresses, including when
// empty, so a replacement sandbox cannot retain the previous sandbox's IPs.
// During IP reuse, address overrides win, then nonterminating pods, then newer
// creation timestamps, with UID as a deterministic tie breaker. Losing pods
// keep their policy classes but not addresses belonging to the winner.
// Distinct UIDs may temporarily share a pod name during informer churn.
//
// Identity keys retain namespace identity but only policy-referenced pod labels
// and named-port definitions. Selectors match identities, never expanded pod
// address lists. Classes and groups are canonicalized and shared.
//
// Group zero is universal, protocol zero is any protocol, and the zero/zero
// port interval means all ports. NamedPortID is used only for egress; ingress
// named ports are resolved to numeric ports on the local destination identity.
// Regular and restartable-init container declarations are available before
// containers become ready. Other container fields never enter identities.
// Group IDs encode canonical selector/CIDR definitions, not current membership.
// IDs use content hashes with canonical-order collision probing. Noncolliding
// additions preserve unchanged content IDs; a changed collision chain may shift,
// which cannot be prevented by a stateless Build without prior allocation state.
func Build(resources Resources) (*Snapshot, error) {
	return buildWithHash(resources, contentID)
}

func buildWithHash(resources Resources, hash func(string, string) uint32) (*Snapshot, error) {
	snapshot := &Snapshot{
		Groups:     map[uint32]Group{0: {}},
		Classes:    map[uint32]Class{0: {}},
		NamedPorts: make(map[NamedPortKey]uint16),
	}
	b := builder{
		hash:       hash,
		snapshot:   snapshot,
		namespaces: make(map[string]labels.Set),
		labelKeys:  make(map[string]struct{}),
		portNames:  make(map[portName]struct{}),
		names:      newContentTable[string]("named-port", nil),
		identities: newContentTable[identity]("identity", nil),
		groups:     newContentTable("group", snapshot.Groups),
		classes:    newContentTable("class", snapshot.Classes),
	}
	b.classes.ids[classKey(Class{})] = 0
	if err := b.readNamespaces(resources.Namespaces); err != nil {
		return nil, err
	}
	if err := b.readPolicies(resources.Policies); err != nil {
		return nil, err
	}
	if _, err := b.names.resolve(b.hash); err != nil {
		return nil, err
	}
	if err := b.readPods(resources); err != nil {
		return nil, err
	}
	if err := b.compileGroups(); err != nil {
		return nil, err
	}
	if err := b.compileClasses(); err != nil {
		return nil, err
	}
	return b.snapshot, nil
}

func (b *builder) compileGroups() error {
	for i := range b.policies {
		p := &b.policies[i]
		for _, rules := range [][]ruleSpec{p.in, p.out} {
			for j := range rules {
				group, err := b.peerGroup(p.namespace, rules[j].peers)
				if err != nil {
					return err
				}
				rules[j].group = group
			}
		}
	}
	remap, err := b.groups.resolve(b.hash)
	if err != nil {
		return err
	}
	b.snapshot.Groups = b.groups.values
	b.remapGroups(remap)
	return nil
}

func (b *builder) remapGroups(remap map[uint32]uint32) {
	for i := range b.policies {
		for _, rules := range [][]ruleSpec{b.policies[i].in, b.policies[i].out} {
			for j := range rules {
				rules[j].group = remap[rules[j].group]
			}
		}
	}
}

func (b *builder) compileClasses() error {
	identityClasses := make(map[uint32]uint32)
	for uid, pod := range b.snapshot.Pods {
		classID, ok := identityClasses[pod.IdentityID]
		if !ok {
			var err error
			classID, err = b.endpointClass(b.identities.values[pod.IdentityID])
			if err != nil {
				return err
			}
			identityClasses[pod.IdentityID] = classID
		}
		pod.ClassID = classID
		b.snapshot.Pods[uid] = pod
	}
	remap, err := b.classes.resolve(b.hash)
	if err != nil {
		return err
	}
	b.snapshot.Classes = b.classes.values
	for uid, pod := range b.snapshot.Pods {
		pod.ClassID = remap[pod.ClassID]
		b.snapshot.Pods[uid] = pod
	}
	return nil
}

func (b *builder) readNamespaces(namespaces []*corev1.Namespace) error {
	for _, ns := range namespaces {
		if ns == nil || ns.Name == "" {
			return invalidInputf("namespace must be nonnil and named")
		}
		if _, exists := b.namespaces[ns.Name]; exists {
			return invalidInputf("duplicate namespace %q", ns.Name)
		}
		set := make(labels.Set, len(ns.Labels)+1)
		for k, v := range ns.Labels {
			set[k] = v
		}
		set[corev1.LabelMetadataName] = ns.Name
		b.namespaces[ns.Name] = set
	}
	return nil
}

func (b *builder) readPolicies(policies []*networkingv1.NetworkPolicy) error {
	ordered := slices.Clone(policies)
	for _, p := range ordered {
		if p == nil || p.Namespace == "" || p.Name == "" {
			return invalidInputf("policy must be nonnil, named, and namespaced")
		}
	}
	slices.SortFunc(ordered, func(a, b *networkingv1.NetworkPolicy) int {
		if order := strings.Compare(a.Namespace, b.Namespace); order != 0 {
			return order
		}
		return strings.Compare(a.Name, b.Name)
	})
	for i, p := range ordered {
		if i > 0 && p.Namespace == ordered[i-1].Namespace && p.Name == ordered[i-1].Name {
			return invalidInputf("duplicate policy %s/%s", p.Namespace, p.Name)
		}
		compiled, err := b.readPolicy(p)
		if err != nil {
			return fmt.Errorf("policy %s/%s: %w", p.Namespace, p.Name, err)
		}
		b.policies = append(b.policies, compiled)
	}
	names := make(map[string]struct{}, len(b.portNames))
	for p := range b.portNames {
		names[p.name] = struct{}{}
	}
	for _, name := range sortedKeys(names) {
		if _, err := b.names.intern(name, name); err != nil {
			return err
		}
	}
	return nil
}

func (b *builder) selector(selector *metav1.LabelSelector, pod bool) (labels.Selector, error) {
	result, err := metav1.LabelSelectorAsSelector(selector)
	if err != nil {
		return nil, fmt.Errorf("invalid selector: %w", err)
	}
	if pod {
		for key := range selector.MatchLabels {
			b.labelKeys[key] = struct{}{}
		}
		for _, expression := range selector.MatchExpressions {
			b.labelKeys[expression.Key] = struct{}{}
		}
	}
	return result, nil
}

func (b *builder) readPolicy(p *networkingv1.NetworkPolicy) (policySpec, error) {
	result := policySpec{namespace: p.Namespace}
	if (p.APIVersion != "" && p.APIVersion != networkingv1.SchemeGroupVersion.String()) ||
		(p.Kind != "" && p.Kind != "NetworkPolicy") {
		return result, invalidInputf("unsupported policy type %q %q", p.APIVersion, p.Kind)
	}
	var err error
	result.target, err = b.selector(&p.Spec.PodSelector, true)
	if err != nil {
		return result, err
	}
	if len(p.Spec.PolicyTypes) == 0 {
		result.ingress = true
		result.egress = len(p.Spec.Egress) != 0
	} else {
		if len(p.Spec.PolicyTypes) > 2 {
			return result, invalidInputf("at most two policy types are allowed")
		}
		for _, direction := range p.Spec.PolicyTypes {
			switch direction {
			case networkingv1.PolicyTypeIngress:
				result.ingress = true
			case networkingv1.PolicyTypeEgress:
				result.egress = true
			default:
				return result, invalidInputf("unsupported policy type %q", direction)
			}
		}
	}
	for _, rule := range p.Spec.Ingress {
		r, err := b.readRule(rule.From, rule.Ports)
		if err != nil {
			return result, fmt.Errorf("ingress: %w", err)
		}
		result.in = append(result.in, r)
	}
	for _, rule := range p.Spec.Egress {
		r, err := b.readRule(rule.To, rule.Ports)
		if err != nil {
			return result, fmt.Errorf("egress: %w", err)
		}
		result.out = append(result.out, r)
	}
	return result, nil
}

func (b *builder) readRule(peers []networkingv1.NetworkPolicyPeer, ports []networkingv1.NetworkPolicyPort) (ruleSpec, error) {
	var result ruleSpec
	for _, peer := range peers {
		parsed, err := b.readPeer(peer)
		if err != nil {
			return result, err
		}
		result.peers = append(result.peers, parsed)
	}
	for _, port := range ports {
		parsed, err := readPort(port)
		if err != nil {
			return result, err
		}
		if parsed.name != "" {
			b.portNames[portName{parsed.name, parsed.protocol}] = struct{}{}
		}
		result.ports = append(result.ports, parsed)
	}
	if len(ports) == 0 {
		result.ports = []portSpec{{}}
	}
	return result, nil
}

func (b *builder) readPeer(peer networkingv1.NetworkPolicyPeer) (peerSpec, error) {
	var result peerSpec
	if peer.IPBlock != nil {
		if peer.PodSelector != nil || peer.NamespaceSelector != nil {
			return result, invalidInputf("ipBlock cannot be combined with selectors")
		}
		prefixes, err := blockPrefixes(peer.IPBlock)
		result.prefixes = prefixes
		return result, err
	}
	if peer.PodSelector == nil && peer.NamespaceSelector == nil {
		return result, invalidInputf("must specify a peer; use an empty peer list for all addresses")
	}
	var err error
	if peer.PodSelector != nil {
		result.pods, err = b.selector(peer.PodSelector, true)
		if err != nil {
			return result, err
		}
	}
	if peer.NamespaceSelector != nil {
		result.namespaces, err = b.selector(peer.NamespaceSelector, false)
	}
	return result, err
}

func protocolNumber(protocol corev1.Protocol) (uint8, error) {
	switch protocol {
	case "", corev1.ProtocolTCP:
		return 6, nil
	case corev1.ProtocolUDP:
		return 17, nil
	case corev1.ProtocolSCTP:
		return 132, nil
	default:
		return 0, invalidInputf("unsupported protocol %q", protocol)
	}
}

func readPort(port networkingv1.NetworkPolicyPort) (portSpec, error) {
	var result portSpec
	protocol := corev1.ProtocolTCP
	if port.Protocol != nil {
		if *port.Protocol == "" {
			return result, invalidInputf("explicit protocol must not be empty")
		}
		protocol = *port.Protocol
	}
	var err error
	result.protocol, err = protocolNumber(protocol)
	if err != nil {
		return result, err
	}
	if port.Port == nil {
		if port.EndPort != nil {
			return result, invalidInputf("endPort requires a numeric port")
		}
		return result, nil
	}
	switch port.Port.Type {
	case intstr.Int:
		return readPortRange(port, result)
	case intstr.String:
		if port.EndPort != nil {
			return result, invalidInputf("endPort cannot be used with a named port")
		}
		if problems := validation.IsValidPortName(port.Port.StrVal); len(problems) > 0 {
			return result, invalidInputf("invalid port name %q: %s", port.Port.StrVal, strings.Join(problems, ", "))
		}
		result.name = port.Port.StrVal
	default:
		return result, invalidInputf("unsupported port type %d", port.Port.Type)
	}
	return result, nil
}

func checkedPort(number int32) (uint16, error) {
	if number < 1 || number > 65535 {
		return 0, invalidInputf("port %d is outside 1..65535", number)
	}
	return uint16(number), nil
}

func readPortRange(port networkingv1.NetworkPolicyPort, result portSpec) (portSpec, error) {
	first, err := checkedPort(port.Port.IntVal)
	if err != nil {
		return result, err
	}
	last := first
	if port.EndPort != nil {
		last, err = checkedPort(*port.EndPort)
		if err != nil || last < first {
			return result, invalidInputf("invalid endPort %d for port %d", *port.EndPort, first)
		}
	}
	result.first, result.last = first, last
	return result, nil
}

func (b *builder) readPods(resources Resources) error {
	discovery, err := b.discoverPods(resources)
	if err != nil {
		return err
	}
	var index uint32
	for _, pod := range discovery.pods {
		index++
		if !regularPod(pod) {
			continue
		}
		if err = discovery.addPod(index, pod); err != nil {
			return fmt.Errorf("pod %s/%s: %w", pod.Namespace, pod.Name, err)
		}
	}
	remap, err := b.identities.resolve(b.hash)
	if err != nil {
		return err
	}
	discovery.finishAddresses(remap)
	b.remapNamedPorts(remap)
	return nil
}

func (b *builder) remapNamedPorts(remap map[uint32]uint32) {
	ports := make(map[NamedPortKey]uint16, len(b.snapshot.NamedPorts))
	for key, port := range b.snapshot.NamedPorts {
		key.IdentityID = remap[key.IdentityID]
		ports[key] = port
	}
	b.snapshot.NamedPorts = ports
}

func (b *builder) podPorts(pod *corev1.Pod, result map[portName]uint16) error {
	add := func(ports []corev1.ContainerPort) error {
		for _, port := range ports {
			protocol, err := protocolNumber(port.Protocol)
			if err != nil {
				return err
			}
			name := portName{port.Name, protocol}
			if _, used := b.portNames[name]; !used {
				continue
			}
			if port.ContainerPort < 1 || port.ContainerPort > 65535 {
				return invalidInputf("named port %q is outside 1..65535", port.Name)
			}
			number := uint16(port.ContainerPort)
			// Kubernetes FindPort returns the first matching declaration.
			if _, found := result[name]; !found {
				result[name] = number
			}
		}
		return nil
	}
	for i := range pod.Spec.Containers {
		if err := add(pod.Spec.Containers[i].Ports); err != nil {
			return err
		}
	}
	for i := range pod.Spec.InitContainers {
		container := &pod.Spec.InitContainers[i]
		if container.RestartPolicy != nil && *container.RestartPolicy == corev1.ContainerRestartPolicyAlways {
			if err := add(container.Ports); err != nil {
				return err
			}
		}
	}
	return nil
}

func podAddresses(pod *corev1.Pod, addresses []netip.Addr, override bool, result []netip.Addr) ([]netip.Addr, error) {
	if override {
		result = append(result, addresses...)
		slices.SortFunc(result, netip.Addr.Compare)
		return slices.Compact(result), nil
	}
	add := func(raw string) error {
		address, err := netip.ParseAddr(raw)
		if err != nil {
			return fmt.Errorf("invalid pod IP %q: %w", raw, err)
		}
		if err := validateAddress(address); err != nil {
			return err
		}
		result = append(result, address)
		return nil
	}
	if pod.Status.PodIP != "" {
		if err := add(pod.Status.PodIP); err != nil {
			return nil, err
		}
	}
	for _, ip := range pod.Status.PodIPs {
		if ip.IP != pod.Status.PodIP || pod.Status.PodIP == "" {
			if err := add(ip.IP); err != nil {
				return nil, err
			}
		}
	}
	slices.SortFunc(result, netip.Addr.Compare)
	return slices.Compact(result), nil
}

func validateAddress(address netip.Addr) error {
	if !address.IsValid() || address.Is4In6() || address.Zone() != "" ||
		address.IsUnspecified() || address.IsMulticast() {
		return invalidInputf("unsupported or invalid endpoint address %q", address)
	}
	return nil
}

func appendKey(out *strings.Builder, value string) {
	out.WriteString(strconv.Itoa(len(value)))
	out.WriteByte(':')
	out.WriteString(value)
}

func appendKeyBytes(out []byte, value string) []byte {
	out = strconv.AppendInt(out, int64(len(value)), 10)
	out = append(out, ':')
	return append(out, value...)
}

func identityKey(out []byte, id identity, keys []string, names []portName) []byte {
	out = appendKeyBytes(out, id.namespace)
	for _, key := range keys {
		if value, found := id.labels[key]; found {
			out = append(out, 'L')
			out = appendKeyBytes(out, key)
			out = appendKeyBytes(out, value)
		}
	}
	for _, name := range names {
		if number, found := id.ports[name]; found {
			out = append(out, 'P')
			out = appendKeyBytes(out, name.name)
			out = append(out, name.protocol, byte(number>>8), byte(number))
		}
	}
	return out
}

func (b *builder) peerGroup(namespace string, peers []peerSpec) (uint32, error) {
	if len(peers) == 0 {
		return 0, nil
	}
	var group Group
	for _, peer := range peers {
		group.Prefixes = append(group.Prefixes, peer.prefixes...)
	}
	group.Prefixes = canonicalPrefixes(group.Prefixes)
	key := groupKey(namespace, peers, group.Prefixes)
	if existing, found := b.groups.ids[key]; found {
		return existing, nil
	}
	for number, id := range b.identities.values {
		for _, peer := range peers {
			if b.peerMatches(namespace, id, peer) {
				group.Identities = append(group.Identities, number)
				break
			}
		}
	}
	slices.Sort(group.Identities)
	return b.groups.intern(key, group)
}

func (b *builder) peerMatches(namespace string, id identity, peer peerSpec) bool {
	if peer.pods == nil && peer.namespaces == nil {
		return false
	}
	if peer.namespaces != nil {
		if !peer.namespaces.Matches(b.namespaces[id.namespace]) {
			return false
		}
	} else if id.namespace != namespace {
		return false
	}
	return peer.pods == nil || peer.pods.Matches(id.labels)
}

func (b *builder) endpointClass(id identity) (uint32, error) {
	var class Class
	for _, p := range b.policies {
		if p.namespace != id.namespace || !p.target.Matches(id.labels) {
			continue
		}
		class.IngressIsolated = class.IngressIsolated || p.ingress
		class.EgressIsolated = class.EgressIsolated || p.egress
		if p.ingress {
			class.Ingress = b.endpointRules(class.Ingress, p.in, id, Ingress)
		}
		if p.egress {
			class.Egress = b.endpointRules(class.Egress, p.out, id, Egress)
		}
	}
	class.Ingress = canonicalRules(class.Ingress)
	class.Egress = canonicalRules(class.Egress)
	return b.classes.intern(classKey(class), class)
}

func (b *builder) endpointRules(result []Rule, rules []ruleSpec, destination identity, direction Direction) []Rule {
	for _, rule := range rules {
		for _, port := range rule.ports {
			r := Rule{GroupID: rule.group, Protocol: port.protocol, FirstPort: port.first, LastPort: port.last}
			if port.name != "" {
				if direction == Ingress {
					number, found := destination.ports[portName{port.name, port.protocol}]
					if !found {
						continue
					}
					r.FirstPort, r.LastPort = number, number
				} else {
					r.NamedPortID = b.names.ids[port.name]
				}
			}
			result = append(result, r)
		}
	}
	return result
}

func canonicalRules(rules []Rule) []Rule {
	slices.SortFunc(rules, func(a, b Rule) int {
		for _, pair := range [][2]uint32{
			{a.GroupID, b.GroupID},
			{uint32(a.Protocol), uint32(b.Protocol)},
			{a.NamedPortID, b.NamedPortID},
			{uint32(a.FirstPort), uint32(b.FirstPort)},
			{uint32(a.LastPort), uint32(b.LastPort)},
		} {
			if pair[0] < pair[1] {
				return -1
			}
			if pair[0] > pair[1] {
				return 1
			}
		}
		return 0
	})
	return slices.Compact(rules)
}

func classKey(class Class) string {
	var key strings.Builder
	if class.IngressIsolated {
		key.WriteByte('I')
	}
	if class.EgressIsolated {
		key.WriteByte('E')
	}
	for _, rules := range [][]Rule{class.Ingress, class.Egress} {
		key.WriteByte('|')
		for _, r := range rules {
			fmt.Fprintf(&key, "%d/%d/%d/%d/%d;", r.GroupID, r.Protocol, r.FirstPort, r.LastPort, r.NamedPortID)
		}
	}
	return key.String()
}
