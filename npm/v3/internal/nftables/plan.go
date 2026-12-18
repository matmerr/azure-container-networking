package nftables

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"

	"github.com/Azure/azure-container-networking/npm/v3/internal/dataplane"
	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
	nft "github.com/google/nftables"
	"github.com/google/nftables/expr"
)

type PlannedSet struct {
	Set      *nft.Set
	Elements []nft.SetElement
	members  []uint64
}

// Plan is a complete native transaction description, independent of kernel I/O.
type Plan struct {
	Table  *nft.Table
	Chains []*nft.Chain
	Sets   []PlannedSet
	Rules  []*nft.Rule
}

type Counts struct {
	Tables, Chains, Sets, Rules, Elements int
}

func (p *Plan) Counts() Counts {
	result := Counts{Tables: 1, Chains: len(p.Chains), Sets: len(p.Sets), Rules: len(p.Rules)}
	for _, set := range p.Sets {
		result.Elements += set.elementCount()
	}
	return result
}

type planner struct {
	config Config
	state  *policy.Snapshot
	plan   *Plan
}

// Compile never touches the kernel or mutates config/state, and shares identities across peer groups.
func Compile(config Config, state dataplane.State) (*Plan, error) {
	if err := validateConfig(config); err != nil {
		return nil, err
	}
	if err := validateState(config, state); err != nil {
		return nil, err
	}
	return buildPlan(config, state.Policy), nil
}

func buildPlan(config Config, snapshot *policy.Snapshot) *Plan {
	p := planner{config: config, state: snapshot, plan: &Plan{
		Table: &nft.Table{Name: tableName(config), Family: nft.TableFamilyINet},
	}}
	p.addSharedSets()
	for _, family := range []int{4, 6} {
		p.addFamilySets(family)
		p.addClasses(family)
		p.addDirection(family, "e")
		p.addDirection(family, "i")
	}
	p.addHooks()
	p.chain(manifestChain)
	return p.plan
}

func tableName(config Config) string { return "npm3_" + config.Owner }

func sortedKeys[K cmp.Ordered, V any](m map[K]V) []K {
	result := make([]K, 0, len(m))
	for key := range m {
		result = append(result, key)
	}
	slices.Sort(result)
	return result
}

func (p *planner) chain(name string) *nft.Chain {
	result := &nft.Chain{Name: name, Table: p.plan.Table}
	p.plan.Chains = append(p.plan.Chains, result)
	return result
}

func (p *planner) rule(chain string, expressions ...expr.Any) {
	p.plan.Rules = append(p.plan.Rules, &nft.Rule{
		Table: p.plan.Table, Chain: &nft.Chain{Name: chain, Table: p.plan.Table}, Exprs: expressions,
	})
}

func familyOf(a netip.Addr) int {
	if a.Is4() {
		return 4
	}
	return 6
}

func addressType(family int) nft.SetDatatype {
	if family == 4 {
		return nft.TypeIPAddr
	}
	return nft.TypeIP6Addr
}

func (p *planner) addSet(name string, key, data nft.SetDatatype, elements []nft.SetElement) {
	set := &nft.Set{
		Table: p.plan.Table, Name: name, ID: uint32(len(p.plan.Sets) + 1), KeyType: key, //nolint:gosec // The plan must fit in memory before it can have 2^32 sets.
		DataType: data, IsMap: data.Name != "", Concatenation: len(nft.ConcatSetTypeElements(key)) > 1,
	}
	p.plan.Sets = append(p.plan.Sets, PlannedSet{Set: set, Elements: uniqueElements(elements)})
}

func uniqueElements(elements []nft.SetElement) []nft.SetElement {
	slices.SortFunc(elements, func(a, b nft.SetElement) int { return slices.Compare(a.Key, b.Key) })
	return slices.CompactFunc(elements, func(a, b nft.SetElement) bool {
		return slices.Equal(a.Key, b.Key) && a.IntervalEnd == b.IntervalEnd
	})
}

func (p *planner) addSharedSets() {
	for _, id := range sortedKeys(p.state.Groups) {
		if id == 0 {
			continue
		}
		group := p.state.Groups[id]
		members := make([]uint64, 0, len(group.Identities))
		for _, identity := range group.Identities {
			members = append(members, uint64(id)<<32|uint64(identity))
		}
		slices.Sort(members)
		// Per-group identity sets bound kernel dump walks without expanding identities into peer IPs.
		p.addSet(membershipSetName(id), nft.MustConcatSetType(nft.TypeMark, nft.TypeMark), nft.SetDatatype{}, nil)
		p.plan.Sets[len(p.plan.Sets)-1].members = slices.Compact(members)
	}
	named := make([]nft.SetElement, 0, len(p.state.NamedPorts))
	for key, port := range p.state.NamedPorts {
		tuple := append(u32(key.NameID), u32(key.IdentityID)...)
		tuple = append(tuple, key.Protocol, 0, 0, 0)
		tuple = append(tuple, append(u16(port), 0, 0)...)
		named = append(named, nft.SetElement{Key: tuple})
	}
	p.addSet("named", nft.MustConcatSetType(nft.TypeMark, nft.TypeMark, nft.TypeInetProto, nft.TypeInetService), nft.SetDatatype{}, named)
}

func (p *planner) addFamilySets(family int) {
	var identities, known, ingress, egress []nft.SetElement
	for address, identity := range p.state.Addresses {
		if familyOf(address) == family {
			identities = append(identities, nft.SetElement{Key: address.AsSlice(), Val: u32(identity)})
		}
	}
	for _, pod := range p.state.Pods {
		for _, address := range pod.Addresses {
			if familyOf(address) != family {
				continue
			}
			known = append(known, nft.SetElement{Key: address.AsSlice()})
			ingress = append(ingress, dispatchElement(address, family, "i", pod.ClassID))
			egress = append(egress, dispatchElement(address, family, "e", pod.ClassID))
		}
	}
	key := addressType(family)
	p.addSet(fmt.Sprintf("id%d", family), key, nft.TypeMark, identities)
	p.addSet(fmt.Sprintf("k%d", family), key, nft.SetDatatype{}, known)
	p.addSet(fmt.Sprintf("d%di", family), key, nft.TypeVerdict, ingress)
	p.addSet(fmt.Sprintf("d%de", family), key, nft.TypeVerdict, egress)
	p.prefixSet(fmt.Sprintf("l%d", family), family, p.config.LocalPodCIDRs)
	for _, id := range sortedKeys(p.state.Groups) {
		if id != 0 {
			p.prefixSet(fmt.Sprintf("g%d_%d", family, id), family, p.state.Groups[id].Prefixes)
		}
	}
}

func dispatchElement(a netip.Addr, family int, direction string, id uint32) nft.SetElement {
	return nft.SetElement{Key: a.AsSlice(), VerdictData: &expr.Verdict{
		Kind: expr.VerdictGoto, Chain: className(family, direction, id),
	}}
}

func className(family int, direction string, id uint32) string {
	return fmt.Sprintf("c%d%s_%d", family, direction, id)
}
