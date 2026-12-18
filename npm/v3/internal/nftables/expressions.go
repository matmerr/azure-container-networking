package nftables

import (
	"encoding/binary"
	"fmt"

	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
	nft "github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

func u32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
func u16(v uint16) []byte { return binary.BigEndian.AppendUint16(nil, v) }

func verdict(kind expr.VerdictKind) expr.Any { return &expr.Verdict{Kind: kind} }
func jump(chain string) expr.Any             { return &expr.Verdict{Kind: expr.VerdictJump, Chain: chain} }

func lookup(name string) *expr.Lookup {
	return &expr.Lookup{SourceRegister: 1, SetName: name}
}

func familyMatch(family int) []expr.Any {
	value := byte(unix.NFPROTO_IPV4)
	if family == 6 {
		value = unix.NFPROTO_IPV6
	}
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{value}},
	}
}

func addressLoad(family int, source bool, register uint32) expr.Any {
	offset, size := uint32(16), uint32(4)
	if family == 6 {
		offset, size = 24, 16
	}
	if source {
		offset -= size
	}
	return &expr.Payload{DestRegister: register, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: size}
}

func protocolMatch(protocol uint8) []expr.Any {
	if protocol == 0 {
		return nil
	}
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{protocol}},
	}
}

func portMatch(rule policy.Rule, family int) []expr.Any {
	if rule.NamedPortID != 0 {
		return namedMatch(rule.NamedPortID, family)
	}
	if rule.FirstPort == 0 {
		return nil
	}
	return []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Range{Op: expr.CmpOpEq, Register: 1, FromData: u16(rule.FirstPort), ToData: u16(rule.LastPort)},
	}
}

func namedMatch(id uint32, family int) []expr.Any {
	expressions := identityLoad(family, false)
	return append(expressions,
		&expr.Immediate{Register: 1, Data: u32(id)},
		&expr.Immediate{Register: unix.NFT_REG32_02, Data: u32(0)},
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: unix.NFT_REG32_02},
		&expr.Immediate{Register: unix.NFT_REG32_03, Data: u32(0)},
		&expr.Payload{DestRegister: unix.NFT_REG32_03, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		lookup("named"))
}

func identityLoad(family int, source bool) []expr.Any {
	return []expr.Any{
		addressLoad(family, source, 2),
		&expr.Lookup{SourceRegister: 2, DestRegister: unix.NFT_REG32_01, IsDestRegSet: true, SetName: fmt.Sprintf("id%d", family)},
		// nft 1.0 cannot type nested map results in concatenations; restore every mark bit before any expression can fail.
		&expr.Meta{Key: expr.MetaKeyMARK, Register: 3},
		&expr.Meta{Key: expr.MetaKeyMARK, Register: unix.NFT_REG32_01, SourceRegister: true},
		&expr.Meta{Key: expr.MetaKeyMARK, Register: unix.NFT_REG32_01},
		&expr.Meta{Key: expr.MetaKeyMARK, Register: 3, SourceRegister: true},
	}
}

func identityMatch(group uint32, family int, source bool) []expr.Any {
	return append(identityLoad(family, source),
		&expr.Immediate{Register: 1, Data: u32(group)},
		lookup(membershipSetName(group)))
}

func established() []expr.Any {
	return []expr.Any{
		&expr.Ct{Key: expr.CtKeySTATE, Register: 1},
		&expr.Bitwise{
			SourceRegister: 1, DestRegister: 1, Len: 4,
			Mask: binary.NativeEndian.AppendUint32(nil, 6), Xor: u32(0),
		},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: u32(0)},
		verdict(expr.VerdictReturn),
	}
}

func (p *planner) addClasses(family int) {
	classes := make(map[uint32]bool)
	for _, pod := range p.state.Pods {
		classes[pod.ClassID] = true
	}
	for _, id := range sortedKeys(classes) {
		class := p.state.Classes[id]
		p.addClass(family, "i", id, class.IngressIsolated, class.Ingress)
		p.addClass(family, "e", id, class.EgressIsolated, class.Egress)
	}
}

func (p *planner) addClass(family int, direction string, id uint32, isolated bool, rules []policy.Rule) {
	chain := p.chain(className(family, direction, id)).Name
	if !isolated {
		p.rule(chain, verdict(expr.VerdictReturn))
		return
	}
	for _, rule := range rules {
		p.addPolicyRule(chain, family, direction, rule)
	}
	p.rule(chain, verdict(expr.VerdictDrop))
}

func (p *planner) addPolicyRule(chain string, family int, direction string, rule policy.Rule) {
	ports := append(protocolMatch(rule.Protocol), portMatch(rule, family)...)
	if rule.GroupID == 0 {
		p.rule(chain, append(ports, verdict(expr.VerdictReturn))...)
		return
	}
	// Prefix and identity membership are alternative peers, not an intersection.
	identity := append(identityMatch(rule.GroupID, family, direction == "i"), ports...)
	p.rule(chain, append(identity, verdict(expr.VerdictReturn))...)
	prefix := []expr.Any{
		addressLoad(family, direction == "i", 1),
		lookup(fmt.Sprintf("g%d_%d", family, rule.GroupID)),
	}
	prefix = append(prefix, ports...)
	p.rule(chain, append(prefix, verdict(expr.VerdictReturn))...)
}

func (p *planner) addDirection(family int, direction string) {
	chain := p.chain(fmt.Sprintf("%s%d", direction, family)).Name
	known := lookup(fmt.Sprintf("k%d", family))
	known.Invert = true
	// Unknown endpoint rejection precedes every conntrack exemption.
	p.rule(chain, addressLoad(family, direction == "e", 1), known, verdict(expr.VerdictDrop))
	p.rule(chain, established()...)
	p.rule(chain, addressLoad(family, direction == "e", 1), &expr.Lookup{
		SourceRegister: 1, DestRegister: unix.NFT_REG_VERDICT, IsDestRegSet: true,
		SetName: fmt.Sprintf("d%d%s", family, direction),
	})
	p.rule(chain, verdict(expr.VerdictDrop))
}

func (p *planner) baseChain(name string, hook *nft.ChainHook) {
	chain := p.chain(name)
	chain.Type, chain.Hooknum = nft.ChainTypeFilter, hook
	chain.Priority = nft.ChainPriorityRef(-10)
	accept := nft.ChainPolicyAccept
	chain.Policy = &accept
}

func (p *planner) addHooks() {
	p.baseChain("forward", nft.ChainHookForward)
	p.baseChain("input", nft.ChainHookInput)
	p.baseChain("output", nft.ChainHookOutput)
	p.rule("input",
		&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: append([]byte("lo"), make([]byte, 14)...)},
		verdict(expr.VerdictReturn))
	p.addNeighborDiscovery()
	for _, family := range []int{4, 6} {
		p.hookDirection("forward", family, "e")
		p.hookDirection("forward", family, "i")
		p.hookDirection("input", family, "e")
	}
	// Class chains use GOTO, so a RETURN resumes the root and still checks the other local direction.
	for _, chain := range []string{"forward", "input", "output"} {
		p.rule(chain, verdict(expr.VerdictReturn))
	}
}

func (p *planner) hookDirection(chain string, family int, direction string) {
	expressions := familyMatch(family)
	expressions = append(expressions, addressLoad(family, direction == "e", 1), lookup(localSet(family)))
	p.rule(chain, append(expressions, jump(fmt.Sprintf("%s%d", direction, family)))...)
}

func (p *planner) addNeighborDiscovery() {
	for kind := byte(133); kind <= 136; kind++ {
		expressions := append(familyMatch(6), protocolMatch(58)...)
		expressions = append(expressions,
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 0, Len: 2},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{kind, 0}},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 7, Len: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{255}},
			verdict(expr.VerdictReturn))
		p.rule("input", expressions...)
	}
}
