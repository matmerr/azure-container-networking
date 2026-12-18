package networkpolicy

import (
	"fmt"
	"net/netip"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

const (
	tcxNext = -1
	tcxDrop = 2
)

func programSpec(rules []rule) *ebpf.ProgramSpec {
	// __sk_buff.data/data_end are stable UAPI offsets. This hook runs on the
	// host veth's egress path: packets entering the pod, not leaving it.
	instructions := asm.Instructions{
		asm.LoadMem(asm.R2, asm.R1, 76, asm.Word),
		asm.LoadMem(asm.R3, asm.R1, 80, asm.Word),
		asm.Mov.Reg(asm.R4, asm.R2),
		asm.Add.Imm(asm.R4, 14),
		asm.JGT.Reg(asm.R4, asm.R3, "drop"),
		asm.LoadMem(asm.R0, asm.R2, 12, asm.Half),
		asm.HostTo(asm.BE, asm.R0, asm.Half),
		asm.JEq.Imm(asm.R0, 0x0806, "pass"),
		asm.JNE.Imm(asm.R0, 0x0800, "drop"),
		asm.Mov.Reg(asm.R4, asm.R2),
		asm.Add.Imm(asm.R4, 34),
		asm.JGT.Reg(asm.R4, asm.R3, "drop"),
		asm.LoadMem(asm.R5, asm.R2, 14, asm.Byte),
		asm.Mov.Reg(asm.R0, asm.R5),
		asm.RSh.Imm(asm.R0, 4),
		asm.JNE.Imm(asm.R0, 4, "drop"),
		asm.And.Imm(asm.R5, 15),
		asm.JLT.Imm(asm.R5, 5, "drop"),
		asm.LSh.Imm(asm.R5, 2),
		asm.LoadMem(asm.R0, asm.R2, 16, asm.Half),
		asm.HostTo(asm.BE, asm.R0, asm.Half),
		asm.JLT.Reg(asm.R0, asm.R5, "drop"),
		asm.LoadMem(asm.R0, asm.R2, 20, asm.Half),
		asm.HostTo(asm.BE, asm.R0, asm.Half),
		asm.JSet.Imm(asm.R0, 0x3fff, "drop"),
		asm.LoadMem(asm.R6, asm.R2, 26, asm.Word),
		asm.HostTo(asm.BE, asm.R6, asm.Word),
		asm.LoadMem(asm.R7, asm.R2, 23, asm.Byte),
		asm.Mov.Imm(asm.R8, 0),
		asm.Mov.Reg(asm.R4, asm.R2),
		asm.Add.Imm(asm.R4, 14),
		asm.Add.Reg(asm.R4, asm.R5),
		asm.JGT.Reg(asm.R4, asm.R3, "drop"),
		asm.JEq.Imm(asm.R7, 6, "tcp"),
		asm.JEq.Imm(asm.R7, 17, "udp"),
		asm.Ja.Label("rules"),
		asm.Mov.Reg(asm.R0, asm.R4).WithSymbol("tcp"),
		asm.Add.Imm(asm.R0, 20),
		asm.JGT.Reg(asm.R0, asm.R3, "drop"),
		asm.Ja.Label("port"),
		asm.Mov.Reg(asm.R0, asm.R4).WithSymbol("udp"),
		asm.Add.Imm(asm.R0, 8),
		asm.JGT.Reg(asm.R0, asm.R3, "drop"),
		asm.LoadMem(asm.R8, asm.R4, 2, asm.Half).WithSymbol("port"),
		asm.HostTo(asm.BE, asm.R8, asm.Half),
		asm.Mov.Imm(asm.R0, 0).WithSymbol("rules"),
	}
	for i, r := range rules {
		next := fmt.Sprintf("rule_%d", i+1)
		if i == len(rules)-1 {
			next = "drop"
		}
		instructions = append(instructions, asm.Mov.Reg32(asm.R0, asm.R6).WithSymbol(fmt.Sprintf("rule_%d", i)))
		mask, network := prefixBits(r.source)
		instructions = append(instructions,
			asm.And.Imm32(asm.R0, mask),
			asm.JNE.Imm32(asm.R0, network, next),
		)
		for _, exception := range r.except {
			mask, network := prefixBits(exception)
			instructions = append(instructions,
				asm.Mov.Reg32(asm.R0, asm.R6),
				asm.And.Imm32(asm.R0, mask),
				asm.JEq.Imm32(asm.R0, network, next),
			)
		}
		if r.protocol != 0 {
			instructions = append(instructions, asm.JNE.Imm(asm.R7, int32(r.protocol), next))
		}
		if r.first != 0 {
			instructions = append(instructions,
				asm.JLT.Imm(asm.R8, int32(r.first), next),
				asm.JGT.Imm(asm.R8, int32(r.last), next),
			)
		}
		instructions = append(instructions, asm.Ja.Label("pass"))
	}
	instructions = append(instructions,
		asm.Mov.Imm(asm.R0, tcxDrop).WithSymbol("drop"),
		asm.Return(),
		asm.Mov.Imm(asm.R0, tcxNext).WithSymbol("pass"),
		asm.Return(),
	)
	return &ebpf.ProgramSpec{
		Name:         "npm_v3_ingress",
		Type:         ebpf.SchedCLS,
		AttachType:   ebpf.AttachTCXEgress,
		License:      "MIT",
		Instructions: instructions,
	}
}

func prefixBits(prefix netip.Prefix) (mask, network int32) {
	// BPF immediates carry raw 32-bit patterns, including the sign bit of IPv4 masks and addresses.
	mask = int32(-1) << (32 - prefix.Bits())
	address := prefix.Masked().Addr().As4()
	network = int32(address[0])<<24 | int32(address[1])<<16 | int32(address[2])<<8 | int32(address[3])
	return mask, network
}
