package networkpolicy

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
)

func TestProgramReferences(t *testing.T) {
	for _, rules := range [][]rule{
		nil,
		{{source: netip.MustParsePrefix("0.0.0.0/0")}},
		{
			{source: netip.MustParsePrefix("192.168.0.0/16"), except: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}, protocol: 6, first: 80, last: 90},
			{source: netip.MustParsePrefix("10.0.0.1/32"), protocol: 17, first: 53, last: 53},
		},
	} {
		var output bytes.Buffer
		if err := programSpec(rules).Instructions.Marshal(&output, binary.LittleEndian); err != nil {
			t.Fatalf("assemble %d rules: %v", len(rules), err)
		}
	}
}

func TestKernelPackets(t *testing.T) {
	if os.Getenv("NPM_V3_KERNEL_TEST") != "1" {
		t.Skip("set NPM_V3_KERNEL_TEST=1 to require kernel BPF execution")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	allow := uint32(0xffffffff) // TCX_NEXT continues the remaining hook chain.
	type packetCase struct {
		name   string
		packet []byte
		want   uint32
	}
	tests := []struct {
		name  string
		rules []rule
		cases []packetCase
	}{
		{
			name: "default deny",
			cases: []packetCase{
				{"TCP", packet("10.244.0.2", 6, 8080, 5), tcxDrop},
				{"UDP", packet("10.244.0.2", 17, 53, 5), tcxDrop},
				{"truncated TCP", packet("10.244.0.2", 6, 8080, 5)[:36], tcxDrop},
				{"ARP", ethernet(0x0806), allow},
				{"IPv6", append(ethernet(0x86dd), make([]byte, 40)...), tcxDrop},
			},
		},
		{
			name: "CIDR except and TCP range",
			rules: []rule{{
				source:   netip.MustParsePrefix("192.168.0.0/16"),
				except:   []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
				protocol: 6, first: 8080, last: 8081,
			}},
			cases: []packetCase{
				{"allowed", packet("192.168.2.3", 6, 8080, 5), allow},
				{"upper port", packet("192.168.2.3", 6, 8081, 5), allow},
				{"IPv4 options", packet("192.168.2.3", 6, 8080, 6), allow},
				{"excluded subnet", packet("192.168.1.3", 6, 8080, 5), tcxDrop},
				{"different source", packet("10.244.0.3", 6, 8080, 5), tcxDrop},
				{"lower port", packet("192.168.2.3", 6, 8079, 5), tcxDrop},
				{"higher port", packet("192.168.2.3", 6, 8082, 5), tcxDrop},
				{"wrong protocol", packet("192.168.2.3", 17, 8080, 5), tcxDrop},
			},
		},
		{
			name: "union of peers and protocols",
			rules: []rule{
				{source: netip.MustParsePrefix("10.244.0.2/32"), protocol: 6, first: 8080, last: 8080},
				{source: netip.MustParsePrefix("10.244.0.3/32"), protocol: 17, first: 53, last: 53},
			},
			cases: []packetCase{
				{"first rule", packet("10.244.0.2", 6, 8080, 5), allow},
				{"second rule", packet("10.244.0.3", 17, 53, 5), allow},
				{"no cross product", packet("10.244.0.2", 17, 53, 5), tcxDrop},
			},
		},
		{
			name:  "allow any IPv4",
			rules: []rule{{source: netip.MustParsePrefix("0.0.0.0/0")}},
			cases: []packetCase{
				{"TCP", packet("200.1.2.3", 6, 80, 5), allow},
				{"ICMP", packet("10.244.0.2", 1, 0, 5), allow},
				{"fragment", fragmentedPacket(), tcxDrop},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			program, err := ebpf.NewProgram(programSpec(tt.rules))
			if err != nil {
				t.Fatalf("load program: %+v", err)
			}
			defer program.Close()
			for _, test := range tt.cases {
				t.Run(test.name, func(t *testing.T) {
					got, _, err := program.Test(test.packet)
					if err != nil {
						t.Fatalf("execute packet: %v", err)
					}
					if got != test.want {
						t.Fatalf("verdict %d, want %d", got, test.want)
					}
				})
			}
		})
	}
}

func ethernet(protocol uint16) []byte {
	data := make([]byte, 14)
	binary.BigEndian.PutUint16(data[12:], protocol)
	return data
}

func packet(source string, protocol uint8, port uint16, ihl int) []byte {
	transportLength := 8
	if protocol == 6 {
		transportLength = 20
	}
	data := append(ethernet(0x0800), make([]byte, ihl*4+transportLength)...)
	data[14] = 0x40 | byte(ihl)
	ipLength := len(data) - 14
	if ipLength < 0 || ipLength > 65535 {
		panic("test packet exceeds the IPv4 length field")
	}
	binary.BigEndian.PutUint16(data[16:], uint16(ipLength))
	data[22], data[23] = 64, protocol
	address := netip.MustParseAddr(source).As4()
	copy(data[26:30], address[:])
	copy(data[30:34], []byte{10, 244, 0, 10})
	binary.BigEndian.PutUint16(data[14+ihl*4:], 12345)
	binary.BigEndian.PutUint16(data[14+ihl*4+2:], port)
	if protocol == 6 {
		data[14+ihl*4+12] = 5 << 4
		data[14+ihl*4+13] = 2
	}
	return data
}

func fragmentedPacket() []byte {
	data := packet("10.244.0.2", 6, 80, 5)
	binary.BigEndian.PutUint16(data[20:], 0x2000)
	return data
}
