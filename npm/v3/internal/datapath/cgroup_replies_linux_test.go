//go:build linux

package datapath

import (
	"encoding/binary"
	"strconv"
	"testing"

	"github.com/Azure/azure-container-networking/npm/v3/internal/policy"
)

func TestKernelCgroupDatagramAndSCTPReplies(t *testing.T) {
	f := kernelBackend(t)
	f.s.Classes[1] = policy.Class{IngressIsolated: true}
	for _, protocol := range []uint8{17, 132} {
		t.Run(strconv.FormatUint(uint64(protocol), 10), func(t *testing.T) {
			f.apply(t)
			request := testPacket("10.0.0.1", "10.0.0.2", protocol, 12345, 8080)
			reply := testPacket("10.0.0.2", "10.0.0.1", protocol, 8080, 12345)
			f.run(t, "a", policy.Ingress, reply, deny)
			f.run(t, "a", policy.Egress, request, allow)
			f.run(t, "a", policy.Ingress, reply, allow)
			f.run(t, "b", policy.Egress, reply, deny)
			if protocol == 132 {
				init := append(append([]byte(nil), reply...), make([]byte, 16)...)
				binary.BigEndian.PutUint16(init[16:], 52)
				binary.BigEndian.PutUint32(init[38:], 0)
				init[46] = 1
				binary.BigEndian.PutUint16(init[48:], 20)
				binary.BigEndian.PutUint32(init[50:], 1)
				binary.BigEndian.PutUint32(init[54:], 65535)
				binary.BigEndian.PutUint16(init[58:], 1)
				binary.BigEndian.PutUint16(init[60:], 1)
				binary.BigEndian.PutUint32(init[62:], 1)
				f.run(t, "a", policy.Ingress, init, deny)
			}
		})
	}
}
