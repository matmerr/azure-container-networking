package nftables

import (
	"fmt"

	nft "github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// MaxAtomicBatchBytes bounds the conservative encoded size of one complete revision.
const MaxAtomicBatchBytes = 64 << 20

const setElementChunkSize = 256

// Framing allowances include headers, alignment, names and the library's set datatype descriptions.
func atomicBatchBudget(plan *Plan) (int, error) {
	total := 4096
	for _, chain := range plan.Chains {
		total += 256 + len(chain.Name) + len(chain.Device) + len(plan.Table.Name)
	}
	for _, set := range plan.Sets {
		size, err := setBatchBytes(set)
		if err != nil {
			return 0, err
		}
		total += size
		if err := checkBatchBudget(total); err != nil {
			return 0, err
		}
	}
	for _, rule := range plan.Rules {
		size, err := ruleBatchBytes(rule)
		if err != nil {
			return 0, err
		}
		total += size
		if err := checkBatchBudget(total); err != nil {
			return 0, err
		}
	}
	return total, checkBatchBudget(total)
}

func checkBatchBudget(size int) error {
	if size > MaxAtomicBatchBytes {
		return fmt.Errorf("%w: estimated atomic datagram %d bytes exceeds limit %d; prior enforcement preserved",
			ErrBatchBudget, size, MaxAtomicBatchBytes)
	}
	return nil
}

func attributeBytes(payload int) int { return (payload + 7) &^ 3 }

func setBatchBytes(set PlannedSet) (int, error) {
	s := set.Set
	chunks := (set.elementCount() + setElementChunkSize - 1) / setElementChunkSize
	total := 512 + len(s.Name) + len(s.Table.Name) + chunks*(128+len(s.Name)+len(s.Table.Name))
	total += len(set.members) * elementBatchBytes(&nft.SetElement{Key: make([]byte, 8)})
	if err := checkBatchBudget(total); err != nil {
		return 0, err
	}
	for i := range set.Elements {
		total += elementBatchBytes(&set.Elements[i])
		if err := checkBatchBudget(total); err != nil {
			return 0, err
		}
	}
	return total, nil
}

func elementBatchBytes(element *nft.SetElement) int {
	total := attributeBytes(attributeBytes(len(element.Key)))
	if len(element.KeyEnd) != 0 {
		total += attributeBytes(attributeBytes(len(element.KeyEnd)))
	}
	if element.IntervalEnd {
		total += 8
	}
	if element.Timeout != 0 {
		total += 12
	}
	if element.Comment != "" {
		total += attributeBytes(len(element.Comment) + 3)
	}
	switch {
	case element.VerdictData != nil:
		value := 8
		if element.VerdictData.Chain != "" {
			value += attributeBytes(len(element.VerdictData.Chain) + 1)
		}
		total += attributeBytes(attributeBytes(value))
	case len(element.Val) != 0:
		total += attributeBytes(attributeBytes(len(element.Val)))
	}
	return attributeBytes(total)
}

func ruleBatchBytes(rule *nft.Rule) (int, error) {
	total := 128 + len(rule.Table.Name) + len(rule.Chain.Name) + len(rule.UserData)
	for _, expression := range rule.Exprs {
		data, err := expr.Marshal(byte(nft.TableFamilyINet), expression)
		if err != nil {
			return 0, fmt.Errorf("size atomic rule: %w", err)
		}
		total += attributeBytes(len(data))
	}
	return total, nil
}

func atomicConnection(plan *Plan) (*nft.Conn, error) {
	budget, err := atomicBatchBudget(plan)
	if err != nil {
		return nil, err
	}
	replyBudget, err := atomicReplyBudget(plan, budget)
	if err != nil {
		return nil, err
	}
	conn, err := nft.New(nft.WithSockOptions(atomicSocketBuffers(budget+32, replyBudget)))
	if err != nil {
		return nil, fmt.Errorf("create atomic nftables connection: %w", err)
	}
	return conn, nil
}

func atomicReplyBudget(plan *Plan, encoded int) (int, error) {
	messages := 2 + len(plan.Chains) + len(plan.Sets) + len(plan.Rules)
	for _, set := range plan.Sets {
		messages += (set.elementCount() + setElementChunkSize - 1) / setElementChunkSize
	}
	// Each ACK/echo occupies an skb, whose accounting cost exceeds its short wire payload.
	required := encoded + messages*4096
	if required > 4*MaxAtomicBatchBytes {
		return 0, fmt.Errorf("%w: estimated atomic replies %d bytes exceed limit %d", ErrBatchBudget, required, 4*MaxAtomicBatchBytes)
	}
	return required, nil
}

func atomicSocketBuffers(sendRequired, receiveRequired int) nft.SockOption {
	return func(conn *netlink.Conn) (result error) {
		// v0.3.0 does not close a newly dialed socket when its socket option fails.
		defer func() {
			if result != nil {
				_ = conn.Close()
			}
		}()
		// mdlayher/socket tries SO_*BUFFORCE first, then the ordinary per-socket option.
		if err := conn.SetWriteBuffer(sendRequired); err != nil {
			return fmt.Errorf("%w: set atomic send buffer: %w", ErrBatchBudget, err)
		}
		// ACKs and rule echoes queue while the kernel processes the single atomic datagram.
		if err := conn.SetReadBuffer(receiveRequired); err != nil {
			return fmt.Errorf("%w: set atomic reply buffer: %w", ErrBatchBudget, err)
		}
		return verifySocketBuffers(conn, sendRequired, receiveRequired)
	}
}

func verifySocketBuffers(conn *netlink.Conn, sendRequired, receiveRequired int) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return fmt.Errorf("inspect atomic socket: %w", err)
	}
	var send, receive int
	var optionErr error
	if err := raw.Control(func(fd uintptr) {
		send, optionErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF)
		if optionErr == nil {
			receive, optionErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF)
		}
	}); err != nil {
		return fmt.Errorf("inspect atomic socket buffers: %w", err)
	}
	if optionErr != nil {
		return fmt.Errorf("inspect atomic socket buffer size: %w", optionErr)
	}
	if send < sendRequired || receive < receiveRequired {
		return fmt.Errorf("%w: need per-socket send >= %d and receive >= %d bytes, got send=%d receive=%d; SO_*BUFFORCE permission required",
			ErrBatchBudget, sendRequired, receiveRequired, send, receive)
	}
	return nil
}
