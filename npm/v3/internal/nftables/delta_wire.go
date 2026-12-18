package nftables

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	nft "github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func stringAttribute(kind uint16, value string) netlink.Attribute {
	return netlink.Attribute{Type: kind, Data: append([]byte(value), 0)}
}

func nestedAttribute(kind uint16, attrs ...netlink.Attribute) (netlink.Attribute, error) {
	data, err := netlink.MarshalAttributes(attrs)
	if err != nil {
		return netlink.Attribute{}, fmt.Errorf("encode nested native attribute: %w", err)
	}
	return netlink.Attribute{Type: kind | netlink.Nested, Data: data}, nil
}

func deltaElement(element nft.SetElement, remove bool) (netlink.Attribute, error) {
	key, err := nestedAttribute(unix.NFTA_SET_ELEM_KEY, netlink.Attribute{Type: unix.NFTA_DATA_VALUE, Data: element.Key})
	if err != nil {
		return netlink.Attribute{}, err
	}
	attrs := []netlink.Attribute{key}
	if element.IntervalEnd {
		attrs = append(attrs, netlink.Attribute{Type: unix.NFTA_SET_ELEM_FLAGS, Data: u32(unix.NFT_SET_ELEM_INTERVAL_END)})
	}
	if !remove && (element.VerdictData != nil || len(element.Val) != 0) {
		kind := uint16(unix.NFTA_DATA_VALUE)
		if element.VerdictData != nil {
			kind = unix.NFTA_DATA_VERDICT | netlink.Nested
		}
		value, valueErr := nestedAttribute(unix.NFTA_SET_ELEM_DATA, netlink.Attribute{Type: kind, Data: elementValue(&element)})
		if valueErr != nil {
			return netlink.Attribute{}, valueErr
		}
		attrs = append(attrs, value)
	}
	return nestedAttribute(unix.NFTA_LIST_ELEM, attrs...)
}

func deltaSetMessages(set PlannedSet, remove bool) ([]netlink.Message, error) {
	var result []netlink.Message
	for start := 0; start < set.elementCount(); start += setElementChunkSize {
		count := min(setElementChunkSize, set.elementCount()-start)
		attributes := make([]netlink.Attribute, 0, count)
		for i := range count {
			var key [8]byte
			attribute, err := deltaElement(set.elementAt(start+i, key[:]), remove)
			if err != nil {
				return nil, err
			}
			attributes = append(attributes, attribute)
		}
		elements, err := nestedAttribute(unix.NFTA_SET_ELEM_LIST_ELEMENTS, attributes...)
		if err != nil {
			return nil, err
		}
		kind := uint16(unix.NFT_MSG_NEWSETELEM)
		flags := netlink.Request | netlink.Acknowledge | netlink.Create | netlink.Excl
		if remove {
			kind, flags = unix.NFT_MSG_DELSETELEM, netlink.Request|netlink.Acknowledge
		}
		message, err := nativeMessage(kind, set.Set.Table.Family, []netlink.Attribute{
			stringAttribute(unix.NFTA_SET_ELEM_LIST_TABLE, set.Set.Table.Name),
			stringAttribute(unix.NFTA_SET_ELEM_LIST_SET, set.Set.Name), elements,
		}, flags)
		if err != nil {
			return nil, err
		}
		result = append(result, message)
	}
	return result, nil
}

func deltaManifestMessage(rule *nft.Rule) (netlink.Message, error) {
	if rule == nil || rule.Handle == 0 {
		return netlink.Message{}, fmt.Errorf("%w: delta has no verified manifest handle", ErrOwnership)
	}
	return deltaRuleMessage(rule, true)
}

func deltaRuleMessage(rule *nft.Rule, replace bool) (netlink.Message, error) {
	expressions := make([]netlink.Attribute, 0, len(rule.Exprs))
	for _, expression := range rule.Exprs {
		data, err := expr.Marshal(byte(rule.Table.Family), expression)
		if err != nil {
			return netlink.Message{}, fmt.Errorf("encode delta manifest expression: %w", err)
		}
		expressions = append(expressions, netlink.Attribute{Type: unix.NFTA_LIST_ELEM | netlink.Nested, Data: data})
	}
	nested, err := nestedAttribute(unix.NFTA_RULE_EXPRESSIONS, expressions...)
	if err != nil {
		return netlink.Message{}, err
	}
	attributes := []netlink.Attribute{
		stringAttribute(unix.NFTA_RULE_TABLE, rule.Table.Name), stringAttribute(unix.NFTA_RULE_CHAIN, rule.Chain.Name),
		nested,
	}
	flags := netlink.Request | netlink.Acknowledge | netlink.Create | netlink.Append
	if replace {
		flags = netlink.Request | netlink.Acknowledge | netlink.Replace
		attributes = append(attributes, netlink.Attribute{Type: unix.NFTA_RULE_HANDLE, Data: binary.BigEndian.AppendUint64(nil, rule.Handle)})
	}
	if len(rule.UserData) != 0 {
		attributes = append(attributes, netlink.Attribute{Type: unix.NFTA_RULE_USERDATA, Data: rule.UserData})
	}
	return nativeMessage(unix.NFT_MSG_NEWRULE, rule.Table.Family, attributes, flags)
}

func deltaMessages(delta *publicationDelta, generation uint32) ([]netlink.Message, error) {
	attrs, err := netlink.MarshalAttributes([]netlink.Attribute{{Type: unix.NFNL_BATCH_GENID, Data: u32(generation)}})
	if err != nil {
		return nil, fmt.Errorf("encode batch generation: %w", err)
	}
	header := []byte{unix.AF_UNSPEC, unix.NFNETLINK_V0, 0, unix.NFNL_SUBSYS_NFTABLES}
	messages := []netlink.Message{{
		Header: netlink.Header{Type: unix.NFNL_MSG_BATCH_BEGIN, Flags: netlink.Request},
		Data:   append(header, attrs...),
	}}
	before, err := structuralBeforeMessages(delta)
	if err != nil {
		return nil, err
	}
	messages = append(messages, before...)
	for _, change := range delta.sets {
		deletions, deleteErr := deltaSetMessages(change.remove, true)
		if deleteErr != nil {
			return nil, deleteErr
		}
		additions, addErr := deltaSetMessages(change.add, false)
		if addErr != nil {
			return nil, addErr
		}
		messages = append(messages, deletions...)
		messages = append(messages, additions...)
	}
	after, err := structuralAfterMessages(delta)
	if err != nil {
		return nil, err
	}
	messages = append(messages, after...)
	manifest, err := deltaManifestMessage(delta.manifest)
	if err != nil {
		return nil, err
	}
	messages = append(messages, manifest, netlink.Message{
		Header: netlink.Header{Type: unix.NFNL_MSG_BATCH_END, Flags: netlink.Request}, Data: header,
	})
	return messages, nil
}

func (nativeKernel) publishDelta(ctx context.Context, delta *publicationDelta, generation uint32) error {
	var messages []netlink.Message
	if err := measureStage(ctx, "encode", func(context.Context) error {
		var err error
		messages, err = deltaMessages(delta, generation)
		return err
	}); err != nil {
		return err
	}
	return measureStage(ctx, "commit", func(ctx context.Context) error { return sendDelta(ctx, messages) })
}

func sendDelta(ctx context.Context, messages []netlink.Message) error {
	size := 0
	for _, message := range messages {
		size += (16 + len(message.Data) + 3) &^ 3
	}
	if err := checkBatchBudget(size); err != nil {
		return err
	}
	replyBytes := size + len(messages)*4096
	if replyBytes > 4*MaxAtomicBatchBytes {
		return fmt.Errorf("%w: incremental replies exceed bounded socket storage", ErrBatchBudget)
	}
	if metrics := publicationStats(ctx); metrics != nil {
		metrics.EncodedBytes = size
	}
	// Once sent, resolve the atomic commit despite caller cancellation; unknown outcomes retain intent.
	conn, closeConn, err := dialNative(context.WithoutCancel(ctx))
	if err != nil {
		return err
	}
	defer closeConn()
	if contextErr := ctx.Err(); contextErr != nil {
		return fmt.Errorf("cancel atomic delta before send: %w", contextErr)
	}
	if deadlineErr := conn.SetReadDeadline(time.Now().Add(30 * time.Second)); deadlineErr != nil {
		return fmt.Errorf("bound atomic delta acknowledgements: %w", deadlineErr)
	}
	if bufferErr := atomicSocketBuffers(size+32, replyBytes)(conn); bufferErr != nil {
		return bufferErr
	}
	sent, err := conn.SendMessages(messages)
	if err != nil {
		return fmt.Errorf("send atomic delta: %w", err)
	}
	return receiveDeltaAcks(conn, sent)
}

func receiveDeltaAcks(conn *netlink.Conn, sent []netlink.Message) error {
	pending := make(map[uint32]netlink.Message, len(sent))
	for _, message := range sent {
		if message.Header.Flags&netlink.Acknowledge != 0 {
			pending[message.Header.Sequence] = message
		}
	}
	for len(pending) != 0 {
		replies, err := conn.Receive()
		if err != nil {
			if errors.Is(err, unix.ERESTART) {
				return fmt.Errorf("%w: kernel rejected atomic delta: %w", errGenerationChanged, err)
			}
			return fmt.Errorf("acknowledge atomic delta: %w", err)
		}
		for _, reply := range replies {
			request, exists := pending[reply.Header.Sequence]
			if !exists {
				return fmt.Errorf("%w: unexpected delta acknowledgement", ErrOwnership)
			}
			if err := netlink.Validate(request, []netlink.Message{reply}); err != nil {
				return fmt.Errorf("validate delta acknowledgement: %w", err)
			}
			delete(pending, reply.Header.Sequence)
		}
	}
	return nil
}
