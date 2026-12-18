package nftables

import (
	"context"
	"encoding/binary"
	"fmt"
	"slices"

	nft "github.com/google/nftables"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// Decode the large shared set directly into fixed-width keys, never one heap object per member.
func readMemberships(ctx context.Context, set *nft.Set) ([]uint64, error) {
	conn, closeConn, err := dialNative(ctx)
	if err != nil {
		return nil, err
	}
	defer closeConn()
	if primeErr := primeDumpBuffer(conn); primeErr != nil {
		return nil, primeErr
	}
	request, err := nativeMessage(unix.NFT_MSG_GETSETELEM, set.Table.Family, []netlink.Attribute{
		stringAttribute(unix.NFTA_SET_ELEM_LIST_TABLE, set.Table.Name),
		stringAttribute(unix.NFTA_SET_ELEM_LIST_SET, set.Name),
	}, netlink.Request|netlink.Dump)
	if err != nil {
		return nil, err
	}
	replies, err := conn.Execute(request)
	if err != nil {
		return nil, fmt.Errorf("read compact membership set: %w", err)
	}
	members := make([]uint64, 0)
	for _, reply := range replies {
		// Global dump flags do not replace the full digest and table-specific mutation proof.
		if decodeErr := decodeMembershipMessage(reply, set, &members); decodeErr != nil {
			return nil, decodeErr
		}
	}
	slices.Sort(members)
	return members, nil
}

func decodeMembershipMessage(message netlink.Message, set *nft.Set, members *[]uint64) error {
	if message.Header.Type != netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_NEWSETELEM) || len(message.Data) < 4 {
		return fmt.Errorf("%w: malformed membership dump message", ErrOwnership)
	}
	decoder, err := netlink.NewAttributeDecoder(message.Data[4:])
	if err != nil {
		return fmt.Errorf("decode membership message: %w", err)
	}
	foundTable, foundSet, foundElements := false, false, false
	for decoder.Next() {
		switch decoder.Type() {
		case unix.NFTA_SET_ELEM_LIST_TABLE:
			foundTable = decoder.String() == set.Table.Name
		case unix.NFTA_SET_ELEM_LIST_SET:
			foundSet = decoder.String() == set.Name
		case unix.NFTA_SET_ELEM_LIST_ELEMENTS:
			foundElements = true
			decoder.Nested(func(elements *netlink.AttributeDecoder) error {
				return decodeMembershipList(elements, members)
			})
		case unix.NFTA_SET_ELEM_LIST_SET_ID:
			// Kernel-assigned set IDs are not durable ownership identities.
		default:
			return fmt.Errorf("%w: unsupported membership dump attribute", ErrOwnership)
		}
	}
	if decodeErr := decoder.Err(); decodeErr != nil {
		return fmt.Errorf("decode membership attributes: %w", decodeErr)
	}
	if !foundTable || !foundSet || !foundElements {
		return fmt.Errorf("%w: membership dump names or elements are missing", ErrOwnership)
	}
	return nil
}

func decodeMembershipList(elements *netlink.AttributeDecoder, members *[]uint64) error {
	for elements.Next() {
		if elements.Type() != unix.NFTA_LIST_ELEM {
			return fmt.Errorf("%w: unexpected membership list attribute", ErrOwnership)
		}
		elements.Nested(func(element *netlink.AttributeDecoder) error {
			key, err := decodeMembershipKey(element)
			if err != nil {
				return err
			}
			*members = append(*members, key)
			if len(*members) > MaxAtomicBatchBytes/8 {
				return fmt.Errorf("%w: membership inspection exceeds bounded storage", ErrOwnership)
			}
			return nil
		})
	}
	if err := elements.Err(); err != nil {
		return fmt.Errorf("decode membership list: %w", err)
	}
	return nil
}

func decodeMembershipKey(element *netlink.AttributeDecoder) (uint64, error) {
	element.ByteOrder = binary.BigEndian
	var key uint64
	found := false
	for element.Next() {
		switch element.Type() {
		case unix.NFTA_SET_ELEM_KEY:
			if found {
				return 0, fmt.Errorf("%w: duplicate membership key", ErrOwnership)
			}
			element.Nested(func(value *netlink.AttributeDecoder) error {
				var err error
				key, err = decodeMembershipValue(value)
				return err
			})
			found = true
		case unix.NFTA_SET_ELEM_FLAGS:
			if element.Uint32() != 0 {
				return 0, fmt.Errorf("%w: unexpected membership flags", ErrOwnership)
			}
		default:
			return 0, fmt.Errorf("%w: non-key membership data", ErrOwnership)
		}
	}
	if err := element.Err(); err != nil {
		return 0, fmt.Errorf("decode membership key: %w", err)
	}
	if !found {
		return 0, fmt.Errorf("%w: membership has no key", ErrOwnership)
	}
	return key, nil
}

func decodeMembershipValue(value *netlink.AttributeDecoder) (uint64, error) {
	if !value.Next() || value.Type() != unix.NFTA_DATA_VALUE {
		return 0, fmt.Errorf("%w: membership has no plain key value", ErrOwnership)
	}
	var key uint64
	value.Do(func(data []byte) error {
		if len(data) != 8 {
			return fmt.Errorf("%w: membership key is not eight bytes", ErrOwnership)
		}
		key = binary.BigEndian.Uint64(data)
		return nil
	})
	if value.Next() {
		return 0, fmt.Errorf("%w: ambiguous membership key value", ErrOwnership)
	}
	if err := value.Err(); err != nil {
		return 0, fmt.Errorf("decode membership key value: %w", err)
	}
	return key, nil
}
