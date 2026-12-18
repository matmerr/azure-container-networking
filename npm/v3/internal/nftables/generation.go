package nftables

import (
	"context"
	"encoding/binary"
	"fmt"

	nft "github.com/google/nftables"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// Incremental publication must bind its read evidence to the kernel transaction generation.
type generationKernel interface {
	generation(context.Context) (uint32, error)
	manifestRule(context.Context, string) (*nft.Rule, error)
	publishDelta(context.Context, *publicationDelta, uint32) error
}

func dialNative(ctx context.Context) (*netlink.Conn, func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, fmt.Errorf("open native netlink: %w", err)
	}
	conn, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("open native netlink: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	return conn, func() {
		stop()
		_ = conn.Close()
	}, nil
}

func nativeHeader(family nft.TableFamily) []byte {
	return []byte{byte(family), unix.NFNETLINK_V0, 0, 0}
}

func nativeMessage(kind uint16, family nft.TableFamily, attrs []netlink.Attribute, flags netlink.HeaderFlags) (netlink.Message, error) {
	data, err := netlink.MarshalAttributes(attrs)
	if err != nil {
		return netlink.Message{}, fmt.Errorf("encode native message: %w", err)
	}
	return netlink.Message{
		Header: netlink.Header{Type: netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8 | kind), Flags: flags},
		Data:   append(nativeHeader(family), data...),
	}, nil
}

func (nativeKernel) generation(ctx context.Context) (uint32, error) {
	conn, closeConn, err := dialNative(ctx)
	if err != nil {
		return 0, err
	}
	defer closeConn()
	request, err := nativeMessage(unix.NFT_MSG_GETGEN, nft.TableFamilyINet, nil, netlink.Request)
	if err != nil {
		return 0, err
	}
	replies, err := conn.Execute(request)
	if err != nil {
		return 0, fmt.Errorf("read nftables generation: %w", err)
	}
	for _, reply := range replies {
		if len(reply.Data) < 4 {
			return 0, fmt.Errorf("%w: short generation reply", ErrOwnership)
		}
		decoder, decodeErr := netlink.NewAttributeDecoder(reply.Data[4:])
		if decodeErr != nil {
			return 0, fmt.Errorf("decode generation: %w", decodeErr)
		}
		decoder.ByteOrder = binary.BigEndian
		for decoder.Next() {
			if decoder.Type() == unix.NFTA_GEN_ID {
				value := decoder.Uint32()
				if decodeErr := decoder.Err(); decodeErr != nil {
					return 0, fmt.Errorf("decode generation ID: %w", decodeErr)
				}
				return value, nil
			}
		}
		if decodeErr := decoder.Err(); decodeErr != nil {
			return 0, fmt.Errorf("decode generation attributes: %w", decodeErr)
		}
	}
	return 0, fmt.Errorf("%w: generation reply omitted ID", ErrOwnership)
}

func (nativeKernel) manifestRule(ctx context.Context, table string) (*nft.Rule, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("read manifest: %w", err)
	}
	conn := &nft.Conn{}
	owner := &nft.Table{Name: table, Family: nft.TableFamilyINet}
	rules, err := conn.GetRules(owner, &nft.Chain{Name: manifestChain, Table: owner})
	if err != nil {
		return nil, fmt.Errorf("read manifest rule: %w", err)
	}
	if len(rules) != 1 || rules[0].Handle == 0 {
		return nil, fmt.Errorf("%w: missing or ambiguous manifest handle", ErrOwnership)
	}
	return rules[0], nil
}
