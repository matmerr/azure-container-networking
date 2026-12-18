package nftables

import (
	"fmt"

	nft "github.com/google/nftables"
	"github.com/google/nftables/userdata"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func prefixSetMessage(set *nft.Set) (netlink.Message, error) {
	return nativeMessage(unix.NFT_MSG_NEWSET, set.Table.Family, []netlink.Attribute{
		stringAttribute(unix.NFTA_SET_TABLE, set.Table.Name), stringAttribute(unix.NFTA_SET_NAME, set.Name),
		{Type: unix.NFTA_SET_FLAGS, Data: u32(unix.NFT_SET_INTERVAL)},
		{Type: unix.NFTA_SET_KEY_TYPE, Data: u32(set.KeyType.GetNFTMagic())},
		{Type: unix.NFTA_SET_KEY_LEN, Data: u32(set.KeyType.Bytes)},
		{Type: unix.NFTA_SET_ID, Data: u32(set.ID)},
		{Type: unix.NFTA_SET_USERDATA, Data: userdata.AppendUint32(nil, userdata.NFTNL_UDATA_SET_KEYBYTEORDER, 2)},
	}, netlink.Request|netlink.Acknowledge|netlink.Create|netlink.Excl)
}

func membershipSetMessage(set *nft.Set) (netlink.Message, error) {
	width, err := netlink.MarshalAttributes([]netlink.Attribute{{Type: unix.NFTA_DATA_VALUE, Data: u32(4)}})
	if err != nil {
		return netlink.Message{}, fmt.Errorf("encode membership key width: %w", err)
	}
	concat, err := nestedAttribute(nft.NFTA_SET_DESC_CONCAT,
		netlink.Attribute{Type: unix.NFTA_SET_DESC_SIZE, Data: width},
		netlink.Attribute{Type: unix.NFTA_SET_DESC_SIZE, Data: width})
	if err != nil {
		return netlink.Message{}, err
	}
	description, err := nestedAttribute(unix.NFTA_SET_DESC, concat)
	if err != nil {
		return netlink.Message{}, err
	}
	return nativeMessage(unix.NFT_MSG_NEWSET, set.Table.Family, []netlink.Attribute{
		stringAttribute(unix.NFTA_SET_TABLE, set.Table.Name), stringAttribute(unix.NFTA_SET_NAME, set.Name),
		{Type: unix.NFTA_SET_FLAGS, Data: u32(nft.NFT_SET_CONCAT)},
		{Type: unix.NFTA_SET_KEY_TYPE, Data: u32(set.KeyType.GetNFTMagic())},
		{Type: unix.NFTA_SET_KEY_LEN, Data: u32(set.KeyType.Bytes)},
		{Type: unix.NFTA_SET_ID, Data: u32(set.ID)},
		description,
	}, netlink.Request|netlink.Acknowledge|netlink.Create|netlink.Excl)
}

func deltaSetDefinition(set *nft.Set) (netlink.Message, error) {
	if deltaMemberSet(set) {
		return membershipSetMessage(set)
	}
	return prefixSetMessage(set)
}

func structuralBeforeMessages(delta *publicationDelta) ([]netlink.Message, error) {
	messages := make([]netlink.Message, 0, len(delta.createSets)*2+len(delta.createChains)+len(delta.flushChains))
	for _, set := range delta.createSets {
		message, err := deltaSetDefinition(set.Set)
		if err != nil {
			return nil, err
		}
		messages = append(messages, message)
		elements, err := deltaSetMessages(set, false)
		if err != nil {
			return nil, err
		}
		messages = append(messages, elements...)
	}
	for _, chain := range delta.createChains {
		message, err := chainObjectMessage(unix.NFT_MSG_NEWCHAIN, chain, netlink.Create|netlink.Excl)
		if err != nil {
			return nil, err
		}
		messages = append(messages, message)
	}
	for _, chain := range delta.flushChains {
		message, err := nativeMessage(unix.NFT_MSG_DELRULE, chain.Table.Family, []netlink.Attribute{
			stringAttribute(unix.NFTA_RULE_TABLE, chain.Table.Name), stringAttribute(unix.NFTA_RULE_CHAIN, chain.Name),
		}, netlink.Request|netlink.Acknowledge)
		if err != nil {
			return nil, err
		}
		messages = append(messages, message)
	}
	return messages, nil
}

func chainObjectMessage(kind uint16, chain *nft.Chain, flags netlink.HeaderFlags) (netlink.Message, error) {
	return nativeMessage(kind, chain.Table.Family, []netlink.Attribute{
		stringAttribute(unix.NFTA_CHAIN_TABLE, chain.Table.Name), stringAttribute(unix.NFTA_CHAIN_NAME, chain.Name),
	}, netlink.Request|netlink.Acknowledge|flags)
}

func structuralAfterMessages(delta *publicationDelta) ([]netlink.Message, error) {
	messages := make([]netlink.Message, 0, len(delta.removeChains)+len(delta.removeSets)+len(delta.rules))
	for _, chain := range delta.removeChains {
		message, err := chainObjectMessage(unix.NFT_MSG_DELCHAIN, chain, 0)
		if err != nil {
			return nil, err
		}
		messages = append(messages, message)
	}
	for _, set := range delta.removeSets {
		message, err := nativeMessage(unix.NFT_MSG_DELSET, set.Table.Family, []netlink.Attribute{
			stringAttribute(unix.NFTA_SET_TABLE, set.Table.Name), stringAttribute(unix.NFTA_SET_NAME, set.Name),
		}, netlink.Request|netlink.Acknowledge)
		if err != nil {
			return nil, err
		}
		messages = append(messages, message)
	}
	for _, rule := range delta.rules {
		message, err := deltaRuleMessage(rule, false)
		if err != nil {
			return nil, err
		}
		messages = append(messages, message)
	}
	return messages, nil
}
