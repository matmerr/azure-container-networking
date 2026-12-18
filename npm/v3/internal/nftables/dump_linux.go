//go:build linux

package nftables

import (
	"errors"
	"fmt"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func primeDumpBuffer(conn *netlink.Conn) (result error) {
	defer func() {
		if result != nil {
			_ = conn.Close()
		}
	}()
	request, err := conn.Send(netlink.Message{
		Header: netlink.Header{
			Type: netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_GETGEN), Flags: netlink.Request,
		},
		Data: []byte{unix.NFPROTO_INET, 0, 0, 0},
	})
	if err != nil {
		return fmt.Errorf("read nftables generation: %w", err)
	}
	if peekErr := peekLargeReply(conn); peekErr != nil {
		return peekErr
	}
	replies, err := conn.Receive()
	if err != nil {
		return fmt.Errorf("receive nftables generation: %w", err)
	}
	if err := netlink.Validate(request, replies); err != nil {
		return fmt.Errorf("validate nftables generation: %w", err)
	}
	return nil
}

func peekLargeReply(conn *netlink.Conn) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return fmt.Errorf("inspect nftables dump socket: %w", err)
	}
	// Linux caps dump payloads at 32 KiB based on prior recvmsg lengths; the library otherwise advertises 4 KiB.
	buffer := make([]byte, 32<<10)
	var receiveErr error
	if err := raw.Read(func(fd uintptr) bool {
		_, _, _, _, receiveErr = unix.Recvmsg(int(fd), buffer, nil, unix.MSG_PEEK|unix.MSG_DONTWAIT)
		return !errors.Is(receiveErr, unix.EAGAIN) && !errors.Is(receiveErr, unix.EWOULDBLOCK)
	}); err != nil {
		return fmt.Errorf("prime nftables dump size: %w", err)
	}
	if receiveErr != nil {
		return fmt.Errorf("peek nftables generation: %w", receiveErr)
	}
	return nil
}
