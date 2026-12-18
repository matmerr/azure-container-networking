package nftables

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

type tableMonitorFactory interface {
	monitor(context.Context, string) (*tableMonitor, error)
}

type tableMonitor struct {
	mu         sync.Mutex
	conn       *netlink.Conn
	table      string
	generation uint32
	anchor     uint32
	touched    uint32
	pending    bool
	valid      bool
	closed     bool
	changed    chan struct{}
	done       chan struct{}
}

func (nativeKernel) monitor(ctx context.Context, table string) (*tableMonitor, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("start ownership monitor: %w", err)
	}
	conn, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return nil, fmt.Errorf("open ownership monitor: %w", err)
	}
	if configureErr := configureMonitor(conn); configureErr != nil {
		_ = conn.Close()
		return nil, configureErr
	}
	generation, err := (nativeKernel{}).generation(ctx)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	m := &tableMonitor{
		conn: conn, table: table, generation: generation, anchor: generation, touched: generation,
		valid: true, changed: make(chan struct{}), done: make(chan struct{}),
	}
	go m.run()
	return m, nil
}

func configureMonitor(conn *netlink.Conn) error {
	if err := conn.SetReadBuffer(8 << 20); err != nil {
		return fmt.Errorf("size ownership monitor: %w", err)
	}
	if err := conn.JoinGroup(unix.NFNLGRP_NFTABLES); err != nil {
		return fmt.Errorf("subscribe ownership monitor: %w", err)
	}
	return nil
}

func (m *tableMonitor) run() {
	defer close(m.done)
	defer func() { _ = m.conn.Close() }()
	for {
		messages, err := m.conn.Receive()
		if err != nil {
			m.fail(err)
			return
		}
		for _, message := range messages {
			if err := m.consume(message); err != nil {
				m.fail(err)
				return
			}
		}
	}
}

func (m *tableMonitor) signal() {
	close(m.changed)
	m.changed = make(chan struct{})
}

func (m *tableMonitor) fail(err error) {
	m.mu.Lock()
	m.valid = false
	closed := m.closed
	m.signal()
	m.mu.Unlock()
	if !closed {
		slog.Warn("nftables ownership monitor lost evidence; full verification required", "error", err)
	}
}

func (m *tableMonitor) close() {
	m.mu.Lock()
	m.closed, m.valid = true, false
	m.signal()
	m.mu.Unlock()
	_ = m.conn.Close()
	<-m.done
}

func (m *tableMonitor) consume(message netlink.Message) error {
	if len(message.Data) < 4 || message.Header.Type>>8 != unix.NFNL_SUBSYS_NFTABLES {
		return fmt.Errorf("%w: malformed ownership notification", ErrOwnership)
	}
	decoder, err := netlink.NewAttributeDecoder(message.Data[4:])
	if err != nil {
		return fmt.Errorf("decode ownership notification: %w", err)
	}
	kind := uint16(message.Header.Type) & 0xff
	m.mu.Lock()
	defer m.mu.Unlock()
	if kind == unix.NFT_MSG_NEWGEN {
		return m.consumeGeneration(decoder)
	}
	if !tableNotification(kind) {
		m.pending = true
		return nil
	}
	// Every supported nftables object notification uses attribute one for its table name.
	for decoder.Next() {
		if decoder.Type() == 1 {
			if decoder.String() == m.table {
				m.pending = true
			}
			if decodeErr := decoder.Err(); decodeErr != nil {
				return fmt.Errorf("decode notification name: %w", decodeErr)
			}
			return nil
		}
	}
	if err := decoder.Err(); err != nil {
		return fmt.Errorf("decode notification table: %w", err)
	}
	return fmt.Errorf("%w: ownership notification omitted table", ErrOwnership)
}

func (m *tableMonitor) consumeGeneration(decoder *netlink.AttributeDecoder) error {
	decoder.ByteOrder = binary.BigEndian
	for decoder.Next() {
		if decoder.Type() != unix.NFTA_GEN_ID {
			continue
		}
		generation := decoder.Uint32()
		if err := decoder.Err(); err != nil {
			return fmt.Errorf("decode ownership generation: %w", err)
		}
		// Events queued before the post-subscription anchor precede the verified snapshot.
		if generation <= m.anchor {
			m.pending = false
			return nil
		}
		if generation < m.generation {
			return fmt.Errorf("%w: ownership generation wrapped or notifications reordered", ErrOwnership)
		}
		if generation-m.generation > 1 {
			return fmt.Errorf("%w: ownership notification generation gap", ErrOwnership)
		}
		m.generation = generation
		if m.pending {
			m.touched, m.pending = generation, false
		}
		m.signal()
		return nil
	}
	return fmt.Errorf("%w: generation notification omitted ID", ErrOwnership)
}

func tableNotification(kind uint16) bool {
	switch kind {
	case unix.NFT_MSG_NEWTABLE, unix.NFT_MSG_DELTABLE, unix.NFT_MSG_NEWCHAIN, unix.NFT_MSG_DELCHAIN,
		unix.NFT_MSG_NEWRULE, unix.NFT_MSG_DELRULE, unix.NFT_MSG_NEWSET, unix.NFT_MSG_DELSET,
		unix.NFT_MSG_NEWSETELEM, unix.NFT_MSG_DELSETELEM, unix.NFT_MSG_NEWOBJ, unix.NFT_MSG_DELOBJ,
		unix.NFT_MSG_NEWFLOWTABLE, unix.NFT_MSG_DELFLOWTABLE:
		return true
	default:
		return false
	}
}

func (m *tableMonitor) cleanSince(ctx context.Context, previous, current uint32) bool {
	ctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	for {
		m.mu.Lock()
		valid, generation, touched, pending, changed := m.valid, m.generation, m.touched, m.pending, m.changed
		m.mu.Unlock()
		switch {
		case !valid || previous > current || generation > current:
			return false
		case generation == current:
			return !pending && touched <= previous
		}
		select {
		case <-ctx.Done():
			return false
		case <-changed:
		}
	}
}
