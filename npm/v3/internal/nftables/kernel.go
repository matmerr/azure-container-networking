package nftables

import (
	"context"
	"fmt"
	"slices"

	nft "github.com/google/nftables"
)

// kernel isolates native netlink I/O from planning and ownership decisions.
type kernel interface {
	read(context.Context, string) (*Plan, error)
	publish(context.Context, *Plan, bool) error
	remove(context.Context, *nft.Table) error
}

type nativeKernel struct{}

func (nativeKernel) read(ctx context.Context, name string) (*Plan, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("inspect nftables: %w", err)
	}
	conn, err := nft.New(nft.AsLasting(), nft.WithSockOptions(primeDumpBuffer))
	if err != nil {
		return nil, fmt.Errorf("open nftables inspection socket: %w", err)
	}
	defer func() { _ = conn.CloseLasting() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.CloseLasting() })
	defer stop()
	tables, err := conn.ListTables()
	if err != nil {
		return nil, fmt.Errorf("list nftables tables: %w", err)
	}
	var found *nft.Table
	for _, table := range tables {
		if table.Name == name {
			if table.Family != nft.TableFamilyINet {
				return nil, fmt.Errorf("%w: same-name table in foreign family %d", ErrOwnership, table.Family)
			}
			found = table
		}
	}
	if found != nil {
		return readTable(ctx, conn, found)
	}
	return nil, nil
}

func readTable(ctx context.Context, conn *nft.Conn, table *nft.Table) (*Plan, error) {
	result := &Plan{Table: table}
	chains, err := conn.ListChainsOfTableFamily(nft.TableFamilyINet)
	if err != nil {
		return nil, fmt.Errorf("list nftables chains: %w", err)
	}
	for _, chain := range chains {
		if chain.Table.Name != table.Name {
			continue
		}
		result.Chains = append(result.Chains, chain)
		rules, readErr := conn.GetRules(table, chain)
		if readErr != nil {
			return nil, fmt.Errorf("read chain %s: %w", chain.Name, readErr)
		}
		result.Rules = append(result.Rules, rules...)
	}
	if err := readSets(ctx, conn, result); err != nil {
		return nil, err
	}
	if err := refuseExtraObjects(conn, table); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("inspect nftables: %w", err)
	}
	return result, nil
}

func readSets(ctx context.Context, conn *nft.Conn, plan *Plan) error {
	sets, err := conn.GetSets(plan.Table)
	if err != nil {
		return fmt.Errorf("list nftables sets: %w", err)
	}
	for _, set := range sets {
		if isMembershipSet(set.Name) {
			members, memberErr := readMemberships(ctx, set)
			if memberErr != nil {
				return memberErr
			}
			plan.Sets = append(plan.Sets, PlannedSet{Set: set, members: members})
			continue
		}
		elements, readErr := conn.GetSetElements(set)
		if readErr != nil {
			return fmt.Errorf("read set %s: %w", set.Name, readErr)
		}
		planned := PlannedSet{Set: set, Elements: elements}
		compactMemberships(&planned)
		plan.Sets = append(plan.Sets, planned)
	}
	return nil
}

func refuseExtraObjects(conn *nft.Conn, table *nft.Table) error {
	objects, err := conn.GetObjects(table)
	if err != nil {
		return fmt.Errorf("read nftables objects: %w", err)
	}
	flows, err := conn.ListFlowtables(table)
	if err != nil {
		return fmt.Errorf("read nftables flowtables: %w", err)
	}
	if len(objects) != 0 || len(flows) != 0 {
		return fmt.Errorf("%w: unexpected named objects or flowtables in owned table", ErrOwnership)
	}
	return nil
}

func queueSet(conn *nft.Conn, set PlannedSet) error {
	if err := conn.AddSet(set.Set, nil); err != nil {
		return fmt.Errorf("queue set %s: %w", set.Set.Name, err)
	}
	if err := queueCompactMembers(conn, set); err != nil {
		return fmt.Errorf("queue memberships for %s: %w", set.Set.Name, err)
	}
	// Bound individual netlink attributes without splitting the atomic transaction.
	for chunk := range slices.Chunk(set.Elements, setElementChunkSize) {
		if err := conn.SetAddElements(set.Set, chunk); err != nil {
			return fmt.Errorf("queue elements for %s: %w", set.Set.Name, err)
		}
	}
	return nil
}

func (nativeKernel) publish(ctx context.Context, plan *Plan, replace bool) error {
	var conn *nft.Conn
	if err := measureStage(ctx, "encode", func(context.Context) error {
		var err error
		conn, err = atomicConnection(plan)
		if err != nil {
			return err
		}
		return queuePublication(conn, plan, replace)
	}); err != nil {
		return err
	}
	if contextErr := ctx.Err(); contextErr != nil {
		return fmt.Errorf("publish nftables: %w", contextErr)
	}
	return measureStage(ctx, "commit", func(context.Context) error { return flush(conn, "publish") })
}

func queuePublication(conn *nft.Conn, plan *Plan, replace bool) error {
	if replace {
		conn.DelTable(plan.Table)
	}
	// One inet batch commits both address families, including hooks and manifest.
	// Exclusive create also aborts recovery if a foreign table appears after absence was inspected.
	conn.CreateTable(plan.Table)
	for _, chain := range plan.Chains {
		conn.AddChain(chain)
	}
	for _, set := range plan.Sets {
		if err := queueSet(conn, set); err != nil {
			return err
		}
	}
	for _, rule := range plan.Rules {
		conn.AddRule(rule)
	}
	return nil
}

func (nativeKernel) remove(ctx context.Context, table *nft.Table) error {
	conn := &nft.Conn{}
	conn.DelTable(table)
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("remove nftables: %w", err)
	}
	return flush(conn, "remove")
}

func flush(conn *nft.Conn, operation string) error {
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("%s nftables transaction: %w", operation, err)
	}
	return nil
}
