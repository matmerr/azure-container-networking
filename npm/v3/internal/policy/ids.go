package policy

import (
	"cmp"
	"fmt"
	"hash/fnv"
	"math"
	"slices"
)

type contentTable[T any] struct {
	kind   string
	values map[uint32]T
	ids    map[string]uint32
	next   uint32
}

func newContentTable[T any](kind string, values map[uint32]T) *contentTable[T] {
	if values == nil {
		values = make(map[uint32]T)
	}
	return &contentTable[T]{
		kind: kind, values: values,
		ids: make(map[string]uint32),
	}
}

func contentID(kind, key string) uint32 {
	hash := fnv.New32a()
	hash.Write([]byte(kind))
	hash.Write([]byte{0})
	hash.Write([]byte(key))
	return hash.Sum32()
}

func (table *contentTable[T]) intern(key string, value T) (uint32, error) {
	if id, found := table.ids[key]; found {
		return id, nil
	}
	if table.next == math.MaxUint32 {
		return 0, fmt.Errorf("%s: %w", table.kind, errIDSpaceExhausted)
	}
	table.next++
	id := table.next
	table.ids[key], table.values[id] = id, value
	return id, nil
}

// Registration references are internal to one build. Resolve assigns published
// IDs in canonical key order, independently of informer/map iteration order.
func (table *contentTable[T]) resolve(hash func(string, string) uint32) (map[uint32]uint32, error) {
	allocator := idAllocator{next: make(map[uint32]uint32, len(table.ids)), limit: math.MaxUint32}
	values := make(map[uint32]T, len(table.values))
	if zero, found := table.values[0]; found {
		values[0] = zero
	}
	remap := make(map[uint32]uint32, len(table.ids))
	for _, key := range sortedKeys(table.ids) {
		reference := table.ids[key]
		if reference == 0 {
			remap[0] = 0
			continue
		}
		id, err := allocator.claim(hash(table.kind, key))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", table.kind, err)
		}
		values[id], remap[reference], table.ids[key] = table.values[reference], id, id
	}
	table.values = values
	return remap, nil
}

type idAllocator struct {
	// Occupied IDs point towards the next free candidate. Path compression
	// avoids rescanning an entire collision chain for every colliding key.
	next  map[uint32]uint32
	limit uint32
}

func (allocator *idAllocator) claim(start uint32) (uint32, error) {
	if uint64(len(allocator.next)) >= uint64(allocator.limit) {
		return 0, errIDSpaceExhausted
	}
	if start == 0 || start > allocator.limit {
		start = 1
	}
	id := allocator.free(start)
	successor := id + 1
	if successor == 0 || successor > allocator.limit {
		successor = 1
	}
	allocator.next[id] = successor
	return id, nil
}

func (allocator *idAllocator) free(start uint32) uint32 {
	root := start
	for {
		next, occupied := allocator.next[root]
		if !occupied {
			break
		}
		root = next
	}
	for start != root {
		next := allocator.next[start]
		allocator.next[start] = root
		start = next
	}
	return root
}

func sortedKeys[K cmp.Ordered, V any](values map[K]V) []K {
	keys := make([]K, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}
