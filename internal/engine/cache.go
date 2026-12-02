package engine

import (
	"container/list"
	"sync"
)

type entry[T any] struct {
	key    string
	value  T
	weight int
}

// Cache is an LRU bounded by entries and, when enabled, retained bytes.
type Cache[T any] struct {
	mu        sync.Mutex
	order     list.List
	entries   map[string]*list.Element
	limit     int
	byteLimit int
	bytes     int
}

// NewCache creates a program-scoped cache. Nonpositive limits disable retention.
func NewCache[T any](entries, bytes int) *Cache[T] {
	return &Cache[T]{entries: make(map[string]*list.Element), limit: entries, byteLimit: bytes}
}

// Get returns the retained value and marks it most recently used.
func (c *Cache[T]) Get(key string) (T, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if element := c.entries[key]; element != nil {
		c.order.MoveToFront(element)
		return element.Value.(entry[T]).value, true
	}
	var zero T
	return zero, false
}

// Put retains an immutable value and evicts least recently used entries as needed.
func (c *Cache[T]) Put(key string, value T, weight int) {
	weight += len(key)
	if c.limit <= 0 || (c.byteLimit > 0 && weight > c.byteLimit) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if element := c.entries[key]; element != nil {
		c.order.MoveToFront(element)
		return
	}
	c.entries[key] = c.order.PushFront(entry[T]{key, value, weight})
	c.bytes += weight
	for c.order.Len() > c.limit || (c.byteLimit > 0 && c.bytes > c.byteLimit) {
		last := c.order.Back()
		evicted := last.Value.(entry[T])
		delete(c.entries, evicted.key)
		c.bytes -= evicted.weight
		c.order.Remove(last)
	}
}
