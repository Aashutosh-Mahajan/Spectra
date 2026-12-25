package relay

import (
	"bytes"
	"path"
	"strings"
	"sync"

	"quay.local/internal/marina"
)

type Cabinet struct {
	mu     sync.RWMutex
	papers map[string][]byte
}

func NewCabinet() *Cabinet {
	return &Cabinet{papers: make(map[string][]byte)}
}

func Leaf(title string) bool {
	return title != "" && title != "." && title != ".." &&
		len(title) <= 96 && !strings.ContainsAny(title, "/\\\x00")
}

func (c *Cabinet) Write(member, name string, body []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := path.Join("/paper", member, name)
	c.papers[key] = bytes.Clone(body)
}

func (c *Cabinet) Read(member, name string) ([]byte, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	key := path.Join("/paper", member, name)
	body, exists := c.papers[key]
	if !exists {
		return nil, marina.ErrMissing
	}
	return bytes.Clone(body), nil
}

func (c *Cabinet) Discard(member, name string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := path.Join("/paper", member, name)
	if _, exists := c.papers[key]; !exists {
		return marina.ErrMissing
	}
	delete(c.papers, key)
	return nil
}
