package mcp

// PendingLen reports how many calls are waiting, for tests.
func (c *Client) PendingLen() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.pending)
}
