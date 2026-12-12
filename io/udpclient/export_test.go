package udpclient

// SessionCount returns the number of active bidirectional UDP sessions (test-only helper).
func (c *Client) SessionCount() int {
	c.sessionsMu.Lock()
	defer c.sessionsMu.Unlock()
	return len(c.sessions)
}
