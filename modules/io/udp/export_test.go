package udp

// SessionCount returns the number of active bidirectional UDP sessions (test-only helper).
func (c *Client) SessionCount() int {
	return c.sessions.Len()
}
