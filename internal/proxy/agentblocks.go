package proxy

import "sync"

// agentBlocks remembers, per client ID, the SSH agent tunnels a client created
// through prexy or took over after creating them. Client IDs survive
// reconnects within the server's grace period, so a resumed forward keeps
// working; a forwarder that comes back as a new client claims its tunnel again
// with session.own_block, and adopt carries the tunnel over to it. Block IDs
// are never reused, so entries need no expiry beyond prexy's lifetime.
type agentBlocks struct {
	mu     sync.Mutex
	m      map[string]map[string]bool
	blocks map[string]bool // every agent tunnel created through prexy
}

func (a *agentBlocks) add(client, block string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.addLocked(client, block)
}

func (a *agentBlocks) addLocked(client, block string) {
	if a.m == nil {
		a.m = map[string]map[string]bool{}
		a.blocks = map[string]bool{}
	}
	if a.m[client] == nil {
		a.m[client] = map[string]bool{}
	}
	a.m[client][block] = true
	a.blocks[block] = true
}

// adopt records client as a user of block if block is an agent tunnel created
// through prexy, and reports whether it did.
func (a *agentBlocks) adopt(client, block string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if client == "" || !a.blocks[block] {
		return false
	}
	a.addLocked(client, block)
	return true
}

func (a *agentBlocks) has(client, block string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.m[client][block]
}
