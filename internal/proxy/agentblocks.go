package proxy

import "sync"

// agentBlocks remembers, per client ID, the SSH agent tunnels a client created
// through prexy. Client IDs survive reconnects, so a resumed forward keeps
// working. Block IDs are never reused, so entries need no expiry beyond
// prexy's lifetime.
type agentBlocks struct {
	mu sync.Mutex
	m  map[string]map[string]bool
}

func (a *agentBlocks) add(client, block string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.m == nil {
		a.m = map[string]map[string]bool{}
	}
	if a.m[client] == nil {
		a.m[client] = map[string]bool{}
	}
	a.m[client][block] = true
}

func (a *agentBlocks) has(client, block string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.m[client][block]
}
