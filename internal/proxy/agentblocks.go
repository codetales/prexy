package proxy

import (
	"slices"
	"sync"
)

// Bounds on the tunnels remembered for one upstream. The upstream issues both
// client and block IDs, so without them it decides how much prexy keeps.
const (
	// maxAgentTunnels is far more than the tunnels in use at once: one per
	// forwarder, and a host runs at most maxAgentForwardersPerHost of prexy's
	// own plus those started by hand.
	maxAgentTunnels = 256
	// maxTunnelClients is how many clients one tunnel is remembered for: the
	// one that created it and the ones that took it over since.
	maxTunnelClients = 4
	// maxTunnelIDLen is the longest client or block ID remembered, the same
	// length checkID allows.
	maxTunnelIDLen = 128
)

// agentBlocks remembers the SSH agent tunnels created through prexy and, for
// each, the clients that created it or took it over after it was created.
// Client IDs survive reconnects within the server's grace period, so a resumed
// forward keeps working; a forwarder that comes back as a new client claims
// its tunnel again with session.own_block, and adopt carries the tunnel over
// to it.
//
// Nothing tells prexy that a tunnel is gone, so entries are bounded by number
// instead of age: a forward can stay up, unused, for days. Past
// maxAgentTunnels the tunnel created or adopted longest ago is forgotten, and
// past maxTunnelClients a tunnel's oldest client is. Forwarders that restart
// create new tunnels, so the tunnels in use are the newest ones. A forgotten
// tunnel is one prexy didn't create: its connection requests are dropped and
// it can't be adopted, until its forwarder creates a new one.
type agentBlocks struct {
	mu      sync.Mutex
	clients map[string][]string // tunnel block ID -> its clients, oldest first
	order   []string            // tunnel block IDs, the first to forget first
}

// add records block as an agent tunnel that client created through prexy,
// and reports whether it did. An empty or overlong ID is not recorded, and
// so never matched by has: the tunnel is not owned.
func (a *agentBlocks) add(client, block string) bool {
	if client == "" || block == "" || len(client) > maxTunnelIDLen || len(block) > maxTunnelIDLen {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.addLocked(client, block)
	return true
}

func (a *agentBlocks) addLocked(client, block string) {
	if a.clients == nil {
		a.clients = map[string][]string{}
	}
	cs, known := a.clients[block]
	if known {
		a.order = slices.DeleteFunc(a.order, func(b string) bool { return b == block })
	} else if len(a.order) >= maxAgentTunnels {
		delete(a.clients, a.order[0])
		a.order = slices.Delete(a.order, 0, 1)
	}
	a.order = append(a.order, block)
	if !slices.Contains(cs, client) {
		if cs = append(cs, client); len(cs) > maxTunnelClients {
			cs = slices.Delete(cs, 0, 1)
		}
	}
	a.clients[block] = cs
}

// adopt records client as a user of block if block is an agent tunnel created
// through prexy, and reports whether it did.
func (a *agentBlocks) adopt(client, block string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, known := a.clients[block]; !known || client == "" || len(client) > maxTunnelIDLen {
		return false
	}
	a.addLocked(client, block)
	return true
}

func (a *agentBlocks) has(client, block string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return client != "" && slices.Contains(a.clients[block], client)
}
