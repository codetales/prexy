package proxy

import (
	"encoding/json"
	"slices"
	"sync"
)

// Bounds on the tunnels remembered for one upstream. The upstream issues both
// client and block IDs, so without them it decides how much Prexy keeps.
const (
	// maxAgentTunnels is far more than the tunnels in use at once: one per
	// forwarder, and an upstream runs at most maxAgentForwardersPerUpstream of Prexy's
	// own plus those started by hand.
	maxAgentTunnels = 256
	// maxTunnelClients is how many clients one tunnel is remembered for: the
	// one that created it and the ones that took it over since.
	maxTunnelClients = 4
	// maxTunnelIDLen is the longest client or block ID remembered, the same
	// length checkID allows.
	maxTunnelIDLen = 128
	// maxOtherBlocks is how many blocks created through Prexy as something
	// other than an agent tunnel are remembered. It is as many blocks as a
	// Rex server holds by default.
	maxOtherBlocks = 1024
	// maxClaimedBlocks is how many blocks one connection is remembered to
	// have claimed with session.own_block. A forwarder claims one.
	maxClaimedBlocks = 64
)

// agentBlocks remembers the SSH agent tunnels created through Prexy and, for
// each, the clients that created it or took it over after it was created.
// Client IDs survive reconnects within the server's grace period, so a resumed
// forward keeps working; a forwarder that comes back as a new client claims
// its tunnel again with session.own_block, and adopt carries the tunnel over
// to it.
//
// Tunnels are kept by client ID and not by connection, because a resumed
// client is a new connection with the old ID that sends nothing Prexy could
// go by. The upstream issues client IDs too, so it decides which of an upstream's
// connections count as a tunnel's client; see docs/security.md.
//
// Nothing tells Prexy that a tunnel is gone, so entries are bounded by number
// instead of age: a forward can stay up, unused, for days. Past
// maxAgentTunnels the tunnel created or adopted longest ago is forgotten, and
// past maxTunnelClients a tunnel's oldest client is. Forwarders that restart
// create new tunnels, so the tunnels in use are the newest ones. A forgotten
// tunnel is one Prexy didn't create: its connection requests are dropped and
// it can't be adopted, until its forwarder creates a new one.
//
// The upstream issues the IDs, so it can answer the request for an agent
// tunnel with the ID of another block, such as a port forward the same
// client made, whose connection requests would then pass. The blocks created
// through Prexy as something else are therefore remembered too, the newest
// maxOtherBlocks, and a block is only ever one or the other.
type agentBlocks struct {
	mu      sync.Mutex
	clients map[string][]string // tunnel block ID -> its clients, oldest first
	order   []string            // tunnel block IDs, the first to forget first
	others  map[string]bool     // blocks created as something other than an agent tunnel
	oldest  []string            // those blocks, the first to forget first
}

// add records block as an agent tunnel that client created through Prexy,
// and reports whether it did. An empty or overlong ID is not recorded, and
// so never matched by has: the tunnel is not owned. Neither is a block that
// was created as something else.
func (a *agentBlocks) add(client, block string) bool {
	if client == "" || block == "" || len(client) > maxTunnelIDLen || len(block) > maxTunnelIDLen {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.others[block] {
		return false
	}
	a.addLocked(client, block)
	return true
}

// addOther records block as one created through Prexy that is not an agent
// tunnel, and reports false if it is known as an agent tunnel.
func (a *agentBlocks) addOther(block string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, tunnel := a.clients[block]; tunnel {
		return false
	}
	if block == "" || len(block) > maxTunnelIDLen || a.others[block] {
		return true
	}
	if a.others == nil {
		a.others = map[string]bool{}
	}
	if len(a.oldest) >= maxOtherBlocks {
		delete(a.others, a.oldest[0])
		a.oldest = slices.Delete(a.oldest, 0, 1)
	}
	a.others[block] = true
	a.oldest = append(a.oldest, block)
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
// through Prexy, and reports whether it did.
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

// blockClaims remembers the blocks one connection claimed with
// session.own_block, the newest maxClaimedBlocks. The zero value is ready to
// use.
type blockClaims struct {
	mu     sync.Mutex
	blocks []string // oldest first
}

// add records the blocks a session.own_block payload names. A request that
// names none claims every block of a session, which is not remembered: a
// forwarder names its tunnel.
func (c *blockClaims) add(payload json.RawMessage) {
	var p struct {
		BlockIDs []string `json:"block_ids"`
	}
	if json.Unmarshal(payload, &p) != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, id := range p.BlockIDs[max(0, len(p.BlockIDs)-maxClaimedBlocks):] {
		if checkID(id, "block") != nil || slices.Contains(c.blocks, id) {
			continue
		}
		if c.blocks = append(c.blocks, id); len(c.blocks) > maxClaimedBlocks {
			c.blocks = slices.Delete(c.blocks, 0, 1)
		}
	}
}

func (c *blockClaims) has(block string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Contains(c.blocks, block)
}
