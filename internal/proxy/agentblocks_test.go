package proxy

import (
	"fmt"
	"strings"
	"testing"
)

func testBlock(i int) string { return fmt.Sprintf("block:%08d", i) }

func TestAgentBlocksBounded(t *testing.T) {
	var a agentBlocks
	// A flood of tunnels and clients keeps a bounded number of each.
	for i := range 10 * maxAgentTunnels {
		a.add(fmt.Sprintf("client:%d", i), testBlock(i))
		for j := range 3 * maxTunnelClients {
			a.adopt(fmt.Sprintf("client:%d-%d", i, j), testBlock(i))
		}
	}
	if len(a.clients) != maxAgentTunnels || len(a.order) != maxAgentTunnels {
		t.Fatalf("kept %d tunnels in a list of %d, want %d", len(a.clients), len(a.order), maxAgentTunnels)
	}
	for b, cs := range a.clients {
		if len(cs) != maxTunnelClients {
			t.Fatalf("%s kept %d clients, want %d", b, len(cs), maxTunnelClients)
		}
	}
	// The newest tunnel and its newest client survive; its first client is
	// forgotten, which refuses it.
	last := 10*maxAgentTunnels - 1
	if !a.has(fmt.Sprintf("client:%d-%d", last, 3*maxTunnelClients-1), testBlock(last)) {
		t.Error("the newest client of the newest tunnel was forgotten")
	}
	if a.has(fmt.Sprintf("client:%d", last), testBlock(last)) {
		t.Error("a tunnel kept more clients than the bound")
	}
}

func TestAgentBlocksRefuseOddIDs(t *testing.T) {
	var a agentBlocks
	long := "block:" + strings.Repeat("a", maxTunnelIDLen)
	if a.add("client:1", long) || a.add("client:"+strings.Repeat("a", maxTunnelIDLen), testBlock(1)) || a.add("", testBlock(2)) || a.add("client:1", "") {
		t.Fatal("add reports an ID as recorded that it does not record")
	}
	if len(a.clients) != 0 {
		t.Fatalf("remembered %v", a.clients)
	}
	if a.has("client:1", long) || a.has("", testBlock(2)) || a.has("client:1", "") || a.adopt("client:1", long) {
		t.Fatal("an ID that isn't remembered counts as owned")
	}
}

// A tunnel that was forgotten is one prexy never created: its connection
// requests are dropped and it can't be taken over. The forwarder's restart
// creates a new tunnel, which works.
func TestAgentTunnelForgotten(t *testing.T) {
	r := testRelay(t)
	r.up.cfg.Permissions = append(r.up.cfg.Permissions, "ssh-agent")
	const me = "client:forwarder"
	r.clientID.Store(me)
	connReq := func(block string) []byte {
		return []byte(`{"type":"session_event","payload":{"session_id":"` + sessA + `","event":{"type":"block_event","payload":{"block_id":"` + block + `","creator_name":"com.superlogical.tunnel","name":"connection_requested","payload":{"ref":"conn:X","client":"` + me + `"}}}}}`)
	}
	ownerChanged := func(block string) []byte {
		return []byte(`{"type":"session_event","payload":{"session_id":"` + sessA + `","event":{"type":"block_owner_changed","payload":{"block_id":"` + block + `","owner":"` + me + `","reason":"take"}}}}`)
	}
	const old, kept = "block:old", "block:kept"
	r.up.agentBlocks.add(me, old)
	r.up.agentBlocks.add(me, kept)
	if !r.allowTunnel(connReq(old)) {
		t.Fatal("refused the tunnel before it was forgotten")
	}
	// Other forwarders create tunnels until old is the oldest and goes. kept
	// is taken over again halfway, as after a reconnect, which keeps it.
	for i := range maxAgentTunnels - 1 {
		if i == maxAgentTunnels/2 {
			r.up.agentBlocks.adopt("client:resumed", kept)
		}
		r.up.agentBlocks.add("client:other", testBlock(i))
	}
	if r.allowTunnel(connReq(old)) {
		t.Fatal("allowed a connection request for a forgotten tunnel")
	}
	r.noteOwnerChange(ownerChanged(old))
	if r.up.agentBlocks.has(me, old) || r.allowTunnel(connReq(old)) {
		t.Fatal("a forgotten tunnel was taken over")
	}
	if !r.allowTunnel(connReq(kept)) {
		t.Fatal("a tunnel taken over again was forgotten before older ones")
	}
	// The forwarder restarts and creates a new tunnel.
	const again = "block:again"
	r.up.agentBlocks.add(me, again)
	if !r.allowTunnel(connReq(again)) {
		t.Fatal("refused the tunnel the restarted forwarder created")
	}
	if n := len(r.up.agentBlocks.clients); n != maxAgentTunnels {
		t.Fatalf("kept %d tunnels, want %d", n, maxAgentTunnels)
	}
}
