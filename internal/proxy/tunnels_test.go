package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/codetales/prexy/internal/config"
)

// ownBlock sends the relay a session.own_block request of its client, with
// the given payload.
func ownBlock(t *testing.T, r *relay, payload string) {
	t.Helper()
	id := fmt.Sprintf("own-%d", len(r.reqs.m))
	if _, _, err := r.rewriteRequest([]byte(`{"type":"request","id":"` + id + `","method":"session.own_block","payload":` + payload + `}`)); err != nil {
		t.Fatal(err)
	}
}

func TestAgentTunnelTakeover(t *testing.T) {
	r := testRelay(t)
	r.up.cfg.Permissions = append(r.up.cfg.Permissions, "ssh-agent")
	const tunnel, other = "block:01a28cba-830e-7015-b3d2-1e3f1797eb42", "block:01a28cba-830e-7015-b3d2-000000000000"
	r.up.agentBlocks.add("client:old", tunnel)
	r.clientID.Store("client:new")

	ownerChanged := func(block, owner string) json.RawMessage {
		return json.RawMessage(`{"type":"session_event","payload":{"session_id":"` + sessA + `","event":{"type":"block_owner_changed","payload":{"block_id":"` + block + `","owner":"` + owner + `","reason":"take"}}}}`)
	}
	connReq := func(block, client string) json.RawMessage {
		return json.RawMessage(`{"type":"session_event","payload":{"session_id":"` + sessA + `","event":{"type":"block_event","payload":{"block_id":"` + block + `","creator_name":"com.superlogical.tunnel","name":"connection_requested","payload":{"ref":"conn:X","client":"` + client + `"}}}}}`)
	}

	if r.allowTunnel(connReq(tunnel, "client:new")) {
		t.Fatal("allowed before the new client owns the tunnel")
	}
	// The upstream's word alone grants nothing: an owner change that names
	// this client counts only for a tunnel the client claimed on this
	// connection, by name. Claiming every block of a session is not that.
	r.noteOwnerChange(ownerChanged(tunnel, "client:new"))
	ownBlock(t, r, `{"session_id":"`+sessA+`"}`)
	ownBlock(t, r, `{"session_id":"`+sessA+`","block_ids":[],"mode":"take"}`)
	ownBlock(t, r, `{"session_id":"`+sessA+`","block_ids":["`+other+`"],"mode":"take"}`)
	r.noteOwnerChange(ownerChanged(tunnel, "client:new"))
	if r.allowTunnel(connReq(tunnel, "client:new")) {
		t.Fatal("allowed after an owner change for a tunnel the client did not claim")
	}
	// The forwarder claims its tunnel, as rex forward ssh-agent does.
	ownBlock(t, r, `{"session_id":"`+sessA+`","block_ids":["`+tunnel+`"],"mode":"take"}`)
	if r.allowTunnel(connReq(tunnel, "client:new")) {
		t.Fatal("allowed after the claim alone, before the upstream changed the owner")
	}
	// Another client taking the block, or this client taking a block Prexy
	// didn't create as an agent tunnel, grants nothing.
	r.noteOwnerChange(ownerChanged(tunnel, "client:else"))
	r.noteOwnerChange(ownerChanged(other, "client:new"))
	if r.allowTunnel(connReq(tunnel, "client:new")) || r.allowTunnel(connReq(other, "client:new")) {
		t.Fatal("allowed after an unrelated owner change")
	}
	// Names that differ only in case grant nothing either.
	if r.noteOwnerChange(json.RawMessage(strings.Replace(string(ownerChanged(tunnel, "client:new")), `"owner"`, `"Owner"`, 1))) {
		t.Fatal("accepted an owner change with a misspelled field")
	}
	if r.allowTunnel(connReq(tunnel, "client:new")) {
		t.Fatal("allowed after a misspelled owner change")
	}
	if !r.noteOwnerChange(ownerChanged(tunnel, "client:new")) {
		t.Fatal("dropped a well-formed owner change")
	}
	for _, field := range []string{"block_id", "client", "event", "payload"} {
		bad := strings.Replace(string(connReq(tunnel, "client:new")), `"`+field+`"`, `"`+strings.ToUpper(field)+`"`, 1)
		if r.allowTunnel(json.RawMessage(bad)) {
			t.Fatalf("allowed a connection request with a misspelled %s", field)
		}
	}
	if !r.allowTunnel(connReq(tunnel, "client:new")) {
		t.Fatal("refused after the new client took over the tunnel")
	}
	if r.allowTunnel(connReq(tunnel, "client:else")) {
		t.Fatal("allowed a connection addressed to another client")
	}
}

// An upstream that passes a tunnel round more clients than Prexy remembers
// for it makes every owner change a takeover. The line about one is limited
// like every line the upstream can cause.
func TestAgentTunnelTakeoverLogLimited(t *testing.T) {
	logs := &syncBuffer{}
	log := slog.New(slog.NewTextHandler(logs, nil))
	up := &upstream{cfg: &config.Upstream{Name: "a", Permissions: []string{"ssh-agent"}}, log: log}
	var relays []*relay
	for i := range maxTunnelClients + 1 {
		r := &relay{up: up, log: log}
		r.clientID.Store(fmt.Sprintf("client:%d", i))
		relays = append(relays, r)
	}
	up.agentBlocks.add(relays[0].me(), blockA)
	for _, r := range relays {
		ownBlock(t, r, `{"session_id":"`+sessA+`","block_ids":["`+blockA+`"]}`)
	}
	const events = 5000
	taken := 0
	for i := range events {
		r := relays[(i+1)%len(relays)]
		if !r.up.agentBlocks.has(r.me(), blockA) {
			taken++
		}
		r.noteOwnerChange(json.RawMessage(`{"type":"session_event","payload":{"session_id":"` + sessA + `","event":{"type":"block_owner_changed","payload":{"block_id":"` + blockA + `","owner":"` + r.me() + `"}}}}`))
	}
	if taken != events {
		t.Fatalf("%d of %d owner changes were takeovers; the test needs each to be one", taken, events)
	}
	if n := logs.count("SSH agent forward taken over"); n == 0 || n > logBurst {
		t.Errorf("%d log lines for %d takeovers, want between 1 and %d", n, events, logBurst)
	}
}

// The upstream issues block IDs, so it can answer the request for an agent
// tunnel with the ID of a block the client created as something else, such
// as a port forward to a local service, to get that block's connection
// requests past Prexy. A block is an agent tunnel or something else, never
// both, whichever the upstream gave out first.
func TestAgentTunnelIsNoOtherBlock(t *testing.T) {
	const me = "client:me"
	connReq := []byte(`{"type":"session_event","payload":{"session_id":"` + sessA + `","event":{"type":"block_event","payload":{"block_id":"` + blockA + `","creator_name":"com.superlogical.tunnel","name":"connection_requested","payload":{"ref":"conn:X","client":"` + me + `"}}}}}`)
	const forward = `{"session_id":"` + sessA + `","flavor":"com.superlogical.tunnel.listen","options":{"client_target":"127.0.0.1:5432"}}`
	const agent = `{"session_id":"` + sessA + `","flavor":"com.superlogical.tunnel.listen","options":{"ssh_agent":true}}`
	// create has the client ask for a block and the upstream answer with
	// blockA. It returns what the client gets.
	create := func(r *relay, id, payload string) wireResponse {
		t.Helper()
		out, reply, err := r.rewriteRequest([]byte(`{"type":"request","id":"` + id + `","method":"session.new_block","payload":` + payload + `}`))
		if err != nil || reply != nil || out == nil {
			t.Fatalf("request %s: out %s, reply %s, err %v", id, out, reply, err)
		}
		seq := int64(0)
		var resp wireResponse
		if err := json.Unmarshal(r.response(context.Background(), &serverMessage{Type: "response", ID: clientIDPrefix + id, Seq: &seq, Payload: json.RawMessage(`{"block_id":"` + blockA + `"}`)}), &resp); err != nil {
			t.Fatal(err)
		}
		return resp
	}
	newRelay := func() *relay {
		r := testRelay(t)
		r.up.cfg.Permissions = append(r.up.cfg.Permissions, "ssh-agent")
		r.clientID.Store(me)
		return r
	}

	// A port forward first, then an agent tunnel under its ID.
	r := newRelay()
	if resp := create(r, "1", forward); resp.Error != nil {
		t.Fatalf("the port forward: %+v", resp)
	}
	if resp := create(r, "2", agent); resp.Error == nil {
		t.Error("the agent tunnel was created under the ID of the port forward")
	}
	if r.up.agentBlocks.has(me, blockA) || r.allowTunnel(connReq) {
		t.Error("the port forward's connection requests pass as an agent tunnel's")
	}
	// The same on another connection of the same upstream.
	other := &relay{up: r.up, log: r.log}
	other.clientID.Store(me)
	if resp := create(other, "1", agent); resp.Error == nil || other.allowTunnel(connReq) {
		t.Error("another connection got the agent tunnel under the ID of the port forward")
	}

	// An agent tunnel first, then a port forward under its ID: the client is
	// not told that its port forward is that block.
	r = newRelay()
	if resp := create(r, "1", agent); resp.Error != nil || !r.allowTunnel(connReq) {
		t.Fatalf("the agent tunnel: %+v", resp)
	}
	if resp := create(r, "2", forward); resp.Error == nil {
		t.Error("the port forward was created under the ID of the agent tunnel")
	}
}

// The blocks remembered as not agent tunnels are bounded.
func TestOtherBlocksBounded(t *testing.T) {
	var a agentBlocks
	for i := range 3 * maxOtherBlocks {
		if !a.addOther(testBlock(i)) || !a.addOther(testBlock(i)) {
			t.Fatalf("block %d was not recorded", i)
		}
	}
	if len(a.others) != maxOtherBlocks || len(a.oldest) != maxOtherBlocks {
		t.Fatalf("kept %d blocks in a list of %d, want %d", len(a.others), len(a.oldest), maxOtherBlocks)
	}
	if a.add("client:1", testBlock(3*maxOtherBlocks-1)) || !a.add("client:1", testBlock(0)) {
		t.Error("the newest block is not remembered, or the oldest still is")
	}
	var c blockClaims
	for i := range 3 * maxClaimedBlocks {
		c.add(json.RawMessage(`{"block_ids":["` + testBlock(i) + `","block:../x"]}`))
	}
	if len(c.blocks) != maxClaimedBlocks || !c.has(testBlock(3*maxClaimedBlocks-1)) || c.has(testBlock(0)) || c.has("block:../x") {
		t.Errorf("claims: kept %d", len(c.blocks))
	}
}
