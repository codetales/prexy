package proxy

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/codetales/prexy/internal/config"
)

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
	// Another client taking the block, or this client taking a block prexy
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

// An upstream that passes a tunnel round more clients than prexy remembers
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
