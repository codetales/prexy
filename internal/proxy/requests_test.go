package proxy

import (
	"fmt"
	"testing"
)

func TestPendingRequests(t *testing.T) {
	var p pendingRequests
	if _, ok := p.take("c1"); ok {
		t.Fatal("took a request from an empty set")
	}
	for i := range maxPendingRequests {
		if err := p.add(fmt.Sprintf("c%d", i), requestPlain); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	// At the limit nothing is recorded, and nothing recorded is replaced.
	if err := p.add("cnew", requestAction); err != errTooManyRequests {
		t.Fatalf("past the limit: %v", err)
	}
	if err := p.add("c0", requestAction); err != errDuplicateRequest {
		t.Fatalf("duplicate at the limit: %v", err)
	}
	if _, ok := p.take("cnew"); ok || len(p.m) != maxPendingRequests {
		t.Fatalf("the refused request was recorded; %d waiting", len(p.m))
	}
	// A response frees its slot, once.
	if kind, ok := p.take("c0"); !ok || kind != requestPlain {
		t.Fatalf("take: %v %v", kind, ok)
	}
	if _, ok := p.take("c0"); ok {
		t.Fatal("took the same request twice")
	}
	if err := p.add("cnew", requestAction); err != nil {
		t.Fatal(err)
	}
	if err := p.add("cnew", requestPlain); err != errDuplicateRequest {
		t.Fatalf("duplicate: %v", err)
	}
	if kind, _ := p.take("cnew"); kind != requestAction {
		t.Fatalf("the duplicate replaced the request's kind: %v", kind)
	}
}

func TestProxyReplies(t *testing.T) {
	var p proxyReplies
	for _, id := range []string{"p1", "p0", "p", "", "c1", "p-1", "px"} {
		if p.take(id) {
			t.Errorf("took %q, which prexy never sent", id)
		}
	}
	first := p.add()
	if first != "p1" || !p.take(first) || p.take(first) {
		t.Fatalf("%s is not taken exactly once", first)
	}
	// Other spellings of a waiting number are not prexy's ids.
	id := p.add()
	for _, other := range []string{"p02", "p+2", "p2 ", "P2", "pp2"} {
		if p.take(other) {
			t.Errorf("took %q for %q", other, id)
		}
	}
	// Unanswered requests are bounded: the oldest are forgotten.
	for range 10 * maxProxyReplies {
		p.add()
	}
	if len(p.waiting) != maxProxyReplies {
		t.Fatalf("%d waiting, want %d", len(p.waiting), maxProxyReplies)
	}
	if p.take(id) {
		t.Fatal("took a forgotten request")
	}
	if last := fmt.Sprintf("p%d", p.next); !p.take(last) {
		t.Fatalf("the newest request %s does not wait", last)
	}
}
