package rex

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codetales/prexy/internal/config"
)

// A hostile server must not be able to point the control connection at
// another destination, such as a service only this machine can reach.
func TestDialControlRefusesRedirect(t *testing.T) {
	var reached atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
	}))
	defer target.Close()
	for _, status := range []int{301, 302, 303, 307, 308} {
		var asked atomic.Int32
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			asked.Add(1)
			http.Redirect(w, r, target.URL+"/api/control", status)
		}))
		ep, err := config.ParseEndpoint(upstream.URL)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		conn, err := NewServer(ep).DialControl(ctx, true)
		cancel()
		upstream.Close()
		if err == nil {
			conn.CloseNow()
			t.Fatalf("%d: the handshake followed a redirect", status)
		}
		if !strings.Contains(err.Error(), errRedirect.Error()) {
			t.Errorf("%d: error %q does not name the redirect", status, err)
		}
		if asked.Load() != 1 {
			t.Errorf("%d: the upstream got %d requests, want 1", status, asked.Load())
		}
	}
	if n := reached.Load(); n != 0 {
		t.Fatalf("the redirect target got %d requests, want none", n)
	}
}
