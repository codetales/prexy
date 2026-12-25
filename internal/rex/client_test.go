package rex

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/codetales/prexy/internal/config"
)

// fakeServer sends msgs, one after each message it reads, the first being
// the hello.
func fakeServer(t *testing.T, msgs ...string) *Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{ControlSubprotocol}})
		if err != nil {
			return
		}
		defer c.CloseNow()
		for _, m := range msgs {
			if _, _, err := c.Read(r.Context()); err != nil {
				return
			}
			c.Write(r.Context(), websocket.MessageText, []byte(m))
		}
		c.Read(r.Context())
	}))
	t.Cleanup(func() { srv.CloseClientConnections(); srv.Close() })
	return NewServer(config.Endpoint{Scheme: "http", Host: strings.TrimPrefix(srv.URL, "http://")})
}

func handshake(t *testing.T, srv *Server) (*Client, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	conn, err := srv.DialControl(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.CloseNow() })
	return Handshake(ctx, conn, Hello{APIRevision: APIRevision, APIMinRevision: APIRevision})
}

// The welcome must be one, for the control protocol, and settle on the API
// revision prexy reads answers as.
func TestHandshakeChecksWelcome(t *testing.T) {
	const good = `{"type":"welcome","protocol":"rex.control.v1","api_revision":31,"client":{"id":"client:1","reconnect_token":"t"}}`
	c, err := handshake(t, fakeServer(t, good))
	if err != nil || c.Welcome.Client == nil || c.Welcome.Client.ID != "client:1" {
		t.Fatalf("good welcome: %v", err)
	}
	for name, welcome := range map[string]string{
		"older revision":   strings.Replace(good, "31", "30", 1),
		"newer revision":   strings.Replace(good, "31", "32", 1),
		"no revision":      strings.Replace(good, `"api_revision":31,`, ``, 1),
		"revision as text": strings.Replace(good, "31", `"31"`, 1),
		"other protocol":   strings.Replace(good, "rex.control.v1", "rex.control.v2", 1),
		"not a welcome":    `{"type":"event","seq":1,"payload":{}}`,
		"not JSON":         `welcome`,
	} {
		if c, err := handshake(t, fakeServer(t, welcome)); err == nil {
			t.Errorf("%s: accepted, welcome %+v", name, c.Welcome)
		}
	}
}

// A message that doesn't decode fails the calls that wait and ends the
// events: it is not skipped.
func TestClientStopsAtUndecodableMessage(t *testing.T) {
	const welcome = `{"type":"welcome","protocol":"rex.control.v1","api_revision":31}`
	for name, msg := range map[string]string{
		"not JSON":               `{"type":"response","id":"1"`,
		"id of another type":     `{"type":"response","id":1,"payload":{}}`,
		"error of another shape": `{"type":"response","id":"1","error":"no"}`,
		"seq of another type":    `{"type":"event","seq":"1","payload":{}}`,
	} {
		c, err := handshake(t, fakeServer(t, welcome, msg))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if _, err := c.Call(ctx, "session.list", nil); err == nil || ctx.Err() != nil {
			t.Errorf("%s: Call returned %v (context: %v), want an error at once", name, err, ctx.Err())
		}
		select {
		case _, ok := <-c.Events:
			if ok {
				t.Errorf("%s: an event was delivered", name)
			}
		case <-ctx.Done():
			t.Errorf("%s: the events did not end", name)
		}
		if _, err := c.Call(ctx, "session.list", nil); err == nil || !strings.Contains(err.Error(), "undecodable") {
			t.Errorf("%s: a later call returned %v", name, err)
		}
		cancel()
	}
}
