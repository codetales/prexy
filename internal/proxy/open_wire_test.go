package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codetales/prexy/internal/config"
)

func TestOpenPolicyOnWire(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	const cfg = `
[[upstream]]
name = "Devbox"
listen = "127.0.0.1:7301"
endpoint = "http://devbox:7297"

[upstream.permissions.open]
localhost = { http = [80, 3000, 5173], https = [443] }
file = false

[upstream.permissions.open.https]
allow = [
  { origin = "github.com", paths = ["/login/device", "/login/oauth/authorize"] },
  { origin = "docs.example.com" },
  { origin = "builds.example.com:8443" },
  { origin = "empty.example", paths = [] },
]

[upstream.permissions.open.http]
deny = [{ origin = "denied.example" }]

[[upstream]]
name = "Workstation"
listen = "127.0.0.1:7302"
endpoint = "http://workstation:7297"

[upstream.permissions.open]
http = true
file = true
localhost = { http = [5173] }

[upstream.permissions.open.https]
allow = [{ origin = "*" }]
deny = [
  { origin = "admin.example.com" },
  { origin = "builds.example.com:8443" },
  { origin = "docs.example.com", paths = ["/admin"] },
]
`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	dev, work := &c.Upstreams[0], &c.Upstreams[1]
	a, _, _ := newTestAuth(t, "session.select")
	addr := netip.MustParseAddrPort("127.0.0.1:49152")
	a.forwards.Store(forwardKey{dev, 5173}, liveForward{addr: addr, ctx: context.Background()})
	a.forwards.Store(forwardKey{dev, 443}, liveForward{addr: addr, ctx: context.Background()})
	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	a.forwards.Store(forwardKey{dev, 3000}, liveForward{addr: addr, ctx: stopped})
	for _, group := range []struct {
		up    *config.Upstream
		tests []openCase
	}{
		{dev, []openCase{
			{url: "https://github.com/login/device?code=TOKEN#CALLBACK", want: "https://github.com/login/device?code=TOKEN#CALLBACK"},
			{url: "https://GITHUB.COM:443/login/oauth/authorize?q=TOKEN", want: "https://github.com:443/login/oauth/authorize?q=TOKEN"},
			{url: "https://docs.example.com", want: "https://docs.example.com"},
			{url: "https://builds.example.com:8443/", want: "https://builds.example.com:8443/"},
			{url: "https://github.com/login", code: codeRefused},
			{url: "https://www.github.com/login/device", code: codeRefused},
			{url: "https://github.com:8443/login/device", code: codeRefused},
			{url: "https://empty.example/", code: codeRefused},
			{url: "http://github.com/login/device", code: codeRefused},
			{url: "http://otherwise.example/", code: codeRefused},
			{url: "http://LOCALHOST.:5173/%64ashboard?code=TOKEN#CALLBACK", want: "http://127.0.0.1:49152/%64ashboard?code=TOKEN#CALLBACK"},
			{url: "http://127.42.0.1:5173/", want: "http://127.0.0.1:49152/"},
			{url: "http://[::ffff:127.0.0.1]:5173/", want: "http://127.0.0.1:49152/"},
			{url: "https://[0:0:0:0:0:0:0:1]/", want: "https://127.0.0.1:49152/"},
			{url: "http://localhost:3000/", code: codeRefused},
			{url: "http://localhost/", code: codeRefused},
			{url: "http://localhost:5174/", code: codeRefused},
			{url: "file:///tmp/notes.pdf", code: codeRefused},
		}},
		{work, []openCase{
			{url: "https://docs.example.com/guide?x=TOKEN#CALLBACK", want: "https://docs.example.com/guide?x=TOKEN#CALLBACK"},
			{url: "http://192.168.1.5/", want: "http://192.168.1.5/"},
			{url: "https://admin.example.com/", code: codeRefused},
			{url: "https://builds.example.com:8443/", code: codeRefused},
			{url: "https://docs.example.com/%61dmin?hidden=TOKEN", code: codeRefused},
			{url: "https://docs.example.com/admin#CALLBACK", code: codeRefused},
			{url: "https://docs.example.com/a/../admin", code: codeBadRequest},
			{url: "https://docs.example.com/a/%2e%2e/admin", code: codeBadRequest},
			{url: "https://docs.example.com/a%2F..%2fadmin", code: codeBadRequest},
			{url: "http://localhost:5173", code: codeRefused},
			{url: "http://app.localhost:5173", code: codeRefused},
			{url: "https://localhost.localdomain/", code: codeRefused},
			{url: "http://[::1]:5173", code: codeRefused},
			{url: "http://127.1:5173", code: codeBadRequest},
			{url: "http://0177.0.0.1:5173", code: codeBadRequest},
			{url: "http://0x7f000001:5173", code: codeBadRequest},
			{url: "http://2130706433:5173", code: codeBadRequest},
			{url: "http://%6cocalhost:5173", code: codeBadRequest},
			{url: "http://0.0.0.0:5173", code: codeBadRequest},
			{url: "http://user@example.com/", code: codeBadRequest},
			{url: "https://example.com\\@localhost/", code: codeBadRequest},
			{url: "https:///example.com/", code: codeBadRequest},
			{url: "https://example.com:65536/", code: codeBadRequest},
			{url: "https://example.com:/", code: codeBadRequest},
			{url: "file:///tmp/notes.pdf", want: "file:///tmp/notes.pdf"},
			{url: "file:///tmp/a%20b.pdf", want: "file:///tmp/a%20b.pdf"},
			{url: "file:relative", code: codeBadRequest},
			{url: "mailto:user@example.com", code: codeRefused},
			{url: "custom://example.com", code: codeRefused},
			{args: `{"url":null}`, code: codeBadRequest},
			{args: `{"url":123}`, code: codeBadRequest},
			{args: `{"url":"https://example.com","extra":"x"}`, code: codeBadRequest},
			{args: `{"Url":"https://example.com"}`, code: codeBadRequest},
			{args: `{"url":"https://example.com","url":"https://localhost"}`, code: codeBadRequest, unreadable: true},
			{url: "https://example.com/", want: "https://example.com/"},
		}},
	} {
		t.Run(group.up.Name, func(t *testing.T) {
			log := slog.New(slog.DiscardHandler)
			w := newRelayWire(t, &relay{up: &upstream{cfg: group.up, auth: a, log: log}, log: log})
			w.welcome()
			for i, c := range group.tests {
				t.Run(fmt.Sprintf("%d", i), func(t *testing.T) {
					checkOpenOnWire(t, w, i+1, c)
				})
			}
			if log := w.logs.String(); strings.Contains(log, "TOKEN") || strings.Contains(log, "CALLBACK") {
				t.Errorf("log contains a URL query or fragment: %s", log)
			}
		})
	}
}

type openCase struct {
	url, args, want, code string
	unreadable            bool
}

func checkOpenOnWire(t *testing.T, w *wire, seq int, c openCase) {
	t.Helper()
	args := c.args
	if args == "" {
		b, _ := json.Marshal(map[string]string{"url": c.url})
		args = string(b)
	}
	action := fmt.Sprintf(`{"action":"client.url.open","args":%s}`, args)
	call := fmt.Sprintf("open-%d", seq)
	perform := fmt.Sprintf(`{"type":"event","seq":%d,"payload":{"type":"client_perform_requested","payload":`+
		`{"action":"client.url.open","args":%s,"call_id":%q,"origin":"Workstation","requester":{"info":{"name":"Workstation"}}}}}`,
		seq, args, call)
	w.send(w.server, perform)
	if c.code != "" {
		if id, code := w.refusal(); id != call || code != c.code {
			t.Errorf("%s: refusal = (%s, %s), want (%s, %s)", args, id, code, call, c.code)
		}
	} else {
		var event struct {
			Payload struct {
				Payload queuedAction `json:"payload"`
			} `json:"payload"`
		}
		if got := w.recv(w.client); json.Unmarshal([]byte(got), &event) != nil || !openActionMatches(event.Payload.Payload, c.want) {
			t.Errorf("%s: direct event = %s, want open %q", args, got, c.want)
		}
	}

	w.send(w.client, fmt.Sprintf(`{"type":"request","id":%q,"method":"client.action","payload":{"action":"queue"}}`, call))
	w.recv(w.server)
	w.send(w.server, fmt.Sprintf(`{"type":"response","id":%q,"seq":%d,"payload":{"client_actions":[%s]}}`, clientIDPrefix+call, seq, action))
	var response struct {
		ID      string `json:"id"`
		Payload struct {
			Actions []queuedAction `json:"client_actions"`
		} `json:"payload"`
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	got := w.recv(w.client)
	if json.Unmarshal([]byte(got), &response) != nil || response.ID != call {
		t.Fatalf("%s: expected response for %s, got %s", args, call, got)
	}
	actions := response.Payload.Actions
	switch {
	case c.unreadable:
		if response.Error.Code != codeInternal || len(actions) != 0 {
			t.Errorf("%s: expected unreadable response, got %s", args, got)
		}
	case c.code != "":
		if response.Error.Code != "" || actions == nil || len(actions) != 0 {
			t.Errorf("%s: expected empty queue, got %s", args, got)
		}
	default:
		if response.Error.Code != "" || len(actions) != 1 || !openActionMatches(actions[0], c.want) {
			t.Errorf("%s: queued action = %s, want open %q", args, got, c.want)
		}
	}
}

func openActionMatches(a queuedAction, want string) bool {
	var args map[string]string
	return a.Action == "client.url.open" && json.Unmarshal(a.Args, &args) == nil &&
		len(args) == 1 && args["url"] == want
}
