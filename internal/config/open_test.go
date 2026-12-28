package config

import (
	"reflect"
	"testing"

	"github.com/codetales/prexy/internal/openurl"
)

const openConfigBase = `
[[upstream]]
name = "devbox"
listen = "127.0.0.1:7301"
endpoint = "http://devbox.example:7297"
`

func TestOpenPermissionsConfig(t *testing.T) {
	c, err := Load(write(t, openConfigBase+`
ssh_agent_socket = "~/agent.sock"
local_forwards = [3000, 5173]
[upstream.permissions]
"session.select" = false
"ssh-agent" = true
[upstream.permissions.open]
http = false
localhost = { http = [3000, 5173], https = [] }
file = false
[upstream.permissions.open.https]
allow = [
  { origin = "Github.COM:443", paths = ["/login/device", "/login/oauth/authorize"] },
  { origin = "docs.example.com" },
  { origin = "builds.example.com:8443", paths = [] },
]
[[upstream]]
name = "workstation"
listen = "127.0.0.1:7302"
endpoint = "http://workstation.example:7297"
[upstream.permissions]
"session.select" = true
[upstream.permissions.open]
http = true
file = true
[upstream.permissions.open.https]
allow = true
[[upstream.permissions.open.https.deny]]
origin = "docs.example.com"
paths = ["/admin"]
[[upstream]]
name = "list"
listen = "127.0.0.1:7303"
endpoint = "http://list.example:7297"
permissions = ["session.select", "ssh-agent"]
[[upstream]]
name = "nested"
listen = "127.0.0.1:7304"
endpoint = "http://nested.example:7297"
permissions = { "session.select" = true, "ssh-agent" = true }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, b := c.Upstreams[0], c.Upstreams[1]
	if a.Allows("session.select") || !a.Allows("ssh-agent") || !a.Allows("open") ||
		a.Open.File || !a.Open.AllowsLocalhost("http", 5173) || a.Open.AllowsLocalhost("https", 5173) ||
		!reflect.DeepEqual(a.LocalForwards, []uint16{3000, 5173}) {
		t.Errorf("Devbox grants: %+v, open %+v", a, a.Open)
	}
	if !b.Allows("session.select") || b.Allows("ssh-agent") || !b.Allows("open") ||
		!b.Open.File || !reflect.DeepEqual(b.Open.HTTP.Allow, b.Open.HTTPS.Allow) {
		t.Errorf("Workstation grants: %+v, open %+v", b, b.Open)
	}
	if got := a.Open.HTTPS.Allow; len(got) != 3 ||
		got[0].Origin != (openurl.Origin{Host: "github.com", Port: 443}) ||
		got[1].Paths != nil || got[2].Paths == nil || len(got[2].Paths) != 0 {
		t.Errorf("selectors: %+v", got)
	}
	for _, up := range c.Upstreams[2:] {
		if !up.Allows("session.select") || !up.Allows("ssh-agent") || up.Allows("open") {
			t.Errorf("%s grants: %+v", up.Name, up)
		}
	}
}

func TestOpenPermissionsConfigErrors(t *testing.T) {
	for _, entry := range []string{
		`permissions = ["open"]`,
		`permissions = ["session.select", 3]`,
		`permissions = { "session.select" = "true" }`,
		`permissions = { "other" = false }`,
		`permissions = { Open = {} }`,
		`permissions = { open = true }`,
		`permissions = { open = { HTTPS = true } }`,
		`permissions = { open = { file = { allow = true } } }`,
		`permissions = { open = { localhost = { file = [9] } } }`,
		`permissions = { open = { localhost = { http = true } } }`,
		`permissions = { open = { localhost = { http = [0] } } }`,
		`permissions = { open = { localhost = { http = [65536] } } }`,
		`permissions = { open = { localhost = { http = ["3000"] } } }`,
		`permissions = { open = { https = ["example.com"] } }`,
		`permissions = { open = { https = { Allow = true } } }`,
		`permissions = { open = { https = { deny = false } } }`,
		`permissions = { open = { https = { allow = [{}] } } }`,
		`permissions = { open = { https = { allow = [{ origin = "https://example.com" }] } } }`,
		`permissions = { open = { https = { allow = [{ origin = "*.example.com" }] } } }`,
		`permissions = { open = { https = { allow = [{ origin = "*:443" }] } } }`,
		`permissions = { open = { https = { allow = [{ origin = "example.com:" }] } } }`,
		`permissions = { open = { https = { allow = [{ origin = "example.com:65536" }] } } }`,
		`permissions = { open = { https = { allow = [{ origin = "*", path = "/" }] } } }`,
		`permissions = { open = { https = { allow = [{ origin = "*", paths = ["/x?y=z"] }] } } }`,
		`permissions = { open = { https = { allow = [{ origin = "*", paths = ["/a/../b"] }] } } }`,
		`permissions = { open = { https = { allow = [{ origin = "*", paths = [5] }] } } }`,
		`permissions = { open = { https = { allow = [{ origin = "*", paths = "/" }] } } }`,
		`permissions = ["session.select"]
[upstream.permissions.open]
file = true`,
		`local_forwards = [0]`,
		`local_forwards = [9999, 9999]`,
		`local_forwards = [65536]`,
		`permissions = { open = { localhost = { http = [3000] } } }`,
		`local_forwards = [3000]
permissions = { open = { localhost = { http = [3000], https = [3001] } } }`,
	} {
		if _, err := Load(write(t, openConfigBase+entry+"\n")); err == nil {
			t.Errorf("accepted malformed configuration %s", entry)
		}
	}
}
