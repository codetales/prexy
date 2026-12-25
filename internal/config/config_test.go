package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoad(t *testing.T) {
	c, err := Load(write(t, `
[[upstream]]
name = "devbox"
listen = "127.0.0.1:7301"
endpoint = "http://devbox.example:7297"
permissions = ["session.select"]

[[upstream]]
name = "sandbox"
listen = "[::1]:7302"
endpoint = "unix:///tmp/rex-sandbox.sock"
may_be_offline = true

[[upstream]]
name = "boxy"
listen = "127.0.0.1:7303"
command = ["sbx", "exec", "boxy", "socat", "STDIO", "UNIX-CONNECT:/run/user/1000/rex/server.sock"]
`))
	if err != nil {
		t.Fatal(err)
	}
	if ep, err := c.Upstreams[2].Target(); err != nil || ep.Scheme != "exec" || ep.Command[0] != "sbx" {
		t.Fatalf("command upstream: %+v, %v", ep, err)
	}
	if c.Upstreams[0].MayBeOffline || !c.Upstreams[1].MayBeOffline {
		t.Fatalf("may_be_offline: %+v", c.Upstreams)
	}
	if len(c.Upstreams) != 3 || !c.Upstreams[0].Allows("session.select") || c.Upstreams[1].Allows("session.select") {
		t.Fatalf("unexpected config %+v", c)
	}
}

func TestLoadErrors(t *testing.T) {
	base := "[[upstream]]\nname = \"a\"\nlisten = \"127.0.0.1:7301\"\nendpoint = \"http://h:1\"\n"
	tests := map[string]string{
		"empty":                "",
		"unknown key":          base + "colour = \"red\"\n",
		"may_be_offline text":  base + "may_be_offline = \"yes\"\n",
		"may_be_offline typo":  base + "may_be_ofline = true\n",
		"no name":              "[[upstream]]\nlisten = \"127.0.0.1:1\"\nendpoint = \"http://h:1\"\n",
		"public listen":        strings.Replace(base, "127.0.0.1", "0.0.0.0", 1),
		"hostname listen":      strings.Replace(base, "127.0.0.1", "example.com", 1),
		"no port":              strings.Replace(base, "http://h:1", "http://h", 1),
		"ssh endpoint":         strings.Replace(base, "http://h:1", "ssh://h", 1),
		"endpoint path":        strings.Replace(base, "http://h:1", "http://h:1/x", 1),
		"endpoint and command": base + "command = [\"ssh\", \"h\"]\n",
		"empty command":        strings.Replace(base, "endpoint = \"http://h:1\"", "command = []", 1),
		"blank program":        strings.Replace(base, "endpoint = \"http://h:1\"", "command = [\" \"]", 1),
		"unknown perm":         base + "permissions = [\"client.url.open\"]\n",
		"duplicate name":       base + base,
		"duplicate listen":     base + strings.Replace(base, `"a"`, `"b"`, 1),
	}
	for name, body := range tests {
		if _, err := Load(write(t, body)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestParseListen(t *testing.T) {
	home, _ := os.UserHomeDir()
	tests := []struct{ in, network, addr string }{
		{"127.0.0.1:7301", "tcp", "127.0.0.1:7301"},
		{"[::1]:7301", "tcp", "[::1]:7301"},
		{"unix:///tmp/p/boxy.sock", "unix", "/tmp/p/boxy.sock"},
		{"/tmp/p/../p/boxy.sock", "unix", "/tmp/p/boxy.sock"},
		{"~/.prexy/boxy.sock", "unix", filepath.Join(home, ".prexy/boxy.sock")},
	}
	for _, tt := range tests {
		n, a, err := ParseListen(tt.in)
		if err != nil || n != tt.network || a != tt.addr {
			t.Errorf("%s: %s %s %v, want %s %s", tt.in, n, a, err, tt.network, tt.addr)
		}
	}
	for _, bad := range []string{"unix://relative.sock", "unix://~x", "/" + strings.Repeat("x", 120), "0.0.0.0:1", "relative.sock"} {
		if _, _, err := ParseListen(bad); err == nil {
			t.Errorf("%s: no error", bad)
		}
	}
}
