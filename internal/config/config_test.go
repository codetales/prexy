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
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Upstreams) != 2 || !c.Upstreams[0].Allows("session.select") || c.Upstreams[1].Allows("session.select") {
		t.Fatalf("unexpected config %+v", c)
	}
}

func TestLoadErrors(t *testing.T) {
	base := "[[upstream]]\nname = \"a\"\nlisten = \"127.0.0.1:7301\"\nendpoint = \"http://h:1\"\n"
	tests := map[string]string{
		"empty":            "",
		"unknown key":      base + "colour = \"red\"\n",
		"no name":          "[[upstream]]\nlisten = \"127.0.0.1:1\"\nendpoint = \"http://h:1\"\n",
		"public listen":    strings.Replace(base, "127.0.0.1", "0.0.0.0", 1),
		"hostname listen":  strings.Replace(base, "127.0.0.1", "example.com", 1),
		"no port":          strings.Replace(base, "http://h:1", "http://h", 1),
		"ssh endpoint":     strings.Replace(base, "http://h:1", "ssh://h", 1),
		"endpoint path":    strings.Replace(base, "http://h:1", "http://h:1/x", 1),
		"unknown perm":     base + "permissions = [\"client.url.open\"]\n",
		"duplicate name":   base + base,
		"duplicate listen": base + strings.Replace(base, `"a"`, `"b"`, 1),
	}
	for name, body := range tests {
		if _, err := Load(write(t, body)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
