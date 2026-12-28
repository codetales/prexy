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

[[upstream]]
name = "box"
listen = "127.0.0.1:7303"
command = ["sbx", "exec", "box", "socat", "STDIO", "UNIX-CONNECT:/run/user/1000/rex/server.sock"]
`))
	if err != nil {
		t.Fatal(err)
	}
	if ep, err := c.Upstreams[2].Target(); err != nil || ep.Scheme != "exec" || ep.Command[0] != "sbx" {
		t.Fatalf("command upstream: %+v, %v", ep, err)
	}
	if len(c.Upstreams) != 3 || !c.Upstreams[0].Allows("session.select") || c.Upstreams[1].Allows("session.select") {
		t.Fatalf("unexpected config %+v", c)
	}
}

func TestLoadSSHAndSbx(t *testing.T) {
	c, err := Load(write(t, `
[[upstream]]
name = "Devbox"
listen = "~/.prexy/devbox.sock"
ssh = { host = "me@devbox" }

[[upstream]]
name = "Sandbox"
listen = "~/.prexy/sandbox.sock"
sbx = { sandbox = "dev", rex_path = "/opt/rex/bin/rex", socat_path = "/opt/homebrew/bin/socat" }
socket = "/run/user/1000/rex/server.sock"

[[upstream]]
name = "Web"
listen = "~/.prexy/web.sock"
docker = { container = "web-1", user = "dev" }

[[upstream]]
name = "Db"
listen = "~/.prexy/db.sock"
docker = { container = "db-1" }
`))
	if err != nil {
		t.Fatal(err)
	}
	ssh, err := c.Upstreams[0].Target()
	if err != nil || ssh.Scheme != "remote" || ssh.Path != "" || !filepath.IsAbs(ssh.PrivateDir) || ssh.Rex != "rex" || ssh.Socat != "socat" {
		t.Fatalf("ssh upstream: %+v, %v", ssh, err)
	}
	argv := strings.Join(ssh.Command, " ")
	if ssh.Command[0] != "ssh" || ssh.Command[len(ssh.Command)-1] != "me@devbox" {
		t.Fatalf("ssh command: %q", argv)
	}
	for _, opt := range []string{"BatchMode=yes", "ControlMaster=auto", "ControlPath=~/.prexy/ssh/%C", "ControlPersist=10m"} {
		if !strings.Contains(argv, "-o "+opt) {
			t.Errorf("ssh command %q lacks %s", argv, opt)
		}
	}
	sbx, err := c.Upstreams[1].Target()
	if err != nil || sbx.Scheme != "remote" || strings.Join(sbx.Command, " ") != "sbx exec dev" || sbx.Path != "/run/user/1000/rex/server.sock" || sbx.PrivateDir != "" || sbx.Rex != "/opt/rex/bin/rex" || sbx.Socat != "/opt/homebrew/bin/socat" {
		t.Fatalf("sbx upstream: %+v, %v", sbx, err)
	}
	web, err := c.Upstreams[2].Target()
	if err != nil || web.Scheme != "remote" || strings.Join(web.Command, " ") != "docker exec -i --user dev web-1" || web.Rex != "rex" {
		t.Fatalf("docker upstream: %+v, %v", web, err)
	}
	if db, err := c.Upstreams[3].Target(); err != nil || strings.Join(db.Command, " ") != "docker exec -i db-1" {
		t.Fatalf("docker upstream without a user: %+v, %v", db, err)
	}
}

func TestLoadErrors(t *testing.T) {
	base := "[[upstream]]\nname = \"a\"\nlisten = \"127.0.0.1:7301\"\nendpoint = \"http://h:1\"\n"
	tests := map[string]string{
		"empty":                "",
		"unknown key":          base + "colour = \"red\"\n",
		"may_be_offline":       base + "may_be_offline = true\n",
		"may_be_offline false": base + "may_be_offline = false\n",
		"no name":              "[[upstream]]\nlisten = \"127.0.0.1:1\"\nendpoint = \"http://h:1\"\n",
		"public listen":        strings.Replace(base, "127.0.0.1", "0.0.0.0", 1),
		"hostname listen":      strings.Replace(base, "127.0.0.1", "example.com", 1),
		"no port":              strings.Replace(base, "http://h:1", "http://h", 1),
		"ssh endpoint":         strings.Replace(base, "http://h:1", "ssh://h", 1),
		"endpoint path":        strings.Replace(base, "http://h:1", "http://h:1/x", 1),
		"endpoint and command": base + "command = [\"ssh\", \"h\"]\n",
		"empty command":        strings.Replace(base, "endpoint = \"http://h:1\"", "command = []", 1),
		"blank program":        strings.Replace(base, "endpoint = \"http://h:1\"", "command = [\" \"]", 1),
		"ssh and command":      strings.Replace(base, "endpoint = \"http://h:1\"", "ssh = { host = \"h\" }\ncommand = [\"x\"]", 1),
		"ssh and sbx":          strings.Replace(base, "endpoint = \"http://h:1\"", "ssh = { host = \"h\" }\nsbx = { sandbox = \"s\" }", 1),
		"ssh and endpoint":     base + "ssh = { host = \"h\" }\n",
		"ssh without host":     strings.Replace(base, "endpoint = \"http://h:1\"", "ssh = {}", 1),
		"ssh host option":      strings.Replace(base, "endpoint = \"http://h:1\"", "ssh = { host = \"-oProxyCommand=x\" }", 1),
		"ssh host with space":  strings.Replace(base, "endpoint = \"http://h:1\"", "ssh = { host = \"h true\" }", 1),
		"ssh unknown key":      strings.Replace(base, "endpoint = \"http://h:1\"", "ssh = { host = \"h\", port = 22 }", 1),
		"sbx without sandbox":  strings.Replace(base, "endpoint = \"http://h:1\"", "sbx = {}", 1),
		"sbx sandbox option":   strings.Replace(base, "endpoint = \"http://h:1\"", "sbx = { sandbox = \"--x\" }", 1),
		"socket with endpoint": base + "socket = \"/run/rex.sock\"\n",
		"socket with command":  strings.Replace(base, "endpoint = \"http://h:1\"", "command = [\"x\"]\nsocket = \"/run/rex.sock\"", 1),
		"relative socket":      strings.Replace(base, "endpoint = \"http://h:1\"", "ssh = { host = \"h\" }\nsocket = \"rex.sock\"", 1),
		"socket for a shell":   strings.Replace(base, "endpoint = \"http://h:1\"", "ssh = { host = \"h\" }\nsocket = \"/tmp/a b\"", 1),
		"relative rex_path":    strings.Replace(base, "endpoint = \"http://h:1\"", "ssh = { host = \"h\", rex_path = \"bin/rex\" }", 1),
		"rex_path for a shell": strings.Replace(base, "endpoint = \"http://h:1\"", "ssh = { host = \"h\", rex_path = \"/bin/rex;id\" }", 1),
		"socat_path option":    strings.Replace(base, "endpoint = \"http://h:1\"", "sbx = { sandbox = \"s\", socat_path = \"-x\" }", 1),
		"docker no container":  strings.Replace(base, "endpoint = \"http://h:1\"", "docker = { user = \"dev\" }", 1),
		"docker option":        strings.Replace(base, "endpoint = \"http://h:1\"", "docker = { container = \"--privileged\" }", 1),
		"docker user option":   strings.Replace(base, "endpoint = \"http://h:1\"", "docker = { container = \"c\", user = \"-x\" }", 1),
		"docker and sbx":       strings.Replace(base, "endpoint = \"http://h:1\"", "docker = { container = \"c\" }\nsbx = { sandbox = \"s\" }", 1),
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

// may_be_offline is refused with a message that says what to do, not as an
// unknown key.
func TestLoadMayBeOfflineSaysWhy(t *testing.T) {
	_, err := Load(write(t, "[[upstream]]\nname = \"a\"\nlisten = \"127.0.0.1:7301\"\nendpoint = \"http://h:1\"\nmay_be_offline = true\n"))
	if err == nil || !strings.Contains(err.Error(), "may_be_offline is no longer used") {
		t.Fatalf("got %v", err)
	}
}

func TestParseListen(t *testing.T) {
	home, _ := os.UserHomeDir()
	tests := []struct{ in, network, addr string }{
		{"127.0.0.1:7301", "tcp", "127.0.0.1:7301"},
		{"[::1]:7301", "tcp", "[::1]:7301"},
		{"unix:///tmp/p/box.sock", "unix", "/tmp/p/box.sock"},
		{"/tmp/p/../p/box.sock", "unix", "/tmp/p/box.sock"},
		{"~/.prexy/box.sock", "unix", filepath.Join(home, ".prexy/box.sock")},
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
