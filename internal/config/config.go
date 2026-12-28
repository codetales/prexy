// Package config loads Prexy's TOML configuration.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/BurntSushi/toml"
)

// Permissions Prexy knows. A permission names a client action that an
// upstream may ask the native client to perform.
var KnownPermissions = map[string]bool{
	"session.select": true,
	// ssh-agent forwards this computer's SSH agent into every session of the
	// upstream, and allows `rex forward ssh-agent` through Prexy.
	"ssh-agent": true,
}

// Config is the whole configuration file.
type Config struct {
	Upstreams []Upstream `toml:"upstream"`
}

// Upstream is one untrusted Rex server reached through its own local listener.
type Upstream struct {
	// Name identifies the upstream in logs and refusal messages.
	Name string `toml:"name"`
	// Listen is where the native client connects: a loopback address such as
	// 127.0.0.1:7301, or a Unix socket path such as ~/.prexy/devbox.sock
	// (also written unix:///Users/me/.prexy/devbox.sock).
	Listen string `toml:"listen"`
	// Endpoint is the upstream Rex server: http://host:port, https://host:port or unix:///path.
	Endpoint string `toml:"endpoint"`
	// Command, instead of Endpoint, is a program whose stdin and stdout carry
	// one connection to the server, such as
	// ["sbx", "exec", "box", "socat", "STDIO", "UNIX-CONNECT:/run/user/1000/rex/server.sock"].
	// Prexy starts it once per connection, without a shell.
	Command []string `toml:"command"`
	// SSH, instead of Endpoint or Command, reaches the server on an SSH host.
	// Prexy builds the ssh command and asks the server for its socket.
	SSH *SSH `toml:"ssh"`
	// Sbx, instead of Endpoint or Command, reaches the server in an sbx
	// sandbox. Prexy builds the sbx command and asks the server for its socket.
	Sbx *Sbx `toml:"sbx"`
	// Docker, instead of Endpoint or Command, reaches the server in a Docker
	// container. Prexy builds the docker command and asks the server for its
	// socket.
	Docker *Docker `toml:"docker"`
	// Socket is the server's Unix socket on the SSH host, in the sandbox or in
	// the container,
	// such as /run/user/1000/rex/server.sock. Empty means Prexy asks the
	// `rex` there for it.
	Socket string `toml:"socket"`
	// Permissions holds the boolean grants after decoding either form.
	Permissions []string `toml:"-"`
	// Open controls the URLs this upstream may ask Rex.app to open.
	Open *OpenPolicy `toml:"-"`
	// LocalForwards are remote loopback ports to forward on this computer.
	LocalForwards []uint16 `toml:"local_forwards"`
	// SSHAgentSocket is the agent to forward with the ssh-agent permission,
	// such as 1Password's socket. Empty means Prexy's own SSH_AUTH_SOCK.
	SSHAgentSocket string `toml:"ssh_agent_socket"`
}

// SSH is a server on an SSH host.
type SSH struct {
	// Host is what `ssh` is given: a Host from ~/.ssh/config, a host name or
	// user@host. The port, the key and the like belong in ~/.ssh/config.
	Host string `toml:"host"`
	Programs
}

// Sbx is a server in an sbx sandbox.
type Sbx struct {
	// Sandbox is the sandbox's name, as `sbx exec` takes it.
	Sandbox string `toml:"sandbox"`
	Programs
}

// Docker is a server in a Docker container.
type Docker struct {
	// Container is the container's name or ID, as `docker exec` takes it.
	Container string `toml:"container"`
	// User is who to run as in the container, as `docker exec --user` takes
	// it: the user who runs the Rex server. Empty means the container's own
	// user, which is often root.
	User string `toml:"user"`
	Programs
}

// Programs says where the two programs Prexy runs on the server's machine
// are, for a machine where they aren't on the PATH that a command run
// through ssh, sbx or docker gets.
type Programs struct {
	// RexPath is the `rex` there, such as /opt/homebrew/bin/rex. Empty means
	// `rex`, found on the PATH.
	RexPath string `toml:"rex_path"`
	// SocatPath is the `socat` there. Empty means `socat`, found on the PATH.
	SocatPath string `toml:"socat_path"`
}

// resolve returns the two programs to run, after checking the paths as
// CheckSocketPath does: with ssh they pass through the remote shell.
func (p Programs) resolve() (rex, socat string, err error) {
	rex, socat = "rex", "socat"
	if p.RexPath != "" {
		if err := CheckSocketPath(p.RexPath); err != nil {
			return "", "", fmt.Errorf("rex_path: %w", err)
		}
		rex = p.RexPath
	}
	if p.SocatPath != "" {
		if err := CheckSocketPath(p.SocatPath); err != nil {
			return "", "", fmt.Errorf("socat_path: %w", err)
		}
		socat = p.SocatPath
	}
	return rex, socat, nil
}

// sshControlDir holds the sockets of the SSH connections Prexy shares.
const sshControlDir = "~/.prexy/ssh"

// DefaultPath returns ~/.config/prexy/config.toml, honouring XDG_CONFIG_HOME.
func DefaultPath() string {
	dir := os.Getenv("XDG_CONFIG_HOME")
	if dir == "" {
		home, _ := os.UserHomeDir()
		dir = filepath.Join(home, ".config")
	}
	return filepath.Join(dir, "prexy", "config.toml")
}

// Load reads and validates the file at path.
func Load(path string) (*Config, error) {
	var file struct {
		Upstreams []struct {
			Upstream
			Permissions permissionInput `toml:"permissions"`
		} `toml:"upstream"`
	}
	md, err := toml.DecodeFile(path, &file)
	if err != nil {
		return nil, err
	}
	var unknown []toml.Key
	for _, key := range md.Undecoded() {
		// The custom permission decoder checks this subtree, including
		// inline array entries that TOML still reports as undecoded.
		if len(key) > 2 && strings.EqualFold(key[0], "upstream") && strings.EqualFold(key[1], "permissions") {
			continue
		}
		unknown = append(unknown, key)
	}
	if len(unknown) > 0 {
		return nil, fmt.Errorf("unknown config keys: %v", unknown)
	}
	c := Config{Upstreams: make([]Upstream, 0, len(file.Upstreams))}
	for _, u := range file.Upstreams {
		u.Upstream.Permissions = u.Permissions.grants
		u.Open = u.Permissions.open
		c.Upstreams = append(c.Upstreams, u.Upstream)
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// Validate checks the configuration for mistakes.
func (c *Config) Validate() error {
	if len(c.Upstreams) == 0 {
		return errors.New("no [[upstream]] entries")
	}
	names := map[string]bool{}
	listens := map[string]bool{}
	for i, u := range c.Upstreams {
		where := fmt.Sprintf("upstream %d (%q)", i+1, u.Name)
		if strings.TrimSpace(u.Name) == "" {
			return fmt.Errorf("%s: name is required", where)
		}
		if names[u.Name] {
			return fmt.Errorf("%s: duplicate name", where)
		}
		names[u.Name] = true
		network, addr, err := ParseListen(u.Listen)
		if err != nil {
			return fmt.Errorf("%s: listen: %w", where, err)
		}
		if listens[network+" "+addr] {
			return fmt.Errorf("%s: listen address already used", where)
		}
		listens[network+" "+addr] = true
		if _, err := u.Target(); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		if u.SSHAgentSocket != "" {
			if !u.Allows("ssh-agent") {
				return fmt.Errorf("%s: ssh_agent_socket is set but the ssh-agent permission is not", where)
			}
			if p := ExpandHome(u.SSHAgentSocket); !filepath.IsAbs(p) {
				return fmt.Errorf("%s: ssh_agent_socket must be an absolute path or start with ~/", where)
			}
		}
		ports := map[uint16]bool{}
		for _, port := range u.LocalForwards {
			if port == 0 || ports[port] {
				return fmt.Errorf("%s: local_forwards needs distinct ports from 1 to 65535", where)
			}
			ports[port] = true
		}
		// A localhost port that has no forward could never be opened.
		if u.Open != nil {
			for _, scheme := range []string{"http", "https"} {
				for _, port := range u.Open.Localhost[scheme] {
					if !ports[port] {
						return fmt.Errorf("%s: permissions.open.localhost allows %s port %d, which is missing from local_forwards", where, scheme, port)
					}
				}
			}
		}
		seen := map[string]bool{}
		for _, p := range u.Permissions {
			if p == "open" {
				return fmt.Errorf("%s: the open permission needs rules, so it is written as a table: use [upstream.permissions.open] in place of the permissions list", where)
			}
			if !KnownPermissions[p] {
				return fmt.Errorf("%s: unknown permission %q", where, p)
			}
			if seen[p] {
				return fmt.Errorf("%s: duplicate permission %q", where, p)
			}
			seen[p] = true
		}
	}
	return nil
}

// Allows reports whether the upstream has the given permission.
func (u *Upstream) Allows(perm string) bool {
	if perm == "open" {
		return u.Open != nil
	}
	for _, p := range u.Permissions {
		if p == perm {
			return true
		}
	}
	return false
}

// ExpandHome replaces a leading ~/ with the home directory.
func ExpandHome(p string) string {
	if rest, ok := strings.CutPrefix(p, "~/"); ok {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, rest)
		}
	}
	return p
}

// maxSocketPath is the longest Unix socket path every supported system
// accepts (macOS allows 103 bytes plus a terminating NUL).
const maxSocketPath = 103

// ParseListen returns the network ("tcp" or "unix") and address of a listen
// setting. A Unix socket is unix:///abs/path, /abs/path or ~/path.
func ParseListen(s string) (network, addr string, err error) {
	path, isUnix := strings.CutPrefix(s, "unix://")
	if !isUnix && (strings.HasPrefix(s, "/") || strings.HasPrefix(s, "~/")) {
		path, isUnix = s, true
	}
	if !isUnix {
		return "tcp", s, checkListen(s)
	}
	if rest, ok := strings.CutPrefix(path, "~/"); ok {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", "", err
		}
		path = filepath.Join(home, rest)
	}
	if !filepath.IsAbs(path) {
		return "", "", fmt.Errorf("socket path %q must be absolute", path)
	}
	path = filepath.Clean(path)
	if len(path) > maxSocketPath {
		return "", "", fmt.Errorf("socket path %q is longer than %d bytes", path, maxSocketPath)
	}
	return "unix", path, nil
}

func checkListen(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if port == "" || port == "0" {
		return errors.New("a fixed port is required")
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		if host == "localhost" {
			return nil
		}
		return fmt.Errorf("host %q must be a loopback IP address", host)
	}
	if !ip.IsLoopback() {
		return fmt.Errorf("host %q is not a loopback address", host)
	}
	return nil
}

// Target returns how to reach the upstream: its endpoint, its command, or
// the command Prexy builds for its SSH host or sandbox.
func (u *Upstream) Target() (Endpoint, error) {
	set := 0
	for _, is := range []bool{u.Endpoint != "", u.Command != nil, u.SSH != nil, u.Sbx != nil, u.Docker != nil} {
		if is {
			set++
		}
	}
	if set == 0 {
		return Endpoint{}, errors.New("one of ssh, sbx, docker, command or endpoint is required")
	}
	if set > 1 {
		return Endpoint{}, errors.New("set only one of ssh, sbx, docker, command and endpoint")
	}
	if u.Socket != "" {
		if u.SSH == nil && u.Sbx == nil && u.Docker == nil {
			return Endpoint{}, errors.New("socket applies only with ssh, sbx or docker")
		}
		if err := CheckSocketPath(u.Socket); err != nil {
			return Endpoint{}, fmt.Errorf("socket: %w", err)
		}
	}
	switch {
	case u.SSH != nil:
		if err := checkArg(u.SSH.Host); err != nil {
			return Endpoint{}, fmt.Errorf("ssh: host %w", err)
		}
		rex, socat, err := u.SSH.resolve()
		if err != nil {
			return Endpoint{}, fmt.Errorf("ssh: %w", err)
		}
		return Endpoint{
			Rex:    rex,
			Socat:  socat,
			Scheme: "remote",
			// BatchMode turns a prompt into an error, since Prexy has no
			// terminal. The Control options share one SSH connection between
			// the many short commands Prexy runs; ssh expands the ~ itself.
			Command: []string{
				"ssh", "-T",
				"-o", "BatchMode=yes",
				"-o", "ConnectTimeout=10",
				"-o", "ControlMaster=auto",
				"-o", "ControlPath=" + sshControlDir + "/%C",
				"-o", "ControlPersist=10m",
				u.SSH.Host,
			},
			Path:       u.Socket,
			PrivateDir: ExpandHome(sshControlDir),
		}, nil
	case u.Sbx != nil:
		if err := checkArg(u.Sbx.Sandbox); err != nil {
			return Endpoint{}, fmt.Errorf("sbx: sandbox %w", err)
		}
		rex, socat, err := u.Sbx.resolve()
		if err != nil {
			return Endpoint{}, fmt.Errorf("sbx: %w", err)
		}
		return Endpoint{Scheme: "remote", Command: []string{"sbx", "exec", u.Sbx.Sandbox}, Path: u.Socket, Rex: rex, Socat: socat}, nil
	case u.Docker != nil:
		if err := checkArg(u.Docker.Container); err != nil {
			return Endpoint{}, fmt.Errorf("docker: container %w", err)
		}
		// -i keeps stdin open, which carries the connection.
		argv := []string{"docker", "exec", "-i"}
		if u.Docker.User != "" {
			if err := checkArg(u.Docker.User); err != nil {
				return Endpoint{}, fmt.Errorf("docker: user %w", err)
			}
			argv = append(argv, "--user", u.Docker.User)
		}
		rex, socat, err := u.Docker.resolve()
		if err != nil {
			return Endpoint{}, fmt.Errorf("docker: %w", err)
		}
		return Endpoint{Scheme: "remote", Command: append(argv, u.Docker.Container), Path: u.Socket, Rex: rex, Socat: socat}, nil
	case u.Command != nil:
		if len(u.Command) == 0 {
			return Endpoint{}, errors.New("command: the program name is missing")
		}
		for _, a := range u.Command {
			if strings.ContainsRune(a, 0) {
				return Endpoint{}, errors.New("command: arguments must not contain NUL")
			}
		}
		if strings.TrimSpace(u.Command[0]) == "" {
			return Endpoint{}, errors.New("command: the program name is empty")
		}
		return Endpoint{Scheme: "exec", Command: u.Command}, nil
	}
	ep, err := ParseEndpoint(u.Endpoint)
	if err != nil {
		return Endpoint{}, fmt.Errorf("endpoint: %w", err)
	}
	return ep, nil
}

// checkArg checks a host or sandbox name that becomes one argument of a
// command: it must not be empty, read as an option, or hold spaces or
// control characters.
func checkArg(s string) error {
	switch {
	case s == "":
		return errors.New("is required")
	case strings.HasPrefix(s, "-"):
		return errors.New("must not start with -")
	}
	for _, r := range s {
		if r <= ' ' || r == 0x7f {
			return errors.New("must not contain spaces or control characters")
		}
	}
	return nil
}

// CheckSocketPath checks a path on an SSH host or in a sandbox: the server's
// socket, or a program Prexy runs there. Prexy puts the path into a command it runs, and the path may
// come from the server, which is untrusted. So only an absolute path of
// letters, digits and . _ + @ - / passes: nothing a remote shell or socat
// would read as more than a path.
func CheckSocketPath(p string) error {
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("%q is not an absolute path", p)
	}
	if len(p) > 255 {
		return errors.New("the path is longer than 255 bytes")
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("._+@-/", c) >= 0:
		default:
			return fmt.Errorf("%q has a character other than letters, digits and . _ + @ - /", p)
		}
	}
	return nil
}

// Endpoint is a parsed upstream address.
type Endpoint struct {
	// Scheme is http, https, unix, exec or remote.
	Scheme string
	// Host is host:port for http(s).
	Host string
	// Path is the socket path for unix. For remote it is the server's socket
	// on its machine, and empty means ask the `rex` there.
	Path string
	// Command is the program and arguments for exec. For remote it is the
	// command that runs what follows it on the server's machine, such as
	// ["sbx", "exec", "box"].
	Command []string
	// PrivateDir, for remote, is a directory the command needs, which is
	// created for this user only.
	PrivateDir string
	// Rex and Socat, for remote, are the two programs to run on the server's
	// machine: a name found on the PATH there, or a path.
	Rex, Socat string
}

// ParseEndpoint parses http://host:port, https://host:port or unix:///path.
func ParseEndpoint(s string) (Endpoint, error) {
	u, err := url.Parse(s)
	if err != nil {
		return Endpoint{}, err
	}
	switch u.Scheme {
	case "http", "https":
		if u.Host == "" || u.Port() == "" {
			return Endpoint{}, errors.New("http(s) endpoints need host:port")
		}
		if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.User != nil {
			return Endpoint{}, errors.New("http(s) endpoints take only host:port")
		}
		return Endpoint{Scheme: u.Scheme, Host: u.Host}, nil
	case "unix":
		if u.Host != "" || u.Path == "" {
			return Endpoint{}, errors.New("unix endpoints look like unix:///path/to/socket")
		}
		return Endpoint{Scheme: "unix", Path: u.Path}, nil
	default:
		return Endpoint{}, fmt.Errorf("unsupported scheme %q (use http, https or unix)", u.Scheme)
	}
}
