// Package config loads prexy's TOML configuration.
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

// Permissions prexy knows. A permission names a client action that an
// upstream may ask the native client to perform.
var KnownPermissions = map[string]bool{
	"session.select": true,
	// ssh-agent forwards this computer's SSH agent into every session of the
	// host, and allows `rex forward ssh-agent` through prexy.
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
	// 127.0.0.1:7301, or a Unix socket path such as ~/.prexy/boxy.sock
	// (also written unix:///Users/me/.prexy/boxy.sock).
	Listen string `toml:"listen"`
	// Endpoint is the upstream Rex server: http://host:port, https://host:port or unix:///path.
	Endpoint string `toml:"endpoint"`
	// Command, instead of Endpoint, is a program whose stdin and stdout carry
	// one connection to the server, such as
	// ["sbx", "exec", "box", "socat", "STDIO", "UNIX-CONNECT:/run/user/1000/rex/server.sock"].
	// prexy starts it once per connection, without a shell.
	Command []string `toml:"command"`
	// Permissions lists what the upstream may do. Empty denies all.
	Permissions []string `toml:"permissions"`
	// SSHAgentSocket is the agent to forward with the ssh-agent permission,
	// such as 1Password's socket. Empty means prexy's own SSH_AUTH_SOCK.
	SSHAgentSocket string `toml:"ssh_agent_socket"`
	// MayBeOffline says what to do for the other upstreams while this one
	// can't be reached. Before prexy lets another upstream select a
	// session, it checks that the session isn't one of this upstream's. By
	// default it refuses when it can't ask and its last list of this
	// upstream's sessions is missing or more than a few minutes old. Set
	// for a host that is often off, prexy goes by the last list instead,
	// whatever its age, and by nothing if there is none: sessions of this
	// upstream that prexy hasn't seen are then not told apart from the
	// other upstream's own.
	MayBeOffline bool `toml:"may_be_offline"`
}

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
	var c Config
	md, err := toml.DecodeFile(path, &c)
	if err != nil {
		return nil, err
	}
	if undec := md.Undecoded(); len(undec) > 0 {
		return nil, fmt.Errorf("unknown config keys: %v", undec)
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
		seen := map[string]bool{}
		for _, p := range u.Permissions {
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

// Target returns how to reach the upstream: its endpoint or its command.
func (u *Upstream) Target() (Endpoint, error) {
	switch {
	case u.Endpoint != "" && len(u.Command) > 0:
		return Endpoint{}, errors.New("set endpoint or command, not both")
	case len(u.Command) > 0:
		for _, a := range u.Command {
			if strings.ContainsRune(a, 0) {
				return Endpoint{}, errors.New("command: arguments must not contain NUL")
			}
		}
		if strings.TrimSpace(u.Command[0]) == "" {
			return Endpoint{}, errors.New("command: the program name is empty")
		}
		return Endpoint{Scheme: "exec", Command: u.Command}, nil
	case u.Endpoint == "":
		return Endpoint{}, errors.New("endpoint or command is required")
	}
	ep, err := ParseEndpoint(u.Endpoint)
	if err != nil {
		return Endpoint{}, fmt.Errorf("endpoint: %w", err)
	}
	return ep, nil
}

// Endpoint is a parsed upstream address.
type Endpoint struct {
	// Scheme is http, https, unix or exec.
	Scheme string
	// Host is host:port for http(s).
	Host string
	// Path is the socket path for unix.
	Path string
	// Command is the program and arguments for exec.
	Command []string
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
