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
}

// Config is the whole configuration file.
type Config struct {
	Upstreams []Upstream `toml:"upstream"`
}

// Upstream is one untrusted Rex server reached through its own local listener.
type Upstream struct {
	// Name identifies the upstream in logs and refusal messages.
	Name string `toml:"name"`
	// Listen is the loopback address the native client connects to, such as 127.0.0.1:7301.
	Listen string `toml:"listen"`
	// Endpoint is the upstream Rex server: http://host:port, https://host:port or unix:///path.
	Endpoint string `toml:"endpoint"`
	// Permissions lists the client actions the upstream may request. Empty denies all.
	Permissions []string `toml:"permissions"`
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
		if err := checkListen(u.Listen); err != nil {
			return fmt.Errorf("%s: listen: %w", where, err)
		}
		if listens[u.Listen] {
			return fmt.Errorf("%s: listen address already used", where)
		}
		listens[u.Listen] = true
		if _, err := ParseEndpoint(u.Endpoint); err != nil {
			return fmt.Errorf("%s: endpoint: %w", where, err)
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

// Endpoint is a parsed upstream address.
type Endpoint struct {
	// Scheme is http, https or unix.
	Scheme string
	// Host is host:port for http(s).
	Host string
	// Path is the socket path for unix.
	Path string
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
