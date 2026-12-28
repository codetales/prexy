package config

import (
	"fmt"
	"slices"

	"github.com/codetales/prexy/internal/openurl"
)

// OpenPolicy grants opens by scheme. Loopback web requests use Localhost.
type OpenPolicy struct {
	HTTP, HTTPS WebPolicy
	File        bool
	Localhost   map[string][]uint16
}

func (p *OpenPolicy) AllowsLocalhost(scheme string, port uint16) bool {
	return slices.Contains(p.Localhost[scheme], port)
}

func (p *OpenPolicy) AllowsWeb(scheme string, origin openurl.Origin, path string) bool {
	web := p.HTTP
	if scheme == "https" {
		web = p.HTTPS
	}
	return matches(web.Allow, origin, path) && !matches(web.Deny, origin, path)
}

type WebPolicy struct {
	Allow, Deny []WebSelector
}

type WebSelector struct {
	Origin openurl.Origin
	// Nil matches all paths. An empty, non-nil list matches none.
	Paths []string
}

func matches(list []WebSelector, origin openurl.Origin, path string) bool {
	for _, s := range list {
		if (s.Origin == origin || s.Origin.Host == "*") &&
			(s.Paths == nil || slices.Contains(s.Paths, path)) {
			return true
		}
	}
	return false
}

// permissionInput normalizes the two TOML forms into Upstream's grants and
// open policy. TOML's Undecoded excludes custom-decoded values, so every
// nested field is checked here, including its exact spelling.
type permissionInput struct {
	grants []string
	open   *OpenPolicy
}

func (p *permissionInput) UnmarshalTOML(value any) error {
	switch v := value.(type) {
	case []any:
		for _, entry := range v {
			grant, ok := entry.(string)
			if !ok {
				return fmt.Errorf("permission array entries must be strings")
			}
			p.grants = append(p.grants, grant)
		}
	case map[string]any:
		for key, value := range v {
			switch key {
			case "open":
				p.open = &OpenPolicy{}
				if err := p.open.unmarshal(value); err != nil {
					return fmt.Errorf("open: %w", err)
				}
			case "session.select", "ssh-agent":
				enabled, ok := value.(bool)
				if !ok {
					return fmt.Errorf("permission %q must be a boolean", key)
				}
				if enabled {
					p.grants = append(p.grants, key)
				}
			default:
				return fmt.Errorf("unknown permission %q", key)
			}
		}
		slices.Sort(p.grants)
	default:
		return fmt.Errorf("permissions must be an array of strings or a table")
	}
	return nil
}

func (p *OpenPolicy) unmarshal(value any) error {
	table, ok := value.(map[string]any)
	if !ok {
		return fmt.Errorf("must be a table")
	}
	for key, value := range table {
		switch key {
		case "http", "https":
			web, err := parseWeb(value, key)
			if err != nil {
				return fmt.Errorf("%s: %w", key, err)
			}
			if key == "http" {
				p.HTTP = web
			} else {
				p.HTTPS = web
			}
		case "file":
			p.File, ok = value.(bool)
			if !ok {
				return fmt.Errorf("file must be a boolean")
			}
		case "localhost":
			ports, err := parseLocalhost(value)
			if err != nil {
				return fmt.Errorf("localhost: %w", err)
			}
			p.Localhost = ports
		default:
			return fmt.Errorf("unknown key %q", key)
		}
	}
	return nil
}

func parseLocalhost(value any) (map[string][]uint16, error) {
	table, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("must be a table")
	}
	ports := make(map[string][]uint16)
	for scheme, value := range table {
		if scheme != "http" && scheme != "https" {
			return nil, fmt.Errorf("unknown scheme %q", scheme)
		}
		list, ok := value.([]any)
		if !ok {
			return nil, fmt.Errorf("%s must be an array of TCP ports", scheme)
		}
		for _, value := range list {
			port, ok := value.(int64)
			if !ok || port < 1 || port > 65535 {
				return nil, fmt.Errorf("%s ports must be integers from 1 through 65535", scheme)
			}
			ports[scheme] = append(ports[scheme], uint16(port))
		}
	}
	return ports, nil
}

func parseWeb(value any, scheme string) (WebPolicy, error) {
	var policy WebPolicy
	switch v := value.(type) {
	case bool:
		policy.Allow = allowAll(v)
	case map[string]any:
		for key, value := range v {
			var target *[]WebSelector
			switch key {
			case "allow":
				if b, ok := value.(bool); ok {
					policy.Allow = allowAll(b)
					continue
				}
				target = &policy.Allow
			case "deny":
				target = &policy.Deny
			default:
				return WebPolicy{}, fmt.Errorf("unknown key %q", key)
			}
			list, err := parseSelectors(value, scheme)
			if err != nil {
				return WebPolicy{}, fmt.Errorf("%s: %w", key, err)
			}
			*target = list
		}
	default:
		return WebPolicy{}, fmt.Errorf("must be a boolean or table")
	}
	return policy, nil
}

func allowAll(enabled bool) []WebSelector {
	if enabled {
		return []WebSelector{{Origin: openurl.Origin{Host: "*"}}}
	}
	return nil
}

func parseSelectors(value any, scheme string) ([]WebSelector, error) {
	var tables []map[string]any
	switch v := value.(type) {
	case []map[string]any:
		tables = v // TOML array of tables
	case []any:
		for i, entry := range v {
			table, ok := entry.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("selector %d must be a table", i+1)
			}
			tables = append(tables, table)
		}
	default:
		return nil, fmt.Errorf("must be an array of selectors")
	}
	out := make([]WebSelector, 0, len(tables))
	for i, table := range tables {
		selector, err := parseSelector(table, scheme)
		if err != nil {
			return nil, fmt.Errorf("selector %d: %w", i+1, err)
		}
		out = append(out, selector)
	}
	return out, nil
}

func parseSelector(table map[string]any, scheme string) (WebSelector, error) {
	host, ok := table["origin"].(string)
	if !ok {
		return WebSelector{}, fmt.Errorf("origin must be a hostname with an optional port, or *")
	}
	origin, err := openurl.ParseOrigin(host, scheme)
	if err != nil {
		return WebSelector{}, fmt.Errorf("invalid origin %q", host)
	}
	out := WebSelector{Origin: origin}
	for key, value := range table {
		switch key {
		case "origin":
		case "paths":
			paths, ok := value.([]any)
			if !ok {
				return WebSelector{}, fmt.Errorf("paths must be an array of URL paths")
			}
			out.Paths = make([]string, 0, len(paths))
			for _, value := range paths {
				path, ok := value.(string)
				if !ok {
					return WebSelector{}, fmt.Errorf("paths must contain only strings")
				}
				canonical, err := openurl.Path(path)
				if err != nil {
					return WebSelector{}, fmt.Errorf("invalid path %q", path)
				}
				out.Paths = append(out.Paths, canonical)
			}
		default:
			return WebSelector{}, fmt.Errorf("unknown key %q", key)
		}
	}
	return out, nil
}
