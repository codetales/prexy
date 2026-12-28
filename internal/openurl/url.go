// Package openurl defines the URL forms Prexy can safely hand to Rex.app.
package openurl

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ErrScheme marks a URL scheme for which there is no open policy.
var ErrScheme = errors.New("unsupported URL scheme")

var errURL = errors.New("malformed or ambiguous URL")

// Origin is a canonical hostname and effective port within a web scheme.
// Host "*" is reserved for policy selectors.
type Origin struct {
	Host string
	Port uint16
}

func (o Origin) Loopback() bool {
	if o.Host == "localhost" || o.Host == "localhost.localdomain" || strings.HasSuffix(o.Host, ".localhost") {
		return true
	}
	ip, err := netip.ParseAddr(o.Host)
	return err == nil && ip.Unmap().IsLoopback()
}

func defaultWebPort(scheme string) uint16 {
	if scheme == "https" {
		return 443
	}
	return 80
}

// ParseOrigin reads a selector's authority, including the selector-only "*".
func ParseOrigin(authority, scheme string) (Origin, error) {
	if authority == "*" {
		return Origin{Host: "*"}, nil
	}
	o, _, err := parseAuthority(authority, defaultWebPort(scheme))
	return o, err
}

func parseAuthority(authority string, defaultPort uint16) (o Origin, explicitPort bool, err error) {
	host, port := authority, ""
	if strings.HasPrefix(host, "[") {
		literal, rest, ok := strings.Cut(host[1:], "]")
		ip, parseErr := netip.ParseAddr(literal)
		if !ok || parseErr != nil || !ip.Is6() || ip.Zone() != "" || ip.Unmap().IsUnspecified() {
			return Origin{}, false, errURL
		}
		host = ip.String()
		if rest != "" {
			port, explicitPort = strings.CutPrefix(rest, ":")
			if !explicitPort {
				return Origin{}, false, errURL
			}
		}
	} else {
		host, port, explicitPort = strings.Cut(host, ":")
		// Validate before lowercasing so Unicode characters cannot become ASCII.
		if !validDNSName(host) {
			return Origin{}, false, errURL
		}
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		ip, ipErr := netip.ParseAddr(host)
		if ipErr == nil {
			if ip.IsUnspecified() {
				return Origin{}, false, errURL
			}
		} else if endsInNumber(host) {
			// Browsers interpret legacy decimal, octal and hex IPv4 forms
			// differently from net/url. This also covers abbreviated forms.
			return Origin{}, false, errURL
		}
	}
	p := defaultPort
	if explicitPort {
		n, parseErr := strconv.ParseUint(port, 10, 16)
		if parseErr != nil || n == 0 {
			return Origin{}, false, errURL
		}
		p = uint16(n)
	}
	return Origin{Host: host, Port: p}, explicitPort, nil
}

func validDNSName(host string) bool {
	host = strings.TrimSuffix(host, ".")
	if len(host) > 253 {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			c := label[i]
			if !isAlphaNum(c) && c != '-' {
				return false
			}
		}
	}
	return true
}

func endsInNumber(host string) bool {
	last := host[strings.LastIndexByte(host, '.')+1:]
	digits, hex := strings.CutPrefix(last, "0x")
	for i := range len(digits) {
		c := digits[i]
		if !(c >= '0' && c <= '9' || hex && c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func isAlphaNum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// Path returns a canonical escaped path for an exact web policy match.
func Path(path string) (string, error) {
	if path == "" {
		return "/", nil
	}
	if !strings.HasPrefix(path, "/") || strings.Contains(path, "//") {
		return "", errURL
	}
	var normalized strings.Builder
	for i := 0; i < len(path); i++ {
		c := path[i]
		if c == '%' {
			if i+2 >= len(path) {
				return "", errURL
			}
			n, err := strconv.ParseUint(path[i+1:i+3], 16, 8)
			if err != nil {
				return "", errURL
			}
			c = byte(n)
			if c < ' ' || c == 0x7f || strings.ContainsRune("/\\%", rune(c)) {
				return "", errURL
			}
			if isAlphaNum(c) || strings.ContainsRune("-._~", rune(c)) {
				normalized.WriteByte(c)
			} else {
				const hex = "0123456789ABCDEF"
				normalized.WriteByte('%')
				normalized.WriteByte(hex[c>>4])
				normalized.WriteByte(hex[c&15])
			}
			i += 2
			continue
		}
		if !isAlphaNum(c) && !strings.ContainsRune("/-._~!$&'()*+,;=:@", rune(c)) {
			return "", errURL
		}
		normalized.WriteByte(c)
	}
	out := normalized.String()
	decoded, _ := url.PathUnescape(out)
	if !utf8.ValidString(decoded) {
		return "", errURL
	}
	for segment := range strings.SplitSeq(out, "/") {
		if segment == "." || segment == ".." {
			return "", errURL
		}
	}
	return out, nil
}

// URL keeps the checked web origin and path for matching and the same
// components for delivery. The suffix holds the original query and fragment.
type URL struct {
	Scheme  string
	Origin  Origin
	path    string
	rawPath string
	suffix  string
	port    bool
}

func (u URL) Path() string {
	if u.path == "" {
		return "/"
	}
	return u.path
}

func (u URL) String() string {
	host := u.Origin.Host
	if u.port {
		host = net.JoinHostPort(host, strconv.Itoa(int(u.Origin.Port)))
	} else if strings.ContainsRune(host, ':') {
		host = "[" + host + "]"
	}
	return u.Scheme + "://" + host + u.path + u.suffix
}

func (u URL) Forwarded(addr netip.AddrPort) string {
	u.Origin, u.port = Origin{Host: addr.Addr().String(), Port: addr.Port()}, true
	u.path = u.rawPath
	return u.String()
}

// Parse accepts absolute HTTP(S) and file URLs. All errors omit the input.
func Parse(raw string) (URL, error) {
	for i := range len(raw) {
		if raw[i] <= ' ' || raw[i] >= 0x7f || raw[i] == '\\' {
			return URL{}, errURL
		}
	}
	if _, err := url.PathUnescape(raw); err != nil {
		return URL{}, errURL
	}
	scheme, rest, ok := strings.Cut(raw, ":")
	if !ok {
		return URL{}, errURL
	}
	u := URL{Scheme: strings.ToLower(scheme)}
	if u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "file" {
		return URL{}, ErrScheme
	}
	end := strings.IndexAny(rest, "?#")
	if end >= 0 {
		rest, u.suffix = rest[:end], rest[end:]
	}
	authority := ""
	if hierarchical, ok := strings.CutPrefix(rest, "//"); ok {
		end := strings.IndexByte(hierarchical, '/')
		if end < 0 {
			authority, rest = hierarchical, ""
		} else {
			authority, rest = hierarchical[:end], hierarchical[end:]
		}
	} else if u.Scheme != "file" {
		return URL{}, errURL
	}
	if u.Scheme == "file" {
		file, err := url.Parse(raw)
		if err != nil || file.Opaque != "" || !strings.HasPrefix(rest, "/") ||
			file.EscapedPath() != rest || strings.HasPrefix(file.Path, "//") || strings.ContainsRune(file.Path, 0) ||
			!utf8.ValidString(file.Path) {
			return URL{}, errURL
		}
		if authority != "" {
			u.Origin, u.port, err = parseAuthority(authority, 0)
			if err != nil || u.port {
				return URL{}, errURL
			}
		}
		u.path = file.EscapedPath()
		return u, nil
	}
	var err error
	u.Origin, u.port, err = parseAuthority(authority, defaultWebPort(u.Scheme))
	if err != nil {
		return URL{}, err
	}
	if rest != "" {
		u.rawPath = rest
		u.path, err = Path(rest)
	}
	return u, err
}
