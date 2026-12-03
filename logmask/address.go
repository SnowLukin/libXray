package logmask

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"strings"
	"sync"

	"github.com/dlclark/regexp2"
)

const (
	maskFailed      = "<log masking failed>"
	maxCachedLabels = 4096
	// 32 bits: labels of thousands of distinct addresses practically never collide.
	labelBytes = 4
)

// Zones that look like names in code and files (`user.id`, `run.sh`) are left out.
var zones = []string{
	"com", "net", "org", "info", "biz", "xyz", "app", "dev", "io", "ai",
	"co", "me", "tv", "gg", "ly", "su", "ru", "рф", "xn--p1ai", "by", "kz",
	"ua", "uz", "ge", "az", "kg", "lv", "lt", "ee", "pl", "edu", "gov", "mil",
	"int", "in", "it", "cz", "sk", "de", "ch", "fr", "es", "pt", "nl", "be",
	"uk", "eu", "us", "ca", "jp", "cn", "hk", "tw", "kr", "sg", "vn", "th",
	"ir", "tr", "ae", "il", "br", "mx", "au", "cloud", "online", "site", "top",
	"tech", "store", "shop", "space", "live", "pro", "club", "link", "news",
	"blog", "fun", "local", "lan",
}

// File extensions from stack traces: `(main.dart:42)` and `src/main.dart:42`
// are not a host with a port.
var fileExtensions = map[string]bool{
	"dart": true, "kt": true, "kts": true, "java": true, "swift": true, "m": true,
	"mm": true, "h": true, "c": true, "cpp": true, "go": true, "js": true,
	"ts": true, "json": true, "yaml": true, "txt": true, "log": true,
	"xml": true, "plist": true,
}

// Domain context in Xray DNS lines (`got answer:`, `cache HIT:`, `querying DNS
// for:`), in resolve errors (`lookup x`) and in fields like `sni=`: any zone.
var dnsWords = []string{
	"answer", "hit", "optimistic", "optimiste", "lookup", "domain", "query",
	"querying", "querying dns for", "host", "sni", "server_?name",
}

const (
	label = `[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,61}[\p{L}\p{N}])?`
	name  = `(?:` + label + `\.)+` + label
	hexIP = `[0-9a-f]{1,4}`
	octet = `(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])`
	ipv4  = octet + `(?:\.` + octet + `){3}(?![A-Za-z0-9_]|\.[0-9])`
)

var (
	ipPattern = regexp2.MustCompile(strings.Join([]string{
		// IPv6 ending with IPv4, all eight groups or shortened with "::",
		// including at the end of the address.
		`(?<![A-Za-z0-9_:.])(?:[0-9a-f]{0,4}:){2,6}` + ipv4,
		`(?<![A-Za-z0-9_:.])(?:` + hexIP + `:){7}` + hexIP + `(?![A-Za-z0-9_:])`,
		`(?<![A-Za-z0-9_:.])(?:` + hexIP + `:){0,6}` + hexIP + `::(?![A-Za-z0-9_:])`,
		`(?<![A-Za-z0-9_:.])(?:` + hexIP + `:){0,6}[0-9a-f]{0,4}::(?:` + hexIP + `:){0,6}` +
			hexIP + `(?![A-Za-z0-9_:])`,
		`(?<![A-Za-z0-9_.])` + ipv4,
	}, "|"), regexp2.IgnoreCase)
	urlHost     = regexp2.MustCompile(`(?<=://)`+name, regexp2.None)
	dnsContext  = `(?<=(?<![A-Za-z0-9_])(?:` + strings.Join(dnsWords, "|") + `)[:=]?\s{1,3})`
	hostPattern = regexp2.MustCompile(strings.Join([]string{
		`(?<![A-Za-z0-9_.-])` + name + `(?=:[0-9]{1,5}(?![0-9]))`,
		dnsContext + `(?:` + label + `\.)+\p{L}[\p{L}\p{N}-]*`,
		`(?<![A-Za-z0-9_.-])(?:` + label + `\.)+(?:` + strings.Join(zones, "|") +
			`)(?![A-Za-z0-9_-]|\.[\p{L}\p{N}])`,
	}, "|"), regexp2.IgnoreCase)
)

// addressMask replaces site and server addresses with labels like
// `host-3f9a1c2b`, `ip-07b2e4d0`: the start of the HMAC of the address with the
// device key. One address gets one label in every writer and across launches.
// Without a key an address becomes a bare `host` or `ip`. The port stays.
type addressMask struct {
	key []byte

	mu       sync.Mutex
	apiHosts map[string]bool
	servers  map[string]bool
	labels   map[string]string
}

func newAddressMask(key []byte) *addressMask {
	return &addressMask{
		key:      key,
		apiHosts: map[string]bool{},
		servers:  map[string]bool{},
		labels:   map[string]string{},
	}
}

func (m *addressMask) apply(text string) string {
	text = replace(ipPattern, text, func(match regexp2.Match) string {
		return m.ipLabel(match.String())
	})
	text = replace(urlHost, text, func(match regexp2.Match) string {
		return m.hostLabel(match.String())
	})
	runes := []rune(text)

	return replace(hostPattern, text, func(match regexp2.Match) string {
		address := match.String()
		parts := strings.Split(address, ".")
		isFileName := len(parts) == 2 &&
			fileExtensions[strings.ToLower(parts[1])] &&
			match.Index > 0 &&
			strings.ContainsRune("/(", runes[match.Index-1])
		if isFileName {
			return address
		}

		return m.hostLabel(address)
	})
}

func (m *addressMask) ipLabel(raw string) string {
	address := CanonicalIP(raw)
	m.mu.Lock()
	isOwn := m.servers[address] || m.apiHosts[address]
	m.mu.Unlock()
	if isOwn || isLocal(raw) {
		return raw
	}

	return m.labelFor("ip", address)
}

func (m *addressMask) hostLabel(raw string) string {
	// A visible IP also passes the host-with-port rule: it is already decided
	// by the IP rules.
	if net.ParseIP(raw) != nil {
		return raw
	}
	host := strings.ToLower(raw)
	m.mu.Lock()
	isOwn := m.servers[host] || m.apiHosts[host]
	for api := range m.apiHosts {
		if isOwn {
			break
		}
		isOwn = strings.HasSuffix(host, "."+api)
	}
	m.mu.Unlock()
	if isOwn {
		return raw
	}

	return m.labelFor("host", host)
}

func (m *addressMask) labelFor(kind, address string) string {
	if m.key == nil {
		return kind
	}
	cacheKey := kind + ":" + address
	m.mu.Lock()
	defer m.mu.Unlock()
	if cached, ok := m.labels[cacheKey]; ok {
		return cached
	}
	if len(m.labels) >= maxCachedLabels {
		m.labels = map[string]string{}
	}
	mac := hmac.New(sha256.New, m.key)
	mac.Write([]byte(address))
	result := kind + "-" + hex.EncodeToString(mac.Sum(nil)[:labelBytes])
	m.labels[cacheKey] = result

	return result
}

// CanonicalIP writes an IP the same way for labels and server lookup: IPv6 in
// the RFC 5952 short form, lower case. Anything else is only lowercased.
func CanonicalIP(raw string) string {
	ip := net.ParseIP(raw)
	if ip == nil || !strings.Contains(raw, ":") {
		return strings.ToLower(raw)
	}
	bytes := ip.To16()
	groups := make([]uint16, 8)
	for i := range groups {
		groups[i] = uint16(bytes[2*i])<<8 | uint16(bytes[2*i+1])
	}
	// The longest run of at least two zero groups is shortened to "::".
	bestStart, bestLength := -1, 1
	for start := range groups {
		length := 0
		for start+length < len(groups) && groups[start+length] == 0 {
			length++
		}
		if length > bestLength {
			bestStart, bestLength = start, length
		}
	}
	join := func(part []uint16) string {
		items := make([]string, len(part))
		for i, group := range part {
			items[i] = strconv16(group)
		}
		return strings.Join(items, ":")
	}
	if bestStart < 0 {
		return join(groups)
	}

	return join(groups[:bestStart]) + "::" + join(groups[bestStart+bestLength:])
}

func strconv16(group uint16) string {
	const digits = "0123456789abcdef"
	if group == 0 {
		return "0"
	}
	var buffer [4]byte
	i := len(buffer)
	for group > 0 {
		i--
		buffer[i] = digits[group&0xf]
		group >>= 4
	}

	return string(buffer[i:])
}

// isLocal keeps device and tunnel addresses visible: loopback, `0.0.0.0` and
// `::`, private and link-local ranges, as `net.IP` defines them.
func isLocal(raw string) bool {
	ip := net.ParseIP(raw)
	if ip == nil {
		return false
	}

	return ip.IsLoopback() || ip.IsUnspecified() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
}
