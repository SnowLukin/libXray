package logmask

import (
	"encoding/json"
	"net"
	"regexp"
	"strings"
)

var (
	iniEndpoint = regexp.MustCompile(`(?im)^\s*Endpoint\s*=\s*(\S+)`)
	// The backend may send a formatted config with a line break after the brace.
	objectStart = regexp.MustCompile(`\{\s*"`)
)

// Xray unwraps a domain alias in `dns.hosts` this many times.
const maxHostsDepth = 5

// Outbounds without a server: their `address` is a DNS server or a redirect.
var serverlessProtocols = map[string]bool{"dns": true, "freedom": true, "blackhole": true}

// ServerAddresses returns our VPN server addresses from configs embedded in a
// log line: `address` and `endpoint` in Xray outbounds with their IPs from
// `dns.hosts`, `Endpoint` of an AmneziaWG config. SNI is not included: it is
// a foreign domain used to disguise traffic. Hosts and IPs are lowercased.
func ServerAddresses(text string) map[string]bool {
	addresses := map[string]bool{}
	if strings.Contains(text, `"outbounds"`) {
		for _, object := range jsonObjects(text) {
			for address := range xrayAddresses(object) {
				addresses[address] = true
			}
		}
	}
	if strings.Contains(strings.ToLower(text), "[peer]") {
		for _, match := range iniEndpoint.FindAllStringSubmatch(text, -1) {
			addresses[withoutPort(match[1])] = true
		}
	}

	return addresses
}

// Pre-resolve before start keeps the domain in the outbound and puts its IP
// into `dns.hosts`: Xray log lines then connect to that IP.
func xrayAddresses(object any) map[string]bool {
	addresses := map[string]bool{}
	config, _ := object.(map[string]any)
	outbounds, _ := config["outbounds"].([]any)
	for _, outbound := range outbounds {
		if item, ok := outbound.(map[string]any); ok {
			if protocol, _ := item["protocol"].(string); serverlessProtocols[protocol] {
				continue
			}
		}
		collect(outbound, addresses)
	}
	dns, _ := config["dns"].(map[string]any)
	hosts := map[string]any{}
	if raw, ok := dns["hosts"].(map[string]any); ok {
		for host, value := range raw {
			// Keys compare like outbound hosts: lowercase, without a root dot.
			hosts[strings.TrimSuffix(strings.ToLower(host), ".")] = value
		}
	}
	// A snapshot: resolving adds aliases to the same set.
	outboundHosts := make([]string, 0, len(addresses))
	for address := range addresses {
		outboundHosts = append(outboundHosts, address)
	}
	for _, address := range outboundHosts {
		resolveHosts(address, hosts, maxHostsDepth, addresses)
	}
	delete(addresses, "")

	return addresses
}

// resolveHosts adds what Xray connects to for domain by `dns.hosts`: a single
// domain or the first domain of a list is an alias Xray unwraps further, a
// list without domains gives all its IPs. `#N` is a DNS error code.
func resolveHosts(domain string, hosts map[string]any, depth int, addresses map[string]bool) {
	var targets []string
	switch value := hosts[domain].(type) {
	case string:
		targets = []string{value}
	case []any:
		for _, item := range value {
			if address, ok := item.(string); ok {
				targets = append(targets, address)
			}
		}
	}
	for _, target := range targets {
		if net.ParseIP(target) == nil {
			if strings.HasPrefix(target, "#") {
				return
			}
			alias := strings.ToLower(target)
			addresses[alias] = true
			if depth > 0 {
				resolveHosts(alias, hosts, depth-1, addresses)
			}
			return
		}
	}
	for _, target := range targets {
		addresses[strings.ToLower(target)] = true
	}
}

// jsonObjects returns top-level JSON objects inside text: from `{` to the
// matching brace, strings respected. An unparsed piece is skipped.
func jsonObjects(text string) []any {
	var objects []any
	start := 0
	for {
		location := objectStart.FindStringIndex(text[start:])
		if location == nil {
			return objects
		}
		begin := start + location[0]
		start = begin + 1
		end := closingBrace(text, begin)
		if end < 0 {
			continue
		}
		var object any
		if json.Unmarshal([]byte(text[begin:end+1]), &object) == nil {
			objects = append(objects, object)
			start = end + 1
		}
	}
}

func closingBrace(text string, start int) int {
	depth := 0
	inString, escaped := false, false
	for i := start; i < len(text); i++ {
		char := text[i]
		switch {
		case escaped:
			escaped = false
		case inString:
			if char == '\\' {
				escaped = true
			} else if char == '"' {
				inString = false
			}
		case char == '"':
			inString = true
		case char == '{':
			depth++
		case char == '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}

	return -1
}

func collect(value any, addresses map[string]bool) {
	switch value := value.(type) {
	case map[string]any:
		for key, item := range value {
			if text, ok := item.(string); ok && (key == "address" || key == "endpoint") {
				addresses[withoutPort(text)] = true
			} else {
				collect(item, addresses)
			}
		}
	case []any:
		for _, item := range value {
			collect(item, addresses)
		}
	}
}

// withoutPort strips the port of `host:443` and `[2001:db8::1]:443` and the
// root dot of a host. A bare IPv6 has no port and stays as is.
func withoutPort(endpoint string) string {
	address := strings.ToLower(endpoint)
	if strings.HasPrefix(address, "[") {
		if end := strings.Index(address, "]"); end > 0 {
			return address[1:end]
		}
		return address
	}
	colon := strings.Index(address, ":")
	if colon > 0 && colon == strings.LastIndex(address, ":") {
		address = address[:colon]
	}

	// Xray logs a root-dot host as `edge.example.net.:443`, the mask compares
	// the host without the dot.
	return strings.TrimSuffix(address, ".")
}
