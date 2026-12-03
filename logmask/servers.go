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
	hosts, _ := dns["hosts"].(map[string]any)
	for host, value := range hosts {
		if !addresses[strings.ToLower(host)] {
			continue
		}
		switch value := value.(type) {
		case string:
			addresses[strings.ToLower(value)] = true
		case []any:
			// Xray takes a single item as is, an alias included; from several
			// items it takes only the IPs.
			for _, item := range value {
				address, _ := item.(string)
				if len(value) == 1 || net.ParseIP(address) != nil {
					addresses[strings.ToLower(address)] = true
				}
			}
		}
	}
	delete(addresses, "")

	return addresses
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

// withoutPort strips the port of `host:443` and `[2001:db8::1]:443`. A bare
// IPv6 has no port and stays as is.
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
		return address[:colon]
	}

	return address
}
