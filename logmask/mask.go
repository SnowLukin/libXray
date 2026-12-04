// Package logmask masks log text before it reaches the on-device history:
// connection keys, passwords, tokens and emails become `***`, foreign domains
// and IPs become labels, our API domains and VPN servers stay visible.
//
// The rules repeat the app-side mask of BlancVPN; both run the shared fixture
// in testdata/log-mask-v1.json and must produce the same output. Unlike the app
// mask, Apply does not learn servers from the text: a log line is not a trusted
// config, servers come from RememberServers with the started config.
package logmask

import "net/url"

// Mask is safe for concurrent use: Xray logs from many goroutines.
type Mask struct {
	addresses *addressMask
}

// New returns a mask with the device key. Without a key addresses become a
// bare `host` or `ip`.
func New(key []byte) *Mask {
	mask := &Mask{addresses: newAddressMask(nil)}
	mask.SetKey(key)

	return mask
}

// SetKey replaces the device key; remembered servers and API domains stay.
func (m *Mask) SetKey(key []byte) {
	if len(key) == 0 {
		key = nil
	}
	m.addresses.mu.Lock()
	m.addresses.key = key
	m.addresses.mu.Unlock()
}

// SetAPIOrigins replaces the API domains that stay visible with subdomains.
func (m *Mask) SetAPIOrigins(origins []string) {
	hosts := map[string]bool{}
	for _, origin := range origins {
		if parsed, err := url.Parse(origin); err == nil && parsed.Hostname() != "" {
			hosts[CanonicalIP(parsed.Hostname())] = true
		}
	}
	m.addresses.mu.Lock()
	m.addresses.apiHosts = hosts
	m.addresses.mu.Unlock()
}

// RememberServers keeps the servers of configs in text visible in this and
// every later line.
func (m *Mask) RememberServers(text string) {
	servers := ServerAddresses(text)
	if len(servers) == 0 {
		return
	}
	m.addresses.mu.Lock()
	for address := range servers {
		m.addresses.servers[CanonicalIP(address)] = true
	}
	m.addresses.mu.Unlock()
}

// Apply masks text.
func (m *Mask) Apply(text string) string {
	masked := MaskSecrets(text)
	if masked == maskFailed {
		return masked
	}

	return m.addresses.apply(masked)
}
