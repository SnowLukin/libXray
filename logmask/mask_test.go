package logmask

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The fixture is copied from BlancVPN `docs/fixtures/log-mask-v1.json`, where
// the app-side mask runs it too. Cases run in order on one mask: servers of an
// earlier config stay visible in later lines. The app mask learns servers from
// any text it masks, so here every input is remembered first.
func TestSharedFixture(t *testing.T) {
	raw, err := os.ReadFile("testdata/log-mask-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Key        string   `json:"key"`
		APIOrigins []string `json:"apiOrigins"`
		Cases      []struct {
			Name   string `json:"name"`
			Input  string `json:"input"`
			Output string `json:"output"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	key, err := base64.StdEncoding.DecodeString(fixture.Key)
	if err != nil {
		t.Fatal(err)
	}
	mask := New(key)
	mask.SetAPIOrigins(fixture.APIOrigins)
	for _, testCase := range fixture.Cases {
		mask.RememberServers(testCase.Input)
		if got := mask.Apply(testCase.Input); got != testCase.Output {
			t.Errorf("%s:\n got: %q\nwant: %q", testCase.Name, got, testCase.Output)
		}
	}
}

func TestWithoutKeyAddressesBecomeBareLabels(t *testing.T) {
	got := New(nil).Apply("dial google.com:443 via 9.9.9.9, password: p")
	if want := "dial host:443 via ip, password: ***"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestSameAddressSameLabelAcrossMasks(t *testing.T) {
	line := "dial google.com:443 via 2001:0db8::0001"
	first, second := New([]byte{7}).Apply(line), New([]byte{7}).Apply(line)
	if first != second {
		t.Fatalf("labels differ: %q vs %q", first, second)
	}
	if !regexp.MustCompile(`^dial host-[0-9a-f]{8}:443 via ip-[0-9a-f]{8}$`).MatchString(first) {
		t.Fatalf("unexpected labels: %q", first)
	}
	if other := New([]byte{8}).Apply(line); other == first {
		t.Fatalf("another key gave the same labels: %q", other)
	}
}

func TestCanonicalIPv6(t *testing.T) {
	for raw, want := range map[string]string{
		"2001:0DB8:0000:0000:0000:0000:0000:0001": "2001:db8::1",
		"::ffff:192.0.2.1":                        "::ffff:c000:201",
		"fe80::":                                  "fe80::",
		"1.2.3.4":                                 "1.2.3.4",
	} {
		if got := CanonicalIP(raw); got != want {
			t.Errorf("CanonicalIP(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestDeviceAndTunnelAddressesStay(t *testing.T) {
	line := "listen 127.0.0.1:10808 tun 10.8.0.2 172.19.0.1 lan 192.168.1.20 " +
		"169.254.1.1 route 0.0.0.0/0 ::/0 dns [::1]:53 fe80::1 fd00::5"
	if got := New(nil).Apply(line); got != line {
		t.Fatalf("got %q", got)
	}
}

func TestTimeoutNeverLeaksRawText(t *testing.T) {
	saved := ipPattern.MatchTimeout
	ipPattern.MatchTimeout = time.Nanosecond
	defer func() { ipPattern.MatchTimeout = saved }()
	if got := New(nil).Apply(strings.Repeat("dial 9.9.9.9:443 ", 2000)); got != maskFailed {
		t.Fatalf("timeout returned %q", got[:min(len(got), 80)])
	}
}

func TestRootDotServerStaysVisible(t *testing.T) {
	mask := New(nil)
	mask.RememberServers(`{"outbounds":[{"settings":{"vnext":[{"address":"edge.museum."}]}}]}`)
	if got := mask.Apply("tcp:edge.museum.:443"); got != "tcp:edge.museum.:443" {
		t.Fatalf("own root-dot server masked: %q", got)
	}
}

func TestKeyChangeKeepsServers(t *testing.T) {
	mask := New(nil)
	mask.RememberServers(`{"outbounds":[{"settings":{"vnext":[{"address":"203.0.113.5"}]}}]}`)
	mask.SetKey([]byte{1})
	if got := mask.Apply("dial 203.0.113.5:443"); got != "dial 203.0.113.5:443" {
		t.Fatalf("server lost after key change: %q", got)
	}
}

func TestApplyDoesNotLearnServersFromLogLines(t *testing.T) {
	mask := New(nil)
	mask.Apply(`bad request {"outbounds":[{"settings":{"vnext":[{"address":"198.51.100.9"}]}}]}`)
	if got := mask.Apply("dial 198.51.100.9:443"); got != "dial ip:443" {
		t.Fatalf("a log line taught the mask a server: %q", got)
	}
}
