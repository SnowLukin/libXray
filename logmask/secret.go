package logmask

import (
	"strings"

	"github.com/dlclark/regexp2"
)

// SecretMask replaces connection keys, passwords, tokens and emails.
const SecretMask = "***"

// Reality and WireGuard keys, AmneziaWG keys, logins, passwords and tokens of
// the local SOCKS inbound, the tunnel and profile credentials.
var secretFields = []string{
	"secretKey", "privateKey", "publicKey", "preSharedKey", "shortId",
	"password", "pass", "username", "user", "login", "token",
}

const (
	word = `[A-Za-z0-9_]`
	uuid = `[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`
	// A value in escaped quotes (`\"x\"`, up to the line end for a cut record),
	// in quotes with escapes, or unquoted up to a comma, a bracket or the line
	// end. A nested map or list is not a value.
	anyValue = `(?:\\"(?:\\\\\\"|(?!\\").)*(?:\\"|(?=\n)|\z)|"(?:[^"\\\n]|\\.)*"|` +
		`'(?:[^'\\\n]|\\.)*'|(?![{\[\s])[^,}\]\n]+)`
)

var (
	secretField = fieldPattern(strings.Join(secretFields, "|"), anyValue)
	// Only a UUID `id` is a VLESS user; other ids (location, account) stay.
	uuidID = fieldPattern("id", `(?:\\?"`+uuid+`\\?"|'`+uuid+`'|`+uuid+`)(?!`+word+`|-)`)
	bearer = regexp2.MustCompile(`(Bearer\s+)[^\s,;}\]"'\\]+`, regexp2.IgnoreCase)
	email  = regexp2.MustCompile(
		`(?<![A-Za-z0-9_.+-])[A-Za-z0-9_.+-]+@[\p{L}\p{N}-]+(?:\.[\p{L}\p{N}-]+)+`,
		regexp2.None,
	)
)

func init() {
	for _, pattern := range []*regexp2.Regexp{secretField, uuidID, bearer, email, ipPattern, urlHost, hostPattern} {
		pattern.MatchTimeout = matchTimeout
	}
}

// A field name in quotes (escaped too) or bare, then `:` or `=`. Group 1 is
// everything before the value, group 3 is the value.
func fieldPattern(names, value string) *regexp2.Regexp {
	return regexp2.MustCompile(
		`((?<!`+word+`|-)(\\?["']|)(?:`+names+`)\2\s*[:=]\s*)(`+value+`)`,
		regexp2.IgnoreCase,
	)
}

// MaskSecrets replaces secret field values, bearer tokens and emails in text.
func MaskSecrets(text string) string {
	text = replace(secretField, text, maskedValue)
	text = replace(uuidID, text, maskedValue)
	text = replace(bearer, text, func(match regexp2.Match) string {
		return match.GroupByNumber(1).String() + SecretMask
	})

	return replace(email, text, func(regexp2.Match) string { return SecretMask })
}

// Quotes of the value stay: masked JSON stays JSON.
func maskedValue(match regexp2.Match) string {
	value := match.GroupByNumber(3).String()
	quote := ""
	switch {
	case strings.HasPrefix(value, `\"`):
		quote = `\"`
	case strings.HasPrefix(value, `"`), strings.HasPrefix(value, `'`):
		quote = value[:1]
	}

	return match.GroupByNumber(1).String() + quote + SecretMask + quote
}

func replace(pattern *regexp2.Regexp, text string, evaluator regexp2.MatchEvaluator) string {
	result, err := pattern.ReplaceFunc(text, evaluator, -1, -1)
	// A timeout on the first search is an error; after a match regexp2 returns
	// an empty result instead. Replacements are never empty, so both mean the
	// mask failed, and the raw text must not reach the history.
	if err != nil || (result == "" && text != "") {
		return maskFailed
	}

	return result
}
