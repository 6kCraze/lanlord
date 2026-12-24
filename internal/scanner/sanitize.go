package scanner

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const maxBanner = 256

// ansiSequence matches whole terminal escapes (CSI and OSC), so that removing
// the ESC byte does not leave litter such as "[31m" behind.
var ansiSequence = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?`)

// sanitize makes text from the network safe to print and store. A hostile
// device controls every byte of its banner, so only printable characters
// survive; IsPrint also rejects bidirectional overrides and zero-width
// characters. The result is at most max bytes and never splits a character.
func sanitize(s string, max int) string {
	s = ansiSequence.ReplaceAllString(s, "")
	var b strings.Builder
	space := false
	for i, w := 0, 0; i < len(s); i += w {
		var r rune
		r, w = utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError:
			continue
		case unicode.IsSpace(r):
			space = b.Len() > 0
			continue
		case !unicode.IsPrint(r):
			continue
		}
		need := utf8.RuneLen(r)
		if space {
			need++
		}
		if b.Len()+need > max {
			break
		}
		if space {
			b.WriteByte(' ')
			space = false
		}
		b.WriteRune(r)
	}
	return b.String()
}

// cleanHostname drops names containing anything outside the usual DNS set,
// since PTR records are controlled by whoever runs the DNS server.
func cleanHostname(s string) string {
	s = strings.TrimSuffix(s, ".")
	if len(s) > 253 {
		return ""
	}
	for _, c := range s {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '-' || c == '_' || c == '.'
		if !ok {
			return ""
		}
	}
	return s
}
