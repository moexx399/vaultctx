package login

import (
	"os"
	"strings"
)

// expandParam expands ${VAR} references in a login param value with the
// value of the environment variable VAR. "$$" produces a literal "$"; any
// other "$" (including a bare $VAR or an unterminated "${") is kept as is, so
// secrets that contain "$" are not mangled.
func expandParam(s string) string {
	if !strings.Contains(s, "$") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '$' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		switch s[i+1] {
		case '$':
			b.WriteByte('$')
			i++
		case '{':
			end := strings.IndexByte(s[i+2:], '}')
			if end <= 0 { // unterminated or empty "${}": keep literally
				b.WriteByte('$')
				continue
			}
			b.WriteString(os.Getenv(s[i+2 : i+2+end]))
			i += 2 + end
		default:
			b.WriteByte('$')
		}
	}
	return b.String()
}
