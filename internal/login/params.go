package login

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// resolveParam returns the value to send for a login param. A value starting
// with "@" is read from the file at the rest of the value, after ${VAR}
// expansion and "~" expansion of the path, with trailing newlines trimmed;
// the file contents are used as is. "@@" escapes a literal leading "@".
// Other values undergo ${VAR} expansion (see expandParam).
func resolveParam(v string) (string, error) {
	switch {
	case strings.HasPrefix(v, "@@"):
		return expandParam(v[1:]), nil
	case strings.HasPrefix(v, "@"):
		path, err := expandHome(expandParam(v[1:]))
		if err != nil {
			return "", err
		}
		if path == "" {
			return "", fmt.Errorf("empty file path after @")
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		return strings.TrimRight(string(b), "\r\n"), nil
	default:
		return expandParam(v), nil
	}
}

// expandHome replaces a leading "~" or "~/" in path with the user's home
// directory.
func expandHome(path string) (string, error) {
	if path != "~" && !strings.HasPrefix(path, "~/") && !strings.HasPrefix(path, "~"+string(filepath.Separator)) {
		return path, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, path[1:]), nil
}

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
