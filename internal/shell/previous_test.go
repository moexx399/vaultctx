package shell

import (
	"slices"
	"strings"
	"testing"
)

func TestPreviousNotManagedByWriteEnv(t *testing.T) {
	if slices.Contains(Vars, PreviousVar) {
		t.Fatalf("%s is in Vars, so 'vaultctx env' would clobber it", PreviousVar)
	}
	var b strings.Builder
	WriteEnv(&b, POSIX, nil)
	if strings.Contains(b.String(), PreviousVar) {
		t.Errorf("WriteEnv touches %s:\n%s", PreviousVar, b.String())
	}
}

func TestInitDropsInheritedPrevious(t *testing.T) {
	for sh, want := range map[string]string{"bash": "unset VAULTCTX_PREVIOUS\n", "fish": "set -e VAULTCTX_PREVIOUS\n"} {
		script, err := Init(sh)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(script, want) {
			t.Errorf("%s init does not contain %q:\n%s", sh, want, script)
		}
	}
}

func TestWriteVar(t *testing.T) {
	cases := []struct{ sh, v, want string }{
		{POSIX, "a", "export VAULTCTX_PREVIOUS='a';\n"},
		{POSIX, "", "unset VAULTCTX_PREVIOUS;\n"},
		{Fish, "a", "set -gx VAULTCTX_PREVIOUS 'a';\n"},
		{Fish, "", "set -e VAULTCTX_PREVIOUS;\n"},
	}
	for _, c := range cases {
		var b strings.Builder
		if err := WriteVar(&b, c.sh, PreviousVar, c.v); err != nil {
			t.Fatal(err)
		}
		if b.String() != c.want {
			t.Errorf("WriteVar(%s, %q) = %q, want %q", c.sh, c.v, b.String(), c.want)
		}
	}
}
