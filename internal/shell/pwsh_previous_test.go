package shell

import (
	"strings"
	"testing"
)

func TestPwshPrevious(t *testing.T) {
	for _, c := range []struct{ v, want string }{
		{"a", "$Env:VAULTCTX_PREVIOUS = 'a'\n"},
		{"", "Remove-Item Env:VAULTCTX_PREVIOUS -ErrorAction SilentlyContinue\n"},
	} {
		var b strings.Builder
		if err := WriteVar(&b, PowerShell, PreviousVar, c.v); err != nil {
			t.Fatal(err)
		}
		if b.String() != c.want {
			t.Errorf("WriteVar(pwsh, %q) = %q, want %q", c.v, b.String(), c.want)
		}
	}
	script, err := Init("pwsh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(script, "Remove-Item Env:VAULTCTX_PREVIOUS -ErrorAction SilentlyContinue\n") {
		t.Errorf("pwsh init does not drop an inherited VAULTCTX_PREVIOUS:\n%s", script)
	}
}
