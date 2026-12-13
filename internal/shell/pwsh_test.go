package shell

import (
	"os/exec"
	"strings"
	"testing"
)

func TestNormalizePowerShell(t *testing.T) {
	for _, name := range []string{"pwsh", "powershell"} {
		if sh, err := Normalize(name); err != nil || sh != PowerShell {
			t.Errorf("Normalize(%q) = %q, %v", name, sh, err)
		}
	}
}

func TestPwshQuote(t *testing.T) {
	for in, want := range map[string]string{
		"":              `''`,
		"plain":         `'plain'`,
		"it's":          `'it''s'`,
		`$HOME "x" \n`:  `'$HOME "x" \n'`,
		"a\u2019b":      "'a\u2019\u2019b'",
		"\u2018q\u201b": "'\u2018\u2018q\u201b\u201b'",
	} {
		if got := pwshQuote(in); got != want {
			t.Errorf("pwshQuote(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWriteEnvPowerShell(t *testing.T) {
	var b strings.Builder
	if err := WriteEnv(&b, PowerShell, map[string]string{"VAULT_ADDR": "https://v", "VAULT_TOKEN": "it's"}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"$Env:VAULT_ADDR = 'https://v'\n",
		"$Env:VAULT_TOKEN = 'it''s'\n",
		"Remove-Item Env:VAULT_NAMESPACE -ErrorAction SilentlyContinue\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestWriteEnvRoundTripsThroughPowerShell(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed")
	}
	tricky := "it's a \"test\" $HOME `n \\n \u2019smart\u2018 $(exit 1)"
	var b strings.Builder
	if err := WriteEnv(&b, PowerShell, map[string]string{"VAULT_ADDR": tricky}); err != nil {
		t.Fatal(err)
	}
	script := "$Env:VAULT_TOKEN = 'stale'\n" + b.String() +
		"[Console]::Out.Write($Env:VAULT_ADDR + '|' + [string]::IsNullOrEmpty($Env:VAULT_TOKEN))"
	out, err := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-Command", script).Output()
	if err != nil {
		t.Fatalf("pwsh: %v", err)
	}
	if want := tricky + "|True"; string(out) != want {
		t.Errorf("got %q, want %q", out, want)
	}
}
