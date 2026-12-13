// Package shell renders environment exports and shell integration scripts.
package shell

import (
	"fmt"
	"io"
	"strings"
)

// Vars lists every variable vaultctx manages, in output order. Variables a
// context does not set are unset so nothing leaks between contexts.
var Vars = []string{
	"VAULTCTX_CONTEXT",
	"VAULT_ADDR",
	"VAULT_TOKEN",
	"VAULT_NAMESPACE",
	"VAULT_CACERT",
	"VAULT_CAPATH",
	"VAULT_CLIENT_CERT",
	"VAULT_CLIENT_KEY",
	"VAULT_SKIP_VERIFY",
	"VAULT_TLS_SERVER_NAME",
}

// PreviousVar holds the context this shell was in before its last switch,
// for 'vaultctx -'. It is not in Vars: 'vaultctx env' and other updates of
// the context variables leave it alone, and only switching, renaming or
// deleting contexts changes it (see WriteVar).
const PreviousVar = "VAULTCTX_PREVIOUS"

// Supported shells for env output and shell-init.
const (
	POSIX      = "sh"
	Fish       = "fish"
	PowerShell = "pwsh"
)

// WriteEnv writes statements that set vars (and unset the rest of Vars) in
// the given shell syntax.
func WriteEnv(w io.Writer, sh string, vars map[string]string) error {
	for _, k := range Vars {
		if err := WriteVar(w, sh, k, vars[k]); err != nil {
			return err
		}
	}
	return nil
}

// WriteVar writes a statement that sets k to v, or unsets k if v is empty.
func WriteVar(w io.Writer, sh, k, v string) error {
	var err error
	switch {
	case sh == Fish && v != "":
		_, err = fmt.Fprintf(w, "set -gx %s %s;\n", k, fishQuote(v))
	case sh == Fish:
		_, err = fmt.Fprintf(w, "set -e %s;\n", k)
	case sh == PowerShell && v != "":
		_, err = fmt.Fprintf(w, "$Env:%s = %s\n", k, pwshQuote(v))
	case sh == PowerShell:
		_, err = fmt.Fprintf(w, "Remove-Item Env:%s -ErrorAction SilentlyContinue\n", k)
	case v != "":
		_, err = fmt.Fprintf(w, "export %s=%s;\n", k, posixQuote(v))
	default:
		_, err = fmt.Fprintf(w, "unset %s;\n", k)
	}
	return err
}

func posixQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func fishQuote(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}

// pwshQuote single-quotes s for PowerShell, where the only escape is
// doubling the quote. PowerShell also treats the typographic single quotes
// as quote characters, so those are doubled too.
func pwshQuote(s string) string {
	return "'" + strings.NewReplacer("'", "''", "\u2018", "\u2018\u2018", "\u2019", "\u2019\u2019",
		"\u201a", "\u201a\u201a", "\u201b", "\u201b\u201b").Replace(s) + "'"
}

// Normalize maps a shell name to the env syntax it uses.
func Normalize(name string) (string, error) {
	switch name {
	case "", "sh", "bash", "zsh":
		return POSIX, nil
	case "fish":
		return Fish, nil
	case "pwsh", "powershell":
		return PowerShell, nil
	}
	return "", fmt.Errorf("unsupported shell %q (supported: bash, zsh, fish, pwsh)", name)
}

// Init returns the shell-init script for a shell. It wraps the binary in a
// function so commands that change the active context also update the
// calling shell's environment, then loads the current context's environment.
// A new shell starts in the last context switched to, so it also drops any
// inherited $VAULTCTX_PREVIOUS and 'vaultctx -' falls back to state.yaml.
func Init(name string) (string, error) {
	sh, err := Normalize(name)
	if err != nil {
		return "", err
	}
	switch sh {
	case Fish:
		return fishInit, nil
	case PowerShell:
		return pwshInit, nil
	}
	return posixInit, nil
}

const posixInit = `vaultctx() {
  local __vaultctx_env __vaultctx_rc
  __vaultctx_env="$(mktemp "${TMPDIR:-/tmp}/vaultctx.XXXXXX")" || return
  VAULTCTX_ENV_FILE="$__vaultctx_env" VAULTCTX_SHELL=sh command vaultctx "$@"
  __vaultctx_rc=$?
  if [ -s "$__vaultctx_env" ]; then . "$__vaultctx_env"; fi
  rm -f "$__vaultctx_env"
  return $__vaultctx_rc
}
unset VAULTCTX_PREVIOUS
eval "$(command vaultctx env)"
`

const fishInit = `function vaultctx
  set -l __vaultctx_env (mktemp)
  or return
  env VAULTCTX_ENV_FILE=$__vaultctx_env VAULTCTX_SHELL=fish vaultctx $argv
  set -l __vaultctx_rc $status
  test -s $__vaultctx_env; and source $__vaultctx_env
  rm -f $__vaultctx_env
  return $__vaultctx_rc
end
set -e VAULTCTX_PREVIOUS
command vaultctx env --shell fish | source
`

// pwshInit resolves the vaultctx executable itself because the function
// shadows it. The env file is evaluated with Invoke-Expression rather than
// dot-sourced, which would need a .ps1 name and be subject to the execution
// policy.
const pwshInit = `function vaultctx {
  $__vaultctxExe = (Get-Command vaultctx -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
  $__vaultctxEnv = (New-TemporaryFile).FullName
  $Env:VAULTCTX_ENV_FILE = $__vaultctxEnv
  $Env:VAULTCTX_SHELL = 'pwsh'
  try {
    & $__vaultctxExe @args
    $__vaultctxRc = $LASTEXITCODE
  } finally {
    Remove-Item Env:VAULTCTX_ENV_FILE, Env:VAULTCTX_SHELL -ErrorAction SilentlyContinue
  }
  $__vaultctxScript = Get-Content -Raw -LiteralPath $__vaultctxEnv -ErrorAction SilentlyContinue
  Remove-Item -LiteralPath $__vaultctxEnv -Force -ErrorAction SilentlyContinue
  if ($__vaultctxScript) { Invoke-Expression $__vaultctxScript }
  $global:LASTEXITCODE = $__vaultctxRc
}
Remove-Item Env:VAULTCTX_PREVIOUS -ErrorAction SilentlyContinue
& (Get-Command vaultctx -CommandType Application | Select-Object -First 1).Source env --shell pwsh | Out-String | Invoke-Expression
`
