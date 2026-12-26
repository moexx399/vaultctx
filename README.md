<p align="center">
  <img src="docs/logo.svg" width="128" height="128" alt="vaultctx logo: a vault door between two switching arrows">
</p>

<h1 align="center">vaultctx</h1>

<p align="center">
  <strong>Fast context switching for HashiCorp Vault, like <a href="https://github.com/ahmetb/kubectx">kubectx</a> for Kubernetes.</strong>
</p>

<p align="center">
  <a href="https://github.com/moexx399/vaultctx/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/moexx399/vaultctx/ci.yml?branch=main&label=ci" alt="CI status"></a>
  <a href="https://github.com/moexx399/vaultctx/releases/latest"><img src="https://img.shields.io/github/v/release/moexx399/vaultctx?sort=semver" alt="Latest release"></a>
  <a href="go.mod"><img src="https://img.shields.io/github/go-mod/go-version/moexx399/vaultctx" alt="Go version"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/moexx399/vaultctx" alt="License: Apache-2.0"></a>
</p>

`vaultctx` switches between HashiCorp Vault servers the way
[kubectx](https://github.com/ahmetb/kubectx) switches Kubernetes clusters.
Each context remembers its address, namespace, TLS settings and auth method;
`vaultctx` logs in for you and caches the token per context, so switching back
and forth does not require logging in again until a token expires.

```console
$ vaultctx
dev
prod
$ vaultctx prod
Logging in to "prod" (https://vault.example.com) with oidc...
Complete the login in your browser.
Switched to context "prod".
$ vault kv get secret/app        # uses prod's address and token
$ vaultctx -                     # back to dev, cached token reused
Switched to context "dev".
```

## Features

- **One command to switch** address, namespace, TLS settings and token, for the
  `vault` CLI, Terraform, SDKs and anything else that reads `VAULT_*`.
- **Logs in for you:** token, userpass, LDAP, Okta, RADIUS, OIDC (including
  headless over SSH), Azure managed identity, AWS IAM, and any other method
  through `auth/<mount>/login` (AppRole, JWT, Kubernetes, ...).
- **Per-context token cache.** Tokens are checked against Vault and renewed
  before they expire. They're stored in files (0600) or in the OS keychain.
- **Per-shell contexts:** each terminal keeps its own current and previous
  context, and `vaultctx -` flips back.
- **No leaks between contexts:** every `VAULT_*` variable a context doesn't set
  is unset.
- **`vaultctx exec`** runs one command in another context without switching.
- **Scriptable:** `vaultctx status --json`, `vaultctx -c` for prompts and tmux.
- **fzf picker**, `vaultctx edit` with validation, and safe concurrent use
  (file locking).
- **Shells:** bash, zsh, fish and PowerShell, on Linux, macOS and Windows
  (amd64 and arm64).

## Contents

- [Install](#install)
- [Quick start](#quick-start)
- [Shell integration](#shell-integration)
- [Usage](#usage)
- [Configuration](#configuration)
  - [Auth methods](#auth-methods)
  - [OIDC over SSH or in containers](#oidc-over-ssh-or-in-containers)
  - [Token cache](#token-cache)
- [How it works](#how-it-works)
- [Related](#related)
- [Contributing](#contributing)

## Install

```bash
brew tap moexx399/tap
brew trust --cask moexx399/tap/vaultctx   # Homebrew 6+ requires trusting non-official taps
brew install --cask vaultctx
```

On Windows, with [Scoop](https://scoop.sh):

```powershell
scoop bucket add moexx399 https://github.com/moexx399/scoop-bucket
scoop install moexx399/vaultctx
```

Then add the PowerShell integration (see below) to your `$PROFILE`.

Or with Go: `go install github.com/moexx399/vaultctx@latest`, or download a
binary from the [releases page](https://github.com/moexx399/vaultctx/releases).

Release archives and `checksums.txt` carry GitHub build provenance
attestations. To check that a download was built by this repository's release
workflow:

```bash
gh attestation verify vaultctx_<version>_<os>_<arch>.tar.gz -R moexx399/vaultctx
```

## Quick start

```bash
# 1. Hook vaultctx into your shell (see below for fish and PowerShell)
echo 'eval "$(vaultctx shell-init zsh)"' >> ~/.zshrc && exec zsh

# 2. Add a context or two
vaultctx add dev  --address http://127.0.0.1:8200
vaultctx add prod --address https://vault.example.com --method oidc --role engineer

# 3. Switch; vaultctx logs in the first time and reuses the token after that
vaultctx dev        # prompts for a token (the default auth method)
vaultctx prod       # opens the browser for OIDC
vault token lookup  # runs against prod
vaultctx -          # back to dev, no login needed
```

## Shell integration

Vault clients (the `vault` CLI, Terraform, SDKs) read `VAULT_ADDR`,
`VAULT_TOKEN`, `VAULT_NAMESPACE` and friends from the environment, which a
program cannot change in its parent shell. Add this to your shell rc file so
`vaultctx` updates the environment of the shell you run it in:

```bash
eval "$(vaultctx shell-init zsh)"      # ~/.zshrc
eval "$(vaultctx shell-init bash)"     # ~/.bashrc
vaultctx shell-init fish | source      # ~/.config/fish/config.fish
```

PowerShell, in your `$PROFILE`:

```powershell
Invoke-Expression (& vaultctx shell-init pwsh | Out-String)
```

and apply a context manually with
`vaultctx env --shell pwsh | Out-String | Invoke-Expression`.

Without it, apply a context manually with `eval "$(vaultctx env)"`.

The exported variables are `VAULTCTX_CONTEXT`, `VAULT_ADDR`, `VAULT_TOKEN`,
`VAULT_NAMESPACE`, `VAULT_CACERT`, `VAULT_CAPATH`, `VAULT_CLIENT_CERT`,
`VAULT_CLIENT_KEY`, `VAULT_SKIP_VERIFY` and `VAULT_TLS_SERVER_NAME`; any the
context does not set are unset, so nothing leaks from one context to the next.

Each shell keeps its own active context (`$VAULTCTX_CONTEXT`, handy in your
prompt) and its own previous context for `vaultctx -` (`$VAULTCTX_PREVIOUS`).
New shells start in the context you most recently switched to, and their
`vaultctx -` goes to the context last switched away from in any shell.

### tmux popup

A popup cannot change the environment of the shell in your pane, so let it
pick a context with [fzf](https://github.com/junegunn/fzf) and type the
switch into the active pane, where the shell integration applies it (and any
login prompt appears). Add to `~/.tmux.conf`:

```tmux
# prefix + V: pick a Vault context and switch the current pane to it
bind-key V display-popup -E -w 40% -h 40% \
  'ctx=$(vaultctx | fzf --prompt "vault> ") && tmux send-keys "vaultctx $ctx" Enter'
```

This types into the pane, so use it at a shell prompt. To show the last
context switched to in the status bar (tmux's environment may hold a stale
`$VAULTCTX_CONTEXT`, hence the `env -u`):

```tmux
set -g status-right '#(env -u VAULTCTX_CONTEXT vaultctx -c 2>/dev/null)'
```

## Usage

```text
vaultctx                    list contexts (interactive picker if fzf is installed)
vaultctx NAME               switch to NAME, logging in if it has no valid token
vaultctx -                  switch to the previous context
vaultctx -c, --current      print the current context
vaultctx -d NAME...         delete contexts ('.' for the current one)
vaultctx NEW=OLD            rename OLD to NEW ('.' for the current one)
vaultctx add NAME --address URL [--method M] [flags]
vaultctx edit               edit config.yaml in $VISUAL/$EDITOR, with validation
vaultctx login [NAME] [--no-browser]
                            log in again and cache the new token
vaultctx logout [NAME]      revoke and forget the cached token
vaultctx status [NAME] [--json]
                            show a context and its token
vaultctx env [NAME] [--shell bash|zsh|fish|pwsh]
vaultctx exec NAME -- CMD [ARGS...]
vaultctx shell-init SHELL   (bash, zsh, fish, pwsh)
vaultctx version
```

`vaultctx exec` runs one command against another context without switching:

```console
$ vaultctx exec prod -- vault kv get secret/app
```

It logs in to `prod` if it has no valid token, runs the command with
`prod`'s `VAULT_*` environment (replacing the current shell's, and dropping
overrides such as `VAULT_AGENT_ADDR` and `VAULT_CAPATH`), leaves the
current and previous contexts unchanged, and exits with the command's exit
status.

Set `VAULTCTX_IGNORE_FZF=1` to disable the fzf picker.

`vaultctx -d` checks every name before deleting anything, so a typo leaves
all contexts and cached tokens in place.

`vaultctx status --json` prints the same information as a JSON object for
prompts, dashboards and scripts:

```json
{
  "context": "prod",
  "address": "https://vault.example.com",
  "namespace": "admin/team-a",
  "auth": { "method": "oidc", "mount": "oidc", "role": "engineer" },
  "token": {
    "state": "valid",
    "expires_at": "2026-01-02T15:04:05Z",
    "ttl_seconds": 2700,
    "display_name": "oidc-jdoe",
    "policies": ["default", "engineer"],
    "error": null
  }
}
```

`token.state` is `none` (no cached token, or it expired), `valid` (Vault
accepted it), or `unverified` (cached, but the lookup failed: `error` says
why, and `expires_at`/`ttl_seconds` come from the cache). `expires_at` is
`null` for tokens that never expire (`ttl_seconds` is then `0`); both are
`null` when there is no token. Like the text output, the command exits 0
whatever the token state, so check `.token.state`, e.g.
`vaultctx status --json | jq -e '.token.state == "valid"'`.

## Configuration

Contexts live in `~/.config/vaultctx/config.yaml` (or
`$XDG_CONFIG_HOME/vaultctx`, or `$VAULTCTX_HOME`). Add them with
`vaultctx add` (the name may come before or after the flags, e.g.
`vaultctx add --address https://vault.example.com prod`), or run
`vaultctx edit`: it opens a copy of the file
(or a commented template if there's no file yet) in `$VISUAL`, `$EDITOR`, or
`vi` (`notepad` on Windows), and replaces `config.yaml` only if the result
parses and validates. If it doesn't, you see the error and are asked whether
to edit again (in a terminal); otherwise the command fails and the file
stays as it was. Comments and formatting are kept. You can also edit the
file directly. A leading `~` in `ca_cert`, `client_cert`, `client_key` and
`ca_path` (or the matching flags) means your home directory:

```yaml
contexts:
  - name: prod
    address: https://vault.example.com
    namespace: admin/team-a          # Vault Enterprise / HCP
    ca_cert: /etc/ssl/vault-ca.pem   # also: ca_path, client_cert, client_key,
                                     # tls_server_name, skip_verify
    auth:
      method: oidc
      role: engineer
      # mount: oidc                  # defaults to the method name
      # callback_port: 8250          # must match the role's allowed_redirect_uris
      # skip_browser: true           # print the login URL instead of opening it
      # listen_address: localhost    # address the callback listener binds to
      # callback_host: localhost     # host in the redirect_uri
  - name: corp
    address: https://vault.corp.example.com
    auth:
      method: ldap
      username: jdoe                 # defaults to your OS user; password is prompted
  - name: azure-vm
    address: https://vault.example.com
    auth:
      method: azure
      role: app
  - name: aws
    address: https://vault.example.com
    auth:
      method: aws
      role: app
      # region: eu-west-1            # STS signing region, default us-east-1
      # params:
      #   header_value: vault.example.com   # if the mount sets iam_server_id_header_value
  - name: ci
    address: https://vault.example.com
    auth:
      method: approle
      params:
        role_id: 0d6f...
        secret_id: ${APPROLE_SECRET_ID}   # ${VAR} is expanded at login
```

#### Environment variables in `params`

At login, `${VAR}` in a `params` value is replaced with the value of the
environment variable `VAR` (empty if unset). Only the braced form is
expanded: a bare `$VAR` or any other `$` is kept literally, so secrets
containing `$` are sent unchanged. Write `$$` for a literal `$` where it
would otherwise start an expansion, e.g. `$${HOME}` sends `${HOME}`.

#### Reading `params` from files

A `params` value starting with `@` is read from the file at that path, for
example a Kubernetes service-account token:

```yaml
  - name: k8s
    address: https://vault.example.com
    auth:
      method: kubernetes
      role: app
      params:
        jwt: "@/var/run/secrets/kubernetes.io/serviceaccount/token"
```

The path undergoes `${VAR}` expansion and a leading `~` is your home
directory; the file is read at login and trailing newlines are trimmed (its
contents are not expanded). Start a value with `@@` to send a literal
leading `@`. Quote `@` values in YAML, where a bare `@` cannot start a value.

### Auth methods

| method | how vaultctx logs in |
| --- | --- |
| `token` | prompts for a token (or `params.token`) and verifies it |
| `userpass`, `ldap`, `okta`, `radius` | `username` + prompted password (or `params.password`); extra `params` such as `passcode` or `totp` are sent too |
| `oidc` | opens the browser, like `vault login -method=oidc`, with a local callback on `localhost:8250/oidc/callback`; gives up if the login is not completed within 5 minutes. The login URL must be `https`, or `http` on `localhost` or a loopback address |
| `azure` | gets a token from the VM's managed identity, falling back to the Azure CLI (`az login`); `params` can set `subscription_id`, `resource_group_name`, `vm_name`, `vmss_name`, or `jwt`; `resource` changes the token audience |
| `aws` | IAM login: signs an `sts:GetCallerIdentity` request with credentials from the default AWS SDK chain (`AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`/`AWS_SESSION_TOKEN`; `AWS_PROFILE` and `~/.aws/config`/`~/.aws/credentials`, including SSO and `credential_process`; web identity; then ECS/EC2 instance credentials); `region` sets the signing region (default `us-east-1`, must match the Vault server's STS configuration); `params.header_value` sets the `X-Vault-AWS-IAM-Server-ID` header when the mount requires one. `vaultctx add NAME --method aws --role R [--region REGION] [--param header_value=HOST]` |
| anything else (`approle`, `jwt`, `kubernetes`, `github`, `cert`, ...) | writes `params` (plus `role`) to `auth/<mount>/login` |

Login MFA (Vault 1.10+ `mfa_requirement`) is not supported yet.

### OIDC over SSH or in containers

Like the `vault` CLI's `skip_browser`, `listenaddress` and `callbackhost`
options, `skip_browser`, `listen_address` and `callback_host` (or
`--skip-browser`, `--listen-address`, `--callback-host` on `vaultctx add`)
make OIDC work where no browser can be opened. `vaultctx login --no-browser`
skips the browser for a single login. The usual setup on a remote host is to
forward the callback port and open the printed URL in your local browser:

```bash
ssh -L 8250:localhost:8250 devbox      # then, on devbox:
vaultctx login prod --no-browser       # open the printed URL locally
```

The redirect to `http://localhost:8250/oidc/callback` reaches the listener on
the remote host through the tunnel. Without a tunnel, set `listen_address`
(e.g. `0.0.0.0`) and `callback_host` to a name your browser can reach, and add
`http://<callback_host>:<callback_port>/oidc/callback` to the role's
`allowed_redirect_uris`.

### Token cache

Tokens are cached in `~/.config/vaultctx/tokens/<context>.json` with
owner-only (0600) permissions, alongside the token's expiry. On switch,
`vaultctx` verifies a cached token with Vault and logs in again if it has
expired or been revoked; if Vault is unreachable it keeps the cached token.
A token counts as expired slightly before its actual expiry (1 minute, or 10%
of the token's TTL if that is shorter) so `switch`, `env` and `shell-init`
never hand out a token that expires part-way through a command.
If the cached token is renewable and inside that margin (but not yet
expired), `vaultctx` first renews it with `auth/token/renew-self` and updates
the cached expiry; it only logs in again (for OIDC, a browser round-trip) if
renewal fails or the token has reached its maximum TTL.
`vaultctx logout` revokes the token and removes it from the cache.

To keep tokens in the OS credential store instead of files, set `token_store`
at the top level of `config.yaml`:

```yaml
token_store: keychain   # or "file" (the default)
contexts:
  - name: dev
    ...
```

`keychain` uses the macOS Keychain, the Windows Credential Manager, or on
Linux the freedesktop Secret Service over D-Bus, so a provider such as GNOME
Keyring or KWallet must be running and unlocked (headless servers usually have
none; keep `file` there). Tokens are stored under the service `vaultctx` with
the account `<vaultctx home>/<context>`. Switching backends does not migrate
existing tokens; `vaultctx` simply logs in again the next time each context
needs a token. Run `vaultctx logout` for each context first if you want the old
backend cleaned up.

Commands that change the config, state or token cache take an advisory lock
on `.lock` in the same directory, so concurrent `vaultctx` runs (two
terminals, a tmux popup) do not overwrite each other. The lock is not held
while you log in, so a slow browser login does not block other shells.

## How it works

A program can't change its parent shell's environment, so `vaultctx` works with
a small shell function, installed by `shell-init`:

1. The function runs the real `vaultctx` binary with `VAULTCTX_ENV_FILE` set to
   a temporary file and `VAULTCTX_SHELL` set to your shell.
2. When a command changes the context (switch, rename, delete, edit), the
   binary writes `export`/`unset` statements (or `set -gx`, or `$Env:` for
   PowerShell) into that file.
3. The function sources the file and deletes it, so the change applies to the
   shell you're in.

Everything lives in one directory: `$VAULTCTX_HOME`, otherwise
`$XDG_CONFIG_HOME/vaultctx`, otherwise `~/.config/vaultctx`.

| Path | Contents |
| --- | --- |
| `config.yaml` | Your contexts (and `token_store`). Edit with `vaultctx edit` or by hand |
| `state.yaml` | The last context switched to and the one before it, used by new shells |
| `tokens/<context>.json` | Cached tokens and their expiry (0600), unless `token_store: keychain` |
| `.lock` | Advisory lock held briefly while config, state or tokens are written |

## Related

- [vaultui](https://github.com/moexx399/vaultui): a terminal UI for Vault built
  on vaultctx contexts and cached tokens.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Every change needs a
[changie](https://changie.dev) entry.

## License

[Apache License 2.0](LICENSE).
