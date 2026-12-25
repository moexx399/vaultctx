# Contributing

## Development

```bash
go test -race -cover ./...
go vet ./...
go run golang.org/x/vuln/cmd/govulncheck@latest ./...   # CI fails on reachable vulnerabilities
```

To try changes against a real server, start `vault server -dev` and point a
throwaway config at it with `VAULTCTX_HOME=$(mktemp -d)`.

## Changelog

Every user-visible change needs a changelog fragment created with
[changie](https://changie.dev):

```bash
go install github.com/miniscruff/changie@latest
changie new
```

Commit the generated `.changes/unreleased/*.yaml` with your change. CI fails
pull requests without a fragment unless they carry the `skip-changelog` label.
Dependabot PRs get a `Dependencies` fragment (a patch bump) pushed to their
branch automatically by `.github/workflows/dependabot-changie.yml`.
GitHub Actions updates are the exception: they get no fragment, because that
workflow has write access and would run the new action before review.
Do not edit `CHANGELOG.md` by hand; changie generates it.

## Releasing

Releases are cut from `main`:

```bash
changie batch auto     # or: changie batch v1.2.3
changie merge
git add .changes CHANGELOG.md
git commit -m "Release $(changie latest)"
git tag "$(changie latest)"
git push origin main "$(changie latest)"
```

The tag triggers `.github/workflows/release.yml`, which runs GoReleaser with
`.changes/<version>.md` as the release notes, publishes binaries to GitHub
Releases, updates the Homebrew cask in `moexx399/homebrew-tap`, and updates
the Scoop manifest (`bucket/vaultctx.json`) in `moexx399/scoop-bucket`.

One-time setup: create the `moexx399/homebrew-tap` repository and add a
`HOMEBREW_TAP_GITHUB_TOKEN` secret (a fine-grained token with contents
read/write on that repository) to this repository. Scoop uses a
`SCOOP_BUCKET_GITHUB_TOKEN` secret (contents read/write on
`moexx399/scoop-bucket`) if set, and otherwise `HOMEBREW_TAP_GITHUB_TOKEN`, so
either give that token access to `moexx399/scoop-bucket` as well or add the
separate secret.
