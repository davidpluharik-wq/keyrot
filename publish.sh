#!/usr/bin/env bash
# Publish keyrot 0.1.0 to github.com/davidpluharik-wq/keyrot.
#
# Safe to run twice: each step checks whether it already happened. It never
# force-pushes and never touches any other repository.

set -euo pipefail

cd "$(dirname "$0")"

REPO="davidpluharik-wq/keyrot"
DESCRIPTION="Offline SSH and TLS key inventory and rotation planner: finds authorized_keys reuse, certificate expiry, weak key types and loose private-key permissions."
TOPICS='{"names":["ssh","tls","x509","security","audit","inventory","rotation","cli"]}'
TAG="v0.1.0"

say() { printf '\n\033[1m%s\033[0m\n' "$*"; }
ok()  { printf '  ok  %s\n' "$*"; }
skip() { printf '  --  %s\n' "$*"; }

say "Checking local repository"
if [ "$(git branch --show-current)" != "main" ] || [ -n "$(git status --porcelain)" ]; then
  echo "  Publish requires main with all changes committed." >&2
  exit 1
fi
EXPECTED_REMOTE="https://github.com/$REPO.git"
if [ "$(git remote get-url --push origin)" != "$EXPECTED_REMOTE" ]; then
  echo "  Expected origin push URL: $EXPECTED_REMOTE" >&2
  exit 1
fi
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
  if [ "$(git rev-parse "$TAG^{commit}")" != "$(git rev-parse HEAD)" ]; then
    echo "  $TAG points to a different commit; review the release version before publishing." >&2
    exit 1
  fi
fi

say "Checking authentication"
LOGIN=$(gh api user --jq .login)
if [ "$LOGIN" != "davidpluharik-wq" ]; then
  echo "  Logged in as $LOGIN, expected davidpluharik-wq." >&2
  echo "  Run: gh auth login -h github.com" >&2
  exit 1
fi
ok "authenticated as $LOGIN"

say "Checking the repository exists"
if gh repo view "$REPO" >/dev/null 2>&1; then
  ok "repository exists"
else
  gh repo create "$REPO" --public --description "$DESCRIPTION"
  ok "created public repository $REPO"
fi

say "Pushing main"
git push -u origin main
ok "main pushed"

say "Setting repository metadata"
DESCRIPTION_JSON=${DESCRIPTION//\\/\\\\}
gh api -X PATCH "repos/$REPO" -f description="$DESCRIPTION_JSON" >/dev/null
ok "description set"
gh api -X PUT "repos/$REPO/topics" --input - <<<"$TOPICS" >/dev/null
ok "8 topics set"

say "Tagging $TAG"
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
  skip "tag $TAG already exists locally"
else
  git tag -a "$TAG" -m "keyrot 0.1.0"
  ok "tagged $TAG"
fi
git push origin "$TAG"
ok "tag pushed"

say "Creating the release"
if gh release view "$TAG" -R "$REPO" >/dev/null 2>&1; then
  skip "release $TAG already exists"
else
  gh release create "$TAG" --verify-tag -R "$REPO" --title "keyrot 0.1.0" --notes-file - <<'NOTES'
First release. Reads SSH and TLS key material offline and produces a
deterministic key inventory, CI-friendly findings check and prioritized
rotation plan; zero runtime dependencies.

### What it does

- `keyrot inventory PATH...` lists every certificate, `authorized_keys` entry
  and private key with subject, validity window, key strength, options and
  SHA-256 fingerprint.
- `keyrot check PATH...` prints one line per finding and exits 1 when any
  finding is reported, 0 when clean.
- `keyrot plan PATH...` turns the findings into prioritized high, medium and
  low rotation steps.
- `keyrot stats PATH...` prints inventory, finding and rotation-step counts.
- 13 finding codes cover certificate expiry windows, weak certificate keys and
  signatures, weak or reused authorized keys, dangerous wildcard options,
  weak, unencrypted, exposed or loosely permissioned private keys and parse
  errors.
- Pure-Python PEM/DER/X.509 reader and OpenSSH wire-format decoder; no
  `openssl` or `ssh-keygen` subprocesses at runtime.
- Options `--json` (before or after the subcommand), `--now TIMESTAMP`,
  `--warn-days N` and `--version`.
- Exit 0 clean or completed, 1 findings found by `check`, 2 usage, I/O or
  encoding errors.

### Notes

- Python 3.9+, zero runtime dependencies, MIT licensed.
- Read-only and offline: reads key material only, never opens sockets, starts
  subprocesses, verifies live chains or writes files.
- Deterministic example trees under `examples/clean` and `examples/root`; the
  checked-in suite covers DER/PEM parsing, X.509 and SSH decoding, discovery,
  all finding codes, rendering, the CLI and the example generator on Python
  3.9, 3.11, 3.13 and 3.14.
NOTES
  ok "release published"
fi

say "Done"
printf '  repo     https://github.com/%s\n' "$REPO"
printf '  release  https://github.com/%s/releases/tag/%s\n' "$REPO" "$TAG"
printf '  actions  https://github.com/%s/actions\n' "$REPO"
cat <<'NEXT'

Next: wait for CI to finish on Python 3.9, 3.11, 3.13 and 3.14. Once it is green,
add this line under the first heading in README.md and commit:

  [![CI](https://github.com/davidpluharik-wq/keyrot/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/davidpluharik-wq/keyrot/actions/workflows/ci.yml)

Only add the badge if the run passed; a red badge is worse than no badge.
NEXT
