# keyrot

[![CI](https://github.com/davidpluharik-wq/keyrot/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/davidpluharik-wq/keyrot/actions/workflows/ci.yml)

Offline SSH and TLS key inventory and rotation planner. `keyrot` scans a
directory tree of certificates, `authorized_keys` files and private keys,
reports deterministic findings and turns them into a prioritized rotation plan.

## Purpose

Answer three operational questions without a network connection or an agent:

- What certificates, accepted SSH keys and private keys live in this tree?
- Which of them are expired, expiring, weak, reused, exposed or too loosely
  permissioned?
- In what order should they be rotated?

`keyrot` is a single-purpose audit tool. It reads files, prints facts and
exits; it never modifies key material.

## Problem

Key hygiene drifts quietly. A test certificate expires in production, the same
SSH key is copied to three hosts, a 1024-bit RSA key survives a migration, or a
private key sits in a world-readable bundle next to its certificate. Checking
this by hand with `openssl x509` and `ssh-keygen -lf` across a fleet is slow and
easy to get wrong.

`keyrot` reads the same PEM and OpenSSH data with a pure-Python parser, applies
one documented policy, and emits stable text or JSON that reviewers and CI can
compare across runs.

## Features

- Pure-Python PEM, DER, X.509 and OpenSSH public/private key decoding; no
  `openssl`, `ssh-keygen` or third-party packages at runtime.
- Certificates: subject, issuer, validity window, RSA/DSA/EC key strength,
  curve, signature algorithm, subject alternative names and SHA-256 fingerprint.
- `authorized_keys`: options, key type, bit size, comment and SHA-256
  fingerprint, including reused keys across files.
- Private keys: PKCS#1, SEC1, PKCS#8, encrypted PEM and OpenSSH format; reports
  algorithm, strength, encryption state, file mode and whether the key shares a
  file with public material.
- 13 finding codes with fixed severities, plus a prioritized high/medium/low
  rotation plan.
- Deterministic output: the same files, `--now` value and `--warn-days` produce
  the same bytes.
- `--json` on every command, before or after the subcommand.
- Read-only, offline and stdlib-only on Python 3.9+.

## How it works

1. **Discovery** walks every path argument. Directories are scanned
   recursively, symlinks are skipped, and regular files are read as UTF-8.
   Explicitly passed files must look like key material; unrelated files found
   inside a directory are ignored.
2. **PEM files** are split into blocks. `CERTIFICATE` blocks are decoded as DER
   X.509; `PRIVATE KEY`, `RSA PRIVATE KEY`, `EC PRIVATE KEY`,
   `DSA PRIVATE KEY`, `ENCRYPTED PRIVATE KEY` and `OPENSSH PRIVATE KEY` blocks
   are inspected without decrypting encrypted keys.
3. **`authorized_keys` detection** accepts files named `authorized_keys`,
   `authorized_keys2`, `authorized_keys.*` or `*.pub`, plus any file whose
   non-comment lines are all valid OpenSSH key entries. Each line is parsed and
   its wire-format key blob is decoded to compute bit size and fingerprint.
4. **Policy checks** compare certificate times with `--now`, flag weak
   algorithms, detect fingerprints accepted by two or more `authorized_keys`
   files, inspect option wildcards and check private key modes, exposure and
   encryption.
5. **Rendering** prints the inventory, check lines, rotation steps or stats, or
   the equivalent JSON document.

## Requirements

- Python 3.9 or newer.
- No third-party packages.
- No external binaries. OpenSSL and ssh-keygen were only used once to create
  the embedded example fixtures.

## Installation

From a checkout:

```sh
python -m pip install .
```

For an isolated command:

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install .
keyrot --version
```

Without installing, run `python -m keyrot` from the repository root.

## Quick start

Scan the clean example tree. It contains two valid certificates and two strong,
distinct `authorized_keys` entries, so every command reports no findings:

```console
$ keyrot inventory --now 2026-12-18T00:00:00Z examples/clean
Key inventory at 2026-12-18T00:00:00Z (warn 30 days before expiry)
Paths: examples/clean

Certificates: 2
- examples/clean/certs/leaf-ec.pem:1 subject=clean-ec.example issuer=clean-ec.example key=EC prime256v1 (256 bits) sig=ecdsa-with-SHA256 not_before=2026-01-01T00:00:00Z not_after=2028-01-01T00:00:00Z fingerprint=SHA256:dFwKDVuj5SU8VwP2VdVteNlgugY13oEa9JPXi8Bn9Wo
- examples/clean/certs/leaf-rsa.pem:1 subject=clean.example issuer=clean.example key=RSA 2048 bits sig=sha256WithRSAEncryption not_before=2026-01-01T00:00:00Z not_after=2031-01-01T00:00:00Z sans=clean.example,www.clean.example fingerprint=SHA256:GKXgt/UTXR3OqTLGC2iQtfTEKjLnRIdt4XX7BHnfE4Y

Authorized keys: 2
- examples/clean/ssh/authorized_keys:2 type=ssh-ed25519 bits=256 fingerprint=SHA256:yoNdICj383MxI5usAq/hgIb6r2XQ8DSE+XeZEZCeoG0 comment=clean-ops@clean options=from="10.0.0.0/8",no-pty
- examples/clean/ssh/authorized_keys:3 type=ssh-rsa bits=2048 fingerprint=SHA256:0xw6ywbeUn/w6T0F3nt90dCD5as0hzAW23iEi2l3KUE comment=clean-backup@clean

Private keys: 0
(none)
```

```console
$ keyrot check --now 2026-12-18T00:00:00Z examples/clean
no findings (2 certificates, 2 authorized keys, 0 private keys)
```

```console
$ keyrot plan --now 2026-12-18T00:00:00Z examples/clean
Rotation plan at 2026-12-18T00:00:00Z (warn 30 days before expiry)
No rotation steps needed (2 certificates, 2 authorized keys, 0 private keys).
```

The `examples/root` tree deliberately contains expired, expiring,
not-yet-valid, weak and reused material, loose private key permissions and one
malformed PEM file:

```console
$ keyrot inventory --now 2026-12-18T00:00:00Z examples/root
Key inventory at 2026-12-18T00:00:00Z (warn 30 days before expiry)
Paths: examples/root

Certificates: 6
- examples/root/certs/expired.pem:1 subject=expired.example issuer=expired.example key=RSA 2048 bits sig=sha256WithRSAEncryption not_before=2025-01-01T00:00:00Z not_after=2026-01-01T00:00:00Z fingerprint=SHA256:aRsSEtvQTOqBL0OfOWsRGp+viFDhbSi0wStvZLgcieo
- examples/root/certs/expiring.pem:1 subject=expiring.example issuer=expiring.example key=EC prime256v1 (256 bits) sig=ecdsa-with-SHA256 not_before=2026-01-01T00:00:00Z not_after=2026-12-31T00:00:00Z fingerprint=SHA256:8OZLYnECy9xVOW668Jb2AQPnHCn7lHZHpmAxOoyVwVg
- examples/root/certs/not-yet-valid.pem:1 subject=future.example issuer=future.example key=RSA 2048 bits sig=sha256WithRSAEncryption not_before=2027-01-01T00:00:00Z not_after=2028-01-01T00:00:00Z fingerprint=SHA256:zTpxnES+NEqSxPK+OyukjwcSDDqYZ0ybcT0oIlQVrbM
- examples/root/certs/weak-key.pem:1 subject=weak-key.example issuer=weak-key.example key=RSA 1024 bits sig=sha256WithRSAEncryption not_before=2026-01-01T00:00:00Z not_after=2028-01-01T00:00:00Z fingerprint=SHA256:G4hQ3EQDmn/LqHgvsXLp+ayrvG+31DkZx2yTfAn1hQA
- examples/root/certs/weak-signature.pem:1 subject=weak-sig.example issuer=weak-sig.example key=RSA 2048 bits sig=sha1WithRSAEncryption not_before=2026-01-01T00:00:00Z not_after=2028-01-01T00:00:00Z fingerprint=SHA256:Nyhf/94bOF3Vieul6woxELx6rAWPXxrigaM3iwdQfdI
- examples/root/keys/bundle.pem:1 subject=bundle.example issuer=bundle.example key=RSA 2048 bits sig=sha256WithRSAEncryption not_before=2026-01-01T00:00:00Z not_after=2028-01-01T00:00:00Z fingerprint=SHA256:D7zh6+wwVvCZj22dh0GZ1DT5QNNVhD0HP0xTWirH00E

Authorized keys: 7
- examples/root/ssh/authorized_keys:2 type=ssh-ed25519 bits=256 fingerprint=SHA256:AWI5ltZiFO0nlTMFK49ayd5ciV5yGeQegG/Rg/dmoiI comment=ops@clean options=from="10.0.0.0/8",no-pty
- examples/root/ssh/authorized_keys:3 type=ssh-rsa bits=1024 fingerprint=SHA256:PzA/eDKQ9bZstRnHrgM6q45Xd2Ph0fNuK6p1kERcsTY comment=legacy@old
- examples/root/ssh/authorized_keys:4 type=ssh-rsa bits=2048 fingerprint=SHA256:yCetk/5UIjd3haCqBIdIf95U40O9Qi5DlE+pi8+/Iik comment=shared@fleet options=from="*"
- examples/root/ssh/deploy/authorized_keys:1 type=ssh-rsa bits=1024 fingerprint=SHA256:PzA/eDKQ9bZstRnHrgM6q45Xd2Ph0fNuK6p1kERcsTY comment=deploy@fleet
- examples/root/ssh/deploy/authorized_keys:2 type=ssh-rsa bits=2048 fingerprint=SHA256:yCetk/5UIjd3haCqBIdIf95U40O9Qi5DlE+pi8+/Iik comment=deploy@fleet
- examples/root/ssh/deploy/authorized_keys:3 type=ecdsa-sha2-nistp256 bits=256 fingerprint=SHA256:PeIUeLO37k67OJgSkqtc8+cINZ2zpnO1z70NhICI0pw comment=deploy@new
- examples/root/ssh/ops/authorized_keys:1 type=ssh-rsa bits=2048 fingerprint=SHA256:yCetk/5UIjd3haCqBIdIf95U40O9Qi5DlE+pi8+/Iik comment=ops@fleet options=permitopen="*"

Private keys: 2
- examples/root/keys/bundle.pem:20 type=EC PRIVATE KEY algorithm=EC prime256v1 (256 bits) encrypted=no mode=0644 fingerprint=SHA256:inDi9sTmXekweDRK/Ydox3xVm+lZ9TVJjwdxGFI47ps
- examples/root/keys/weak-rsa.pem:1 type=RSA PRIVATE KEY algorithm=RSA 1024 bits encrypted=no mode=0644 fingerprint=SHA256:pZQAuQ0SJkNZqmsoRcBRA4YbDmHJbg2g4Otrd8j+BPg
```

Check prints one line per finding and exits 1 because findings exist:

```console
$ keyrot check --now 2026-12-18T00:00:00Z examples/root
error parse-error examples/root/broken/malformed.pem:1: invalid base64 in CERTIFICATE PEM block at line 1
error cert-expired examples/root/certs/expired.pem:1: certificate expired on 2026-01-01T00:00:00Z
warning cert-expiring examples/root/certs/expiring.pem:1: certificate expires in 13 days on 2026-12-31T00:00:00Z
error cert-not-yet-valid examples/root/certs/not-yet-valid.pem:1: certificate is not valid before 2027-01-01T00:00:00Z
error cert-weak-key examples/root/certs/weak-key.pem:1: certificate public key is weak (RSA 1024 bits)
error cert-weak-signature examples/root/certs/weak-signature.pem:1: certificate uses weak signature algorithm sha1WithRSAEncryption
error private-key-exposed examples/root/keys/bundle.pem:20: private key is stored in a shared file; keep it in a dedicated 0600 file
error private-key-permissions examples/root/keys/bundle.pem:20: private key file mode 0644 grants group or other access; use 0600
warning private-key-unencrypted examples/root/keys/bundle.pem:20: private key is not encrypted
error private-key-permissions examples/root/keys/weak-rsa.pem:1: private key file mode 0644 grants group or other access; use 0600
warning private-key-unencrypted examples/root/keys/weak-rsa.pem:1: private key is not encrypted
error private-key-weak examples/root/keys/weak-rsa.pem:1: private key is weak (RSA 1024 bits)
warning authorized-key-reused examples/root/ssh/authorized_keys:3: key SHA256:PzA/eDKQ9bZstRnHrgM6q45Xd2Ph0fNuK6p1kERcsTY is accepted in 2 authorized_keys files: examples/root/ssh/authorized_keys, examples/root/ssh/deploy/authorized_keys
error authorized-key-weak examples/root/ssh/authorized_keys:3: authorized key ssh-rsa is weak (RSA 1024 bits)
warning authorized-key-dangerous-options examples/root/ssh/authorized_keys:4: from="*" matches every address
warning authorized-key-reused examples/root/ssh/authorized_keys:4: key SHA256:yCetk/5UIjd3haCqBIdIf95U40O9Qi5DlE+pi8+/Iik is accepted in 3 authorized_keys files: examples/root/ssh/authorized_keys, examples/root/ssh/deploy/authorized_keys, examples/root/ssh/ops/authorized_keys
error authorized-key-weak examples/root/ssh/deploy/authorized_keys:1: authorized key ssh-rsa is weak (RSA 1024 bits)
warning authorized-key-dangerous-options examples/root/ssh/ops/authorized_keys:1: permitopen="*" allows any forwarding target
```

Plan converts the same findings into prioritized steps and exits 0:

```console
$ keyrot plan --now 2026-12-18T00:00:00Z examples/root
Rotation plan at 2026-12-18T00:00:00Z (warn 30 days before expiry)
Steps: 18 (high 9, medium 5, low 4)
1. [high] parse-error examples/root/broken/malformed.pem:1
   repair or remove the unreadable key material
2. [high] cert-expired examples/root/certs/expired.pem:1
   replace the expired certificate and redeploy it now
3. [high] cert-not-yet-valid examples/root/certs/not-yet-valid.pem:1
   fix the certificate validity window before deploying it
4. [high] private-key-exposed examples/root/keys/bundle.pem:20
   move the private key into a dedicated mode 0600 file outside shared bundles
5. [high] private-key-permissions examples/root/keys/bundle.pem:20
   restrict the private key file to mode 0600
6. [high] private-key-permissions examples/root/keys/weak-rsa.pem:1
   restrict the private key file to mode 0600
7. [high] private-key-weak examples/root/keys/weak-rsa.pem:1
   generate a stronger private key, deploy its public half and retire the old key
8. [high] authorized-key-weak examples/root/ssh/authorized_keys:3
   remove the weak key from authorized_keys and issue a stronger key
9. [high] authorized-key-weak examples/root/ssh/deploy/authorized_keys:1
   remove the weak key from authorized_keys and issue a stronger key
10. [medium] cert-expiring examples/root/certs/expiring.pem:1
   renew and deploy the certificate before it expires
11. [medium] cert-weak-key examples/root/certs/weak-key.pem:1
   reissue the certificate with an RSA key of 2048+ bits or an EC key of 256+ bits
12. [medium] cert-weak-signature examples/root/certs/weak-signature.pem:1
   reissue the certificate with a SHA-256 (or stronger) signature
13. [medium] authorized-key-reused examples/root/ssh/authorized_keys:3
   replace the shared key with a distinct key per host or role
14. [medium] authorized-key-reused examples/root/ssh/authorized_keys:4
   replace the shared key with a distinct key per host or role
15. [low] private-key-unencrypted examples/root/keys/bundle.pem:20
   encrypt the private key at rest or keep it in an agent or secret store
16. [low] private-key-unencrypted examples/root/keys/weak-rsa.pem:1
   encrypt the private key at rest or keep it in an agent or secret store
17. [low] authorized-key-dangerous-options examples/root/ssh/authorized_keys:4
   tighten the authorized_keys options by removing wildcard grants
18. [low] authorized-key-dangerous-options examples/root/ssh/ops/authorized_keys:1
   tighten the authorized_keys options by removing wildcard grants
```

Stats summarizes counts and always exits 0:

```console
$ keyrot stats --now 2026-12-18T00:00:00Z examples/root
Key inventory stats at 2026-12-18T00:00:00Z (warn 30 days before expiry)
Certificates: 6 (1 expired, 1 weak key, 1 weak signature)
Authorized keys: 7 (2 weak, 2 reused, 2 dangerous options)
Private keys: 2 (1 weak, 2 loose permissions, 1 exposed, 2 unencrypted)
Findings: 18 (11 errors, 7 warnings)
Rotation steps: 18 (high 9, medium 5, low 4)
```

```console
$ keyrot --version
keyrot 0.1.0
```

All examples use `--now 2026-12-18T00:00:00Z` so the expiry results are stable.
Without `--now`, `keyrot` uses the current UTC time.

## CLI reference

```text
keyrot [--version] [--json] inventory [--now TIMESTAMP] [--warn-days N] PATH...
keyrot [--version] [--json] check     [--now TIMESTAMP] [--warn-days N] PATH...
keyrot [--version] [--json] plan      [--now TIMESTAMP] [--warn-days N] PATH...
keyrot [--version] [--json] stats     [--now TIMESTAMP] [--warn-days N] PATH...
```

| Command | Output | Exit code |
| --- | --- | --- |
| `inventory` | every certificate, authorized key and private key with its facts | 0 unless input fails |
| `check` | one line per finding, or `no findings (...)` | 0 clean, 1 findings, 2 input error |
| `plan` | prioritized high/medium/low rotation steps | 0 unless input fails |
| `stats` | inventory, finding and rotation-step counts | 0 unless input fails |

Options:

- `--json` emits a JSON document instead of text; accepted before or after the
  subcommand.
- `--now TIMESTAMP` sets the reference time. Accepted forms are `YYYY-MM-DD`
  (UTC midnight), or `YYYY-MM-DDTHH:MM[:SS[.ffffff]]` followed by `Z` or a
  numeric offset such as `+02:00`. A time without a zone is rejected.
- `--warn-days N` warns about certificates expiring within `N` whole days
  (default `30`); `N` must be a non-negative integer.
- `--version` prints `keyrot 0.1.0`.

Exit codes:

- `0` clean inventory, check, plan or stats, including `plan` and `stats` when
  findings exist.
- `1` `check` found at least one finding (text or `--json`).
- `2` usage error, missing or unreadable path, non-UTF-8 input, an explicit
  file that is not key material, or invalid `--now`/`--warn-days`. Errors print
  `keyrot: <message>` to stderr and nothing to stdout.

## Finding codes

| Severity | Code | Meaning |
| --- | --- | --- |
| error | `cert-expired` | certificate `notAfter` is before `--now` |
| warning | `cert-expiring` | certificate expires within `--warn-days` days (not yet expired) |
| error | `cert-not-yet-valid` | certificate `notBefore` is after `--now` |
| error | `cert-weak-key` | RSA below 2048 bits, DSA below 2048 bits, or EC below 256 bits / weak curve |
| error | `cert-weak-signature` | MD5 or SHA-1 RSA, DSA or ECDSA signature algorithm |
| error | `authorized-key-weak` | `ssh-dss`, RSA below 2048 bits, or ECDSA below 256 bits |
| warning | `authorized-key-reused` | the same SHA-256 fingerprint is accepted in two or more `authorized_keys` files |
| warning | `authorized-key-dangerous-options` | `from="*"` matches every address, or `permitopen="*"`/`"*:*"` allows any target |
| error | `private-key-weak` | private key below the same strength baseline as certificates |
| error | `private-key-permissions` | private key file mode grants group or other access (anything outside `0600`) |
| error | `private-key-exposed` | private key shares a PEM file with a certificate or public key, or lives in an `authorized_keys`-named file |
| warning | `private-key-unencrypted` | private key is stored without encryption |
| error | `parse-error` | malformed PEM base64, invalid DER or OpenSSH key data, or a non-entry line in an `authorized_keys` file |

Findings are sorted by path, line, code and message. Rotation steps use:

- **high**: `parse-error`, `cert-expired`, `cert-not-yet-valid`,
  `private-key-exposed`, `private-key-permissions`, `private-key-weak`,
  `authorized-key-weak`.
- **medium**: `cert-expiring`, `cert-weak-key`, `cert-weak-signature`,
  `authorized-key-reused`.
- **low**: `authorized-key-dangerous-options`, `private-key-unencrypted`.

## JSON output

Every command accepts `--json`. Inventory output has this shape; `check` returns
`tool`, `version`, `command`, `now`, `warn_days`, `ok`, `errors`, `warnings`,
`counts` and `findings`; `plan` returns `counts` (high/medium/low) and `steps`;
`stats` returns `counts` and `steps` totals.

```json
{
  "tool": "keyrot",
  "version": "0.1.0",
  "command": "inventory",
  "now": "2026-12-18T00:00:00Z",
  "warn_days": 30,
  "paths": [
    "examples/clean"
  ],
  "certificates": [
    {
      "path": "examples/clean/certs/leaf-ec.pem",
      "line": 1,
      "subject": "clean-ec.example",
      "issuer": "clean-ec.example",
      "not_before": "2026-01-01T00:00:00Z",
      "not_after": "2028-01-01T00:00:00Z",
      "serial": "0D4EB0E472142B18467A98CCC9D136A1B5006705",
      "key_algorithm": "EC",
      "key_bits": 256,
      "curve": "prime256v1",
      "signature_algorithm": "ecdsa-with-SHA256",
      "weak_key": false,
      "weak_signature": false,
      "sans": [],
      "fingerprint": "SHA256:dFwKDVuj5SU8VwP2VdVteNlgugY13oEa9JPXi8Bn9Wo"
    },
    {
      "path": "examples/clean/certs/leaf-rsa.pem",
      "line": 1,
      "subject": "clean.example",
      "issuer": "clean.example",
      "not_before": "2026-01-01T00:00:00Z",
      "not_after": "2031-01-01T00:00:00Z",
      "serial": "06F827DE2189C067EE0224026FD0441726D010DA",
      "key_algorithm": "RSA",
      "key_bits": 2048,
      "curve": "",
      "signature_algorithm": "sha256WithRSAEncryption",
      "weak_key": false,
      "weak_signature": false,
      "sans": [
        "clean.example",
        "www.clean.example"
      ],
      "fingerprint": "SHA256:GKXgt/UTXR3OqTLGC2iQtfTEKjLnRIdt4XX7BHnfE4Y"
    }
  ],
  "authorized_keys": [
    {
      "path": "examples/clean/ssh/authorized_keys",
      "line": 2,
      "key_type": "ssh-ed25519",
      "key_algorithm": "Ed25519",
      "bits": 256,
      "fingerprint": "SHA256:yoNdICj383MxI5usAq/hgIb6r2XQ8DSE+XeZEZCeoG0",
      "comment": "clean-ops@clean",
      "options": "from=\"10.0.0.0/8\",no-pty",
      "weak": false
    },
    {
      "path": "examples/clean/ssh/authorized_keys",
      "line": 3,
      "key_type": "ssh-rsa",
      "key_algorithm": "RSA",
      "bits": 2048,
      "fingerprint": "SHA256:0xw6ywbeUn/w6T0F3nt90dCD5as0hzAW23iEi2l3KUE",
      "comment": "clean-backup@clean",
      "options": "",
      "weak": false
    }
  ],
  "private_keys": []
}
```

Certificate entries carry `path`, `line`, `subject`, `issuer`, `not_before`,
`not_after`, `serial`, `key_algorithm`, `key_bits`, `curve`,
`signature_algorithm`, `weak_key`, `weak_signature`, `sans` and `fingerprint`.
Authorized key entries carry `path`, `line`, `key_type`, `key_algorithm`,
`bits`, `fingerprint`, `comment`, `options` and `weak`. Private key entries
carry `path`, `line`, `pem_type`, `key_algorithm`, `key_bits`, `curve`,
`encrypted`, `weak`, `mode`, `exposed` and `fingerprint`.

## Configuration

There is no configuration file. Behavior is controlled entirely by options:

- Pin the clock with `--now` for reproducible CI checks and reviews.
- Adjust the renewal window with `--warn-days` (for example `--warn-days 60`
  before a long change freeze).
- Use `check --json` in CI, inspect `.ok` or rely on exit code 1.
- Use `plan --json` to feed rotation work into a scheduler or issue tracker.

## Security notes

- Read-only and offline: `keyrot` reads files only, opens no sockets, starts no
  subprocesses and writes no files.
- Private key material is never printed. Output includes only metadata, SHA-256
  fingerprints and file paths.
- Encrypted keys are reported as encrypted without attempting decryption.
- Symlinks are skipped and DER nesting is capped, so hostile or cyclic trees
  do not loop or exhaust the stack.
- The example trees contain throwaway private keys generated only to exercise
  the checks. They are published as test fixtures, not used anywhere, and must
  not be reused.

## Limitations

- Signatures and chains are not verified. `keyrot` reports algorithm and key
  facts, not trust.
- Revocation (CRL/OCSP), hostname matching and CA path building are out of
  scope; use `certdiff`-style chain validation for that.
- Encrypted private keys expose their public metadata (where OpenSSH stores it
  unencrypted) but their encrypted contents are not decrypted.
- Authorized key option analysis only looks for wildcard `from=` and
  `permitopen=` grants; it does not emulate `sshd` option parsing in full.
- File permission findings depend on the mode visible on the filesystem running
  the scan. Git does not preserve permission bits on checkout.
- Certificate time checks are exact comparisons against `--now`; `expiring`
  uses whole days remaining, inclusive of `--warn-days`.

## Development

Run the test suite with only the standard library:

```sh
python -m unittest discover -s tests -t . -v
python tools/make_demo.py --check
python scripts/check_readme.py
ruff check .
ruff format --check .
```

The checked-in test suite has 279 tests. It covers PEM/DER decoding, X.509
and SSH key parsing, discovery and permission checks, all 13 finding codes,
rotation planning, text and JSON rendering, the CLI contracts, example
regeneration and packaging metadata. CI runs tests on Python 3.9, 3.11, 3.13
and 3.14 plus docs and lint jobs.

Regenerate the deterministic example trees with `python tools/make_demo.py`.
The certificates and keys were generated once with OpenSSL and ssh-keygen and
are embedded in that script, so no external tool is needed to reproduce them.

## License

MIT. Copyright (c) 2026 David Pluhařík. See [LICENSE](LICENSE).
