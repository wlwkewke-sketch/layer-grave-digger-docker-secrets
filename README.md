# layer-grave-digger

[![CI](https://github.com/kayal-cyber/layer-grave-digger-docker-secrets/actions/workflows/ci.yml/badge.svg)](https://github.com/kayal-cyber/layer-grave-digger-docker-secrets/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Made by KAYAL](https://img.shields.io/badge/made%20by-KAYAL-0b7285)](https://github.com/kayal-cyber)
[![GitHub stars](https://img.shields.io/github/stars/kayal-cyber/layer-grave-digger-docker-secrets?style=social)](https://github.com/kayal-cyber/layer-grave-digger-docker-secrets)

> Find the secret a Dockerfile deleted in layer 7 that is still readable in layer 3.
> Walks a saved image layer by layer, tracks whiteouts, and reports every
> credential that ships in any layer or in the image history.

`layer-grave-digger` reads a `docker save` tarball, an OCI layout folder or
tarball, or an extracted image folder. It never contacts a registry and
never extracts layers to disk. For each hit it reports the layer index and
digest, the history instruction that created the file, whether the secret
is still visible in the final image, and a concrete next step. Values are
redacted by default.

## Why another tool?

`dive` lets you browse layers by hand, `hadolint` lints the Dockerfile
without looking at the built image, and image scanners focus on package
CVEs and files present in the final filesystem. None of them answers the
question a reviewer actually asks: "the file was deleted, so is the secret
gone?" `layer-grave-digger` joins three things in one report: the
per-layer file archaeology (added, overwritten, whiteout-deleted, hidden
by an opaque whiteout), the secret detection inside those layers, and
the image config history and `Env` values that created them. The fix
snippet at the end of each report is built from the actual paths found.

## Features

- Zero-config first run: one argument, format auto-detected and printed
  (docker save legacy tar, docker save folder, OCI layout folder/tarball,
  single layer tar, extracted folder). Archives whose entries sit under
  one top-level folder (`tar -cf x.tar bundle`) are unwrapped, and an OCI
  index pointing at another index (a manifest list) is followed to the
  image manifest. A clear error if none of those fit.
- `demo` builds a synthetic image (deleted `.env` and `.npmrc`, a visible
  ssh key, a secret in config `Env`, plus benign look-alikes) and runs the
  full analysis on it.
- Verdict line first, then findings ranked by severity. Each finding has
  What, Why, Evidence (layer, digest, path, line, detector, instruction),
  score inputs, and Next step.
- Explainable scores: base points for the strongest detector plus
  exposure points, listed on every finding. No hidden weighting.
- `--json` for pipelines, `--html FILE` for a self-contained report
  (inline CSS/JS, no CDN, sortable findings table), `--sarif FILE`
  for a SARIF 2.1.0 log that code scanning can upload (one rule per
  check code, one result per finding, layer/path locations, values
  always redacted), `--explain CODE` for check documentation.
- `--scan-encoded` (off by default) also decodes base64-looking tokens
  and runs the normal detectors on text that decodes cleanly, reported
  as `ENCODED-SECRET` at medium severity.
- Colour only on a TTY; `--no-color` to force plain output.
- Streams tar members and caps work: files over `--max-file-size-mib`
  are name-checked but not content-scanned, traversal members are
  skipped, symlinks are never followed, and garbage input exits 2 with
  a short message instead of a traceback.
- Pure standard library. No dependencies, no network, no daemon.

## Checks

| Code | Severity | Catches |
| --- | --- | --- |
| `DELETED-SECRET` | critical/high | Recognised secret in a layer, later removed by whiteout, opaque whiteout, or overwrite. Still extractable from the archive. |
| `VISIBLE-SECRET` | critical/high | Recognised secret still present in the final filesystem view. |
| `CREDENTIAL-FILE` | high | Credential store files (`.env`, `.npmrc`, `.pypirc`, `.netrc`, `.git-credentials`, ssh key files, kubeconfig, docker `config.json` auths, `.aws/credentials`, PKCS#12) with secret-shaped contents. |
| `HISTORY-SECRET` | critical/high | Secret in a history `created_by` command, a config `Env` value, or a label. |
| `ENCODED-SECRET` | medium | Base64-looking token that decodes cleanly to text a normal detector matches. Only with `--scan-encoded`. |
| `ENTROPY-CANDIDATE` | medium | Long high-entropy string with no known format. Hashes, UUIDs, and path-like strings are excluded first. |

Exit codes: `0` when no finding reaches `--fail-on` (default `low`, so
any finding), `1` when at least one does, `2` on input or usage errors.

## Installation

```bash
pip install .
layer-grave-digger demo
```

That is the whole quick start: install, run `demo`, read the verdict.

From a clone:

```bash
git clone https://github.com/kayal-cyber/layer-grave-digger-docker-secrets
cd layer-grave-digger-docker-secrets
pip install .
```

## Usage

```bash
# Analyse a docker save tarball
layer-grave-digger app.tar

# OCI layout folder or tarball, and extracted folders, work the same way
layer-grave-digger oci-layout/
layer-grave-digger rootfs/

# Machine-readable output, an HTML report, and a SARIF log for upload
layer-grave-digger --json app.tar
layer-grave-digger --html report.html app.tar
layer-grave-digger --sarif results.sarif app.tar

# Also decode base64-looking values and scan what they decode to
layer-grave-digger --scan-encoded app.tar

# Pick one image when an archive lists several
layer-grave-digger --image myapp:1.2.3 app.tar

# Read the matched values (keep such reports private)
layer-grave-digger --show-secrets app.tar

# Explain a check, or gate CI at high severity
layer-grave-digger --explain DELETED-SECRET
layer-grave-digger --fail-on high app.tar

layer-grave-digger --help
layer-grave-digger --version
```

Options:

- `--json`: JSON on stdout.
- `--html FILE`: self-contained HTML report; the human report still prints.
- `--sarif FILE`: SARIF 2.1.0 report for code-scanning upload; the human
  report still prints. Values are always redacted in SARIF, even with
  `--show-secrets`, because the file normally leaves your machine.
- `--scan-encoded`: decode base64-looking tokens (20+ characters) under
  the existing size cap and run the normal detectors on cleanly decoded
  text. Off by default; at most three encoded hits per file.
- `--no-color`: never emit ANSI colour.
- `--show-secrets`: reveal matched secret values instead of redaction.
- `--fail-on LEVEL`: lowest severity that exits 1 (`critical`, `high`,
  `medium`, `low` default, `info`, `none`).
- `--max-file-size-mib N`: content-scan cap per file (default 10).
- `--entropy-threshold N`: Shannon entropy cutoff for the entropy pass
  (default 4.7).
- `--image TAG`: select an image by RepoTag or OCI ref name.
- `demo [--out DIR]`: synthetic image walkthrough; `--out` keeps the
  tarball in DIR instead of a temp folder.

## Example output

```bash
layer-grave-digger demo --out demo-out
```

```text
Demo image: demo-out\demo-image.tar (synthetic values, safe to delete)
4 things need your attention in demo-app:latest (1 critical, 3 high).
Input: demo-out\demo-image.tar detected as docker save tarball (legacy layout); image=demo-app:latest; layers=4; files seen=8; in final view=6; deleted from final view=2.
Scores are shown per finding as base points for the strongest detector plus exposure points; inputs are listed on each finding.

[CRITICAL] VISIBLE-SECRET score=85 - Secret still visible in the final image
  What: A recognised secret is present in the final filesystem view of the image.
  Why: Anyone who can pull or run the image can read the file or value directly, with no layer archaeology needed.
  Evidence:
    - layer 2 (sha256:5b6bc65ca9b5) app/id_rsa:1  detector=private-key  value=--******-- (len 31, sha256:8bcac790)  still visible in the final image
      created by: /bin/sh -c #(nop) COPY app /app
  Score inputs: base 50 (private-key); still in final image +25; secret-named path or key +10; total 85; detectors: private-key
  Next step: Remove the secret from the image, rotate it, and deliver it at runtime instead (secret mount or orchestrator secret store). See the fix snippet at the end of the report.

[HIGH] DELETED-SECRET score=70 - Secret in a deleted layer, still in the image
  What: A recognised secret was added in one layer and removed in a later layer (whiteout, opaque directory, or overwrite).
  Why: Deleting a file in a later layer only hides it in the final filesystem. Anyone who can pull the image can unpack the earlier layer and read the secret.
  Evidence:
    - layer 1 (sha256:6d67b47cc46d) app/.env:2  detector=aws-access-key-id  value=AK******5R (len 20, sha256:3c776653)  deleted by a whiteout in layer 3
      created by: /bin/sh -c #(nop) COPY app/.env root/.npmrc /app/
    - layer 1 (sha256:6d67b47cc46d) app/.env:3  detector=secret-assignment  value=De******23 (len 21, sha256:adacbf45)  deleted by a whiteout in layer 3
      created by: /bin/sh -c #(nop) COPY app/.env root/.npmrc /app/
  Score inputs: base 40 (aws-access-key-id); in a layer of the shipped image (deleted later, still extractable) +20; secret-named path or key +10; total 70; detectors: aws-access-key-id, secret-assignment
  Next step: Rotate or revoke the credential now, then rebuild without it: multi-stage build, BuildKit secret mount, and .dockerignore entries (snippet at the end of the report). Old images already distributed still contain it.

[HIGH] DELETED-SECRET score=70 - Secret in a deleted layer, still in the image
  What: A recognised secret was added in one layer and removed in a later layer (whiteout, opaque directory, or overwrite).
  Why: Deleting a file in a later layer only hides it in the final filesystem. Anyone who can pull the image can unpack the earlier layer and read the secret.
  Evidence:
    - layer 1 (sha256:6d67b47cc46d) root/.npmrc:1  detector=npm-token  value=np******Cd (len 34, sha256:610f0136)  deleted by a whiteout in layer 3
      created by: /bin/sh -c #(nop) COPY app/.env root/.npmrc /app/
  Score inputs: base 40 (npm-token); in a layer of the shipped image (deleted later, still extractable) +20; secret-named path or key +10; total 70; detectors: npm-token
  Next step: Rotate or revoke the credential now, then rebuild without it: multi-stage build, BuildKit secret mount, and .dockerignore entries (snippet at the end of the report). Old images already distributed still contain it.

[HIGH] HISTORY-SECRET score=60 - Secret in image history or config metadata
  What: A secret-shaped value appears in the image config: a history created_by command, a config Env value, or a label.
  Why: Image history and config travel with every copy of the image and are readable with docker history/inspect or by unpacking the config blob. ARG and ENV values used at build time are recorded there even when the build step later deletes files.
  Evidence:
    - config.Env SERVICE_PASSWORD  detector=secret-assignment  value=De******11 (len 21, sha256:648668f8)  recorded in image config/history
      created by: ENV SERVICE_PASSWORD
  Score inputs: base 30 (secret-assignment); in image history/config, travels with every copy +20; secret-named path or key +10; total 60; detectors: secret-assignment
  Next step: Never pass secrets via ARG or ENV. Use a BuildKit secret mount (--mount=type=secret) or inject at runtime, rotate the exposed value, and rebuild: old images keep the old history.

Fix starting point (adapt it; rotate exposed values first):
# Fix starting point - adapt to your build, then rotate anything exposed.
# 1) Keep credential files out of the build context (.dockerignore):
#  current findings touch: /app/id_rsa
#  current findings touch: /app/.env
#  current findings touch: /root/.npmrc
**/.env
**/.npmrc
**/.pypirc
**/.netrc
**/.git-credentials
**/id_rsa
**/id_ed25519
**/kubeconfig
**/.docker/config.json

# 2) Deliver secrets at build time only where needed (BuildKit):
# RUN --mount=type=secret,id=npmrc,target=/root/.npmrc npm ci
# RUN --mount=type=secret,id=db_password,env=DB_PASSWORD ./migrate.sh

# 3) Keep secrets out of the final image with a multi-stage build:
FROM node:22 AS builder
WORKDIR /src
RUN --mount=type=secret,id=npmrc,target=/root/.npmrc npm ci && npm run build

FROM gcr.io/distroless/static-debian12
COPY --from=builder /src/dist /app

# Never pass secrets as ARG/ENV values: they are recorded in image history.
# Gate the published image in CI (starting point):
#   docker save myimage:latest -o image.tar
#   pip install layer-grave-digger
#   layer-grave-digger --fail-on high image.tar

Summary: critical=1, high=3, medium=0, low=0, info=0
```

The command exits `1` because the findings reach the default
`--fail-on low`. Note what did not fire in the demo: the
`settings.example` placeholders and the hex build hash in the bundle.

## How each check works

Layer walking comes first. Files are recorded per layer in order.
A `.wh.<name>` member removes that path from the final view; an opaque
`.wh..wh..opq` member hides lower-layer files under its directory; a
re-added path overwrites the earlier occurrence. Only the final view
decides "still visible". Every earlier occurrence stays in the report
evidence, which is the point: deleted is not gone.

Secret detection then runs per text file:

- Known formats: AWS access key ids, GitHub/GitLab/Slack (tokens and
  webhook URLs)/npm/PyPI tokens, Google API keys, private key PEM
  headers, GCP service-account `private_key` fields, bearer tokens,
  basic-auth `curl -u user:pass` pairs, `--password` flag values,
  npm `_authToken` values, JWTs.
- Generic assignments: `password=`, `api_key:`, `aws_secret_access_key=`
  and similar keys, matched on the whole key segment so prefixed names
  such as `OPENAI_API_KEY=` and `POSTGRES_PASSWORD=` fire (quoted JSON
  keys included) while `password_hint=` does not, plus passwords
  embedded in URLs. Placeholder values
  (`changeme`, `your-key-here`, `${VAR}`, `xxxx`, masked values) are
  filtered out. Code that reads a value instead of writing one
  (`os.environ[...]`, `getpass...`, a bare `$VAR`) is ignored.
- Credential files: matched on the whole final path segment, then
  backed by content. A `.env` with only `PORT=8080`, an `.env.example`,
  a public key (`id_rsa.pub`, `public.key`), or a docker `config.json`
  with empty auths does not fire. `.netrc`, kubeconfig, `.git-credentials`, `.npmrc`, `.pypirc`,
  and `.aws/credentials` need a secret-shaped line; ssh key files,
  password databases, and PKCS#12 keystores fire on name plus a
  non-empty body.
- Entropy: tokens of 20+ characters with Shannon entropy at or above
  the threshold (default 4.7) and at least three character classes.
  Hex hashes (32/40/64/128), UUIDs, repeated-character strings, and
  path-like tokens are excluded. At most three entropy hits per file.
- Encoded (only with `--scan-encoded`): base64-looking tokens of 20+
  characters are decoded with the standard library under the same size
  cap. Binary or non-printable decodings are skipped; text that decodes
  cleanly goes through the known-format and generic-assignment
  detectors (no entropy pass on decoded text). Hits are reported as
  `ENCODED-SECRET` with the decoded value as evidence, redacted like
  any other value. At most three per file.

History scanning covers every `history[].created_by`, every
`config.Env` entry, and every config label. A secret-named `Env` or
label key with a non-placeholder value fires even without a known
format, as do `ARG NAME=value` and the `ENV NAME value` space form in
history text. The same value found in both history and `Env` is one
finding with both locations as evidence. Layer instructions shown in
evidence come from the non-empty history entries mapped onto layers in
order; history text itself is redacted in reports unless
`--show-secrets` is given.

Scoring is plain addition, capped at 100: base points for the strongest
detector (private key 50, known cloud/VCS tokens 40-45, basic-auth and
URL passwords 35, generic assignment 30, credential file 25, entropy
15), plus 25 if the secret
is still in the final image, plus 20 if it is only in a shipped layer
or in history/config, plus 10 if the path or key name says secret.
Severity follows the detector, so a high-base deleted secret and a
visible one are both serious; the score orders them.

## Limits

- An extracted folder has no layers or history: only the final
  filesystem can be checked, and the report says so in its notes.
- Archives listing several images analyse the first unless `--image`
  selects one by RepoTag or OCI ref name.
- Binary files are not content-scanned. Sensitive filenames (keystores,
  key files) are still reported by name. Files over the size cap get
  the same name-only treatment, and the notes say how many were skipped.
- Encoded copies are not decoded by default. `--scan-encoded` decodes
  base64-looking tokens only (not split, hex, or encrypted secrets) and
  only when the decoded text is printable and matches a normal detector.
  The entropy pass catches some other encoded blobs; treat an entropy
  hit as "inspect by hand".
- Layer-to-instruction mapping assumes non-empty history entries line
  up with layers in order, as Docker writes them. When counts disagree
  the report notes it and falls back to layer numbers.
- Malformed configs degrade to notes instead of aborting the scan,
  unless the manifest itself is unreadable, which is an exit-2 error.
- Plain, gzip, bzip2 and xz tarballs are supported through the standard
  library `tarfile` module; zstd-compressed archives are not.
- Nothing here proves a found credential is live. Rotation decisions
  stay with the owner.

## Development

```bash
pip install -e ".[dev]"
ruff check .
python -m pytest -q
```

Tests build synthetic legacy and OCI images in-test (whiteout delete,
opaque whiteout, overwrite, gzip layers, traversal members, oversize
files) and never touch the network or a Docker daemon.

## Legal & ethical use

Use this tool only on images you own or are explicitly authorized to
assess, with permission from the image owner. Unauthorized testing may
be illegal in your jurisdiction and can cause harm. The authors accept
no responsibility for misuse.

## Disclaimer

This tool is provided as is, without warranty of any kind. Use it only
for authorized security testing and education on systems you own or
have permission to assess. The author takes no responsibility for
misuse or damage resulting from its use. You are responsible for
having permission and for complying with applicable laws and
regulations.

## License

MIT — see [LICENSE](LICENSE).

---

If layer-grave-digger helped you, please give it a star on GitHub to support the project: https://github.com/kayal-cyber/layer-grave-digger-docker-secrets

Made by [KAYAL](https://github.com/kayal-cyber)
