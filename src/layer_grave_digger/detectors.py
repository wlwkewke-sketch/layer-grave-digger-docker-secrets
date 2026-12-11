"""Secret detectors for file contents and image metadata.

High-signal formats are matched first. Generic assignments and credential
files need a non-placeholder value, so example config does not fire. Entropy
is a separate, deliberately strict pass for values with no known shape.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import math
import re
from dataclasses import dataclass, field

# detector name -> (regex, severity, base score points)
# Severity and points feed the explainable finding score; see findings.py.
PATTERNS: dict[str, tuple[re.Pattern[str], str, int]] = {
    "aws-access-key-id": (
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        "high",
        40,
    ),
    "github-token": (
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
        "critical",
        45,
    ),
    "gitlab-token": (
        re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b"),
        "critical",
        45,
    ),
    "slack-token": (
        re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"),
        "critical",
        45,
    ),
    "slack-webhook": (
        re.compile(
            r"https://hooks\.slack\.com/services/T[A-Za-z0-9]{8,}"
            r"/B[A-Za-z0-9]{8,}/[A-Za-z0-9]{16,}"
        ),
        "critical",
        45,
    ),
    "npm-token": (
        re.compile(r"\bnpm_[A-Za-z0-9]{30,}\b"),
        "high",
        40,
    ),
    "pypi-token": (
        re.compile(r"\bpypi-[A-Za-z0-9_\-]{20,}\b"),
        "high",
        40,
    ),
    "google-api-key": (
        re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
        "high",
        40,
    ),
    "private-key": (
        re.compile(r"-----BEGIN\s+[A-Z ]*?PRIVATE KEY-----"),
        "critical",
        50,
    ),
    "gcp-service-account-key": (
        re.compile(r'"private_key"\s*:\s*"([^"]{8,})"'),
        "critical",
        45,
    ),
    "bearer-token": (
        re.compile(r"(?i)\bauthorization\s*:\s*bearer\s+([A-Za-z0-9._\-]{12,})"),
        "high",
        40,
    ),
    "basic-auth": (
        re.compile(r"(?i)(?:^|[\s;&|])(?:-u|--user)(?:=|\s+)?[^\s:;|\"']+:([^\s;|\"']{4,})"),
        "high",
        35,
    ),
    "cli-password": (
        re.compile(r"(?i)\s--password(?:=|\s+)([^\s\"']{4,})"),
        "high",
        35,
    ),
    "npm-auth-token": (
        re.compile(r"(?i)(?:_authToken|_auth)\s*=\s*([^\s]{8,})"),
        "high",
        40,
    ),
    "jwt": (
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        "medium",
        30,
    ),
}

# Group 1 is the optional quote, group 2 the whole key token, groups 3-5
# the value. The key is validated by segment afterwards (see
# _secret_named_key): this catches prefixed keys such as
# OPENAI_API_KEY= and POSTGRES_PASSWORD= without firing on
# password_hint= or token_type=. Placeholder values are filtered out too.
# The key is length-bounded and must start a token (not preceded by a
# letter, underscore or dash): without both, the regex engine rescans a
# long token (a minified line, a base64 blob) from every offset, which is
# quadratic on multi-MB single-line files. Real assignment keys are far
# shorter than 128 characters. A preceding digit does not block the match,
# so a key starting after digits (123password=...) still works.
_GENERIC_RE = re.compile(
    r"(?i)(?<![A-Za-z_-])([\"']?)([A-Za-z_][A-Za-z0-9_-]{0,127})\1\s*[:=](?![=>])\s*"
    r"(?:\"([^\"]{4,})\"|'([^']{4,})'|([^\s,;\"'\]}]{4,}))"
)
_URL_PASSWORD_RE = re.compile(r"://[^/\s:@]+:([^@/\s]{4,})@")
# Broad assignment shapes, used only for image metadata (history/Env/labels)
# and for redacting free text. Not used on file contents, where code that
# reads a variable would otherwise look like an assignment of a literal.
_ASSIGN_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*\"?([^\s\"',;]{6,})\"?")
_ENV_SPACE_RE = re.compile(r"(?i)\bENV\s+([A-Za-z_][A-Za-z0-9_]*)\s+([^\s\"',;]{6,})")

_SECRET_SEGMENTS = {
    "password",
    "passwd",
    "pwd",
    "secret",
    "secrets",
    "token",
    "tokens",
    "credential",
    "credentials",
    "apikey",
    "private",
}
_SECRET_PAIRS = {("api", "key"), ("access", "key"), ("auth", "token"), ("private", "key")}
_REFERENCE_MARKS = (
    "environ",
    "getenv",
    "getpass",
    "process.env",
    "os.getenv",
    "input(",
    "config[",
    "settings.",
    "settings[",
)

_PLACEHOLDER_WORDS = (
    "example",
    "changeme",
    "change-me",
    "change_me",
    "your-",
    "your_",
    "placeholder",
    "redacted",
    "dummy",
    "sample",
    "todo",
    "not-a-real",
    "notreal",
    "null",
    "none",
)
_PLACEHOLDER_EXACT = {
    "",
    "true",
    "false",
    "yes",
    "no",
    "on",
    "off",
}


# Hits whose value is already a description, not secret material.
DESCRIPTIVE_DETECTORS = {
    "sensitive-file",
    "netrc-password",
    "git-credentials-url",
    "kubeconfig-secret",
    "env-file-secret",
    "credential-file-secret",
}


@dataclass(frozen=True)
class Hit:
    detector: str
    value: str
    line_no: int | None = None

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(self.value.encode("utf-8", "ignore")).hexdigest()[:8]

    def display_value(self, show_secrets: bool) -> str:
        if show_secrets or self.detector in DESCRIPTIVE_DETECTORS:
            return self.value
        return redact_value(self.value)


def redact_value(value: str) -> str:
    if len(value) <= 8:
        masked = "*" * len(value)
    else:
        masked = value[:2] + "*" * 6 + value[-2:]
    return f"{masked} (len {len(value)}, sha256:{Hit('', value).fingerprint})"


def is_placeholder(value: str) -> bool:
    text = value.strip().strip("\"'`,;").lower()
    if text.startswith("$"):
        return True
    if text in _PLACEHOLDER_EXACT:
        return True
    if any(word in text for word in _PLACEHOLDER_WORDS):
        return True
    if any(mark in text for mark in ("<", ">", "${", "{{", "**", "...")):
        return True
    if re.fullmatch(r"x+|0+|1+|\.+|_+|-+", text):
        return True
    if len(text) >= 4 and len(set(text)) == 1:
        return True
    return False


def _is_reference_value(value: str) -> bool:
    """Values that are code/env lookups, not literals: os.environ[...],
    getpass.getpass(), config["key"], $VAR, a bare function call, a call
    whose quoted argument truncated the capture (vault.read(), or a
    dotted attribute chain such as self.config.password."""
    text = value.strip().strip("\"'")
    if text.startswith("$"):
        return True
    low = text.lower()
    if any(mark in low for mark in _REFERENCE_MARKS):
        return True
    if re.fullmatch(r"[A-Za-z_][\w.]*\([^)]*\)", text):
        return True
    if re.fullmatch(r"[A-Za-z_][\w.]*\(", text):
        return True
    return bool(re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+", text))


def _generic_value(match: re.Match[str]) -> str:
    for group in (3, 4, 5):
        value = match.group(group)
        if value is not None:
            return value
    return ""


def _key_segments(name: str) -> list[str]:
    tokens: list[str] = []
    for chunk in re.split(r"[^A-Za-z0-9]+", name):
        if not chunk:
            continue
        tokens.extend(
            found.group(0).lower()
            for found in re.finditer(
                r"[A-Z]+(?=[A-Z][a-z])|[A-Z][a-z]+|[a-z]+|[0-9]+|[A-Z]+", chunk
            )
        )
    return tokens


_SECRET_TERMINAL = {
    "password",
    "passwd",
    "pwd",
    "passphrase",
    "secret",
    "token",
    "credentials",
    "apikey",
}
# Concatenated ALL-CAPS names (DBPASSWORD, PGPASSWORD, GITHUBTOKEN) have no
# segment boundary to anchor on, so the compact name is checked by suffix.
_SECRET_SUFFIXES = (
    "password",
    "passwd",
    "passphrase",
    "apikey",
    "secretkey",
    "accesskey",
    "privatekey",
    "accesstoken",
    "authtoken",
    "clientsecret",
    "databaseurl",
    "credentials",
    "secret",
    "token",
    "pwd",
)


def _secret_named_key(name: str) -> bool:
    """True when *name* itself says the value is a secret.

    Anchored on the last segment (SERVICE_PASSWORD, API_TOKEN), a closing
    pair (API_KEY, SECRET_KEY), a *_VALUE tail, or a compact suffix for
    concatenated names. TOKEN_TYPE and PASSWORD_POLICY describe a secret
    without being one, so they do not count.
    """
    segments = _key_segments(name)
    while segments and segments[-1].isdigit():
        segments.pop()
    if not segments:
        return False
    compact = re.sub(r"[^a-z0-9]", "", name.lower()).rstrip("0123456789")
    if compact.endswith(_SECRET_SUFFIXES):
        return True
    last = segments[-1]
    if last in _SECRET_TERMINAL:
        return True
    if len(segments) > 1:
        prev = segments[-2]
        if last == "key" and prev in {"api", "access", "secret", "private"}:
            return True
        if last == "value" and (prev in _SECRET_TERMINAL or prev == "key"):
            return True
    return False


def has_secretish_key(name: str) -> bool:
    """Whole-segment check: AUTHOR and API_URL are not secret-named,
    SERVICE_PASSWORD and API_TOKEN are. Paths keep the looser any-segment
    rule: a secret-named directory is only a +10 score input there."""
    if "/" in name or "\\" in name:
        tokens = _key_segments(name)
        if any(
            token in _SECRET_SEGMENTS or token.startswith(("password", "passwd"))
            for token in tokens
        ):
            return True
        if any(pair in _SECRET_PAIRS for pair in zip(tokens, tokens[1:])):
            return True
        return any(
            _secret_named_key(part) for part in re.split(r"[/\\]+", name) if part
        )
    return _secret_named_key(name)


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    total = len(value)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


_TOKEN_RE = re.compile(r"[A-Za-z0-9_+\-/=!$#@%&*]{20,160}")
_HEX_HASH_RE = re.compile(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}|[0-9a-fA-F]{128}")
_UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)


def _char_classes(value: str) -> int:
    classes = 0
    if any(c.islower() for c in value):
        classes += 1
    if any(c.isupper() for c in value):
        classes += 1
    if any(c.isdigit() for c in value):
        classes += 1
    if any(not c.isalnum() for c in value):
        classes += 1
    return classes


def entropy_hits(text: str, threshold: float, found_values: set[str]) -> list[Hit]:
    hits: list[Hit] = []
    seen: set[str] = set()
    for line_no, line in enumerate(text.splitlines(), start=1):
        if len(hits) >= 3:
            break
        for token in _TOKEN_RE.findall(line):
            if len(hits) >= 3:
                break
            if token in seen or token in found_values:
                continue
            if any(value and (value in token or token in value) for value in found_values):
                continue
            seen.add(token)
            if _HEX_HASH_RE.fullmatch(token) or _UUID_RE.search(token):
                continue
            if token.startswith(("/", ".", "-", "http")):
                continue
            if "/" in token and "." in token:
                continue  # path-like, not a credential
            if len(set(token)) < 8 or _char_classes(token) < 3:
                continue
            if is_placeholder(token):
                continue
            if shannon_entropy(token) >= threshold:
                hits.append(Hit("high-entropy-string", token, line_no))
    return hits


_EXCLUDED_BASENAMES = {
    ".env.example",
    ".env.sample",
    ".env.dist",
    ".env.template",
    ".env.test",
}
_EXCLUDED_SUFFIXES = (".example", ".sample", ".dist", ".template", ".pub")
_KEYFILE_STEMS = {"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"}


def sensitive_kind(path: str) -> str | None:
    """Return the kind of credential file at *path*, or None.

    Matching is on the whole final path segment, never a substring, so
    ``not-id_rsa`` notes and ``id_rsa.pub`` public keys do not count.
    """
    parts = [part for part in path.replace("\\", "/").split("/") if part not in ("", ".")]
    if not parts:
        return None
    base = parts[-1].lower()
    if base in _EXCLUDED_BASENAMES or base.endswith(_EXCLUDED_SUFFIXES):
        return None
    if base == ".env" or base.startswith(".env."):
        return "env-file"
    if base in _KEYFILE_STEMS:
        return "ssh-private-key-file"
    if base in ("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"):
        return "ssh-private-key-file"
    if base == ".netrc":
        return "netrc-file"
    if base == ".git-credentials":
        return "git-credentials-file"
    if base == ".npmrc":
        return "npmrc-file"
    if base == ".pypirc":
        return "pypirc-file"
    if base == "kubeconfig" or (".kube" in parts and base == "config"):
        return "kubeconfig-file"
    if len(parts) >= 2 and parts[-2] == ".docker" and base == "config.json":
        return "docker-config-file"
    if len(parts) >= 2 and parts[-2] == ".aws" and base == "credentials":
        return "aws-credentials-file"
    if base in ("shadow", ".htpasswd", "htpasswd"):
        return "password-database-file"
    if base.endswith((".p12", ".pfx")):
        return "pkcs12-keystore"
    if base.endswith(".key"):
        if "public" in re.split(r"[^a-z0-9]+", base):
            return None
        return "key-file"
    if base == "credentials" and ".aws" in parts:
        return "aws-credentials-file"
    return None


def _generic_hits_in_line(line: str, line_no: int) -> list[Hit]:
    hits: list[Hit] = []
    # No separator anywhere means no generic assignment can match; skip the
    # regex entirely on long separator-free token lines.
    generic_matches = _GENERIC_RE.finditer(line) if ("=" in line or ":" in line) else []
    for match in generic_matches:
        key, value = match.group(2), _generic_value(match).strip()
        if not _secret_named_key(key):
            continue
        if is_placeholder(value) or _is_reference_value(value):
            continue
        if _URL_PASSWORD_RE.search(value):
            # The embedded password is reported by the URL pass below;
            # counting the whole URL as well would double-report it.
            continue
        detector = (
            "aws-secret-access-key"
            if "aws" in key.lower() and "secret" in key.lower()
            else "secret-assignment"
        )
        hits.append(Hit(detector, value, line_no))
    for match in _URL_PASSWORD_RE.finditer(line):
        value = match.group(1)
        if not is_placeholder(value):
            hits.append(Hit("url-password", value, line_no))
    return hits


def _credential_marker_hits(path: str, text: str, kind: str | None) -> list[Hit]:
    """Content-backed marker for a sensitive filename.

    A benign ``.env`` with only ``PORT=8080`` or a docker ``config.json``
    with no auth entries must not fire on the name alone.
    """
    if kind is None:
        return []
    lines = text.splitlines()

    def first_line(predicate) -> int | None:
        for idx, line in enumerate(lines, start=1):
            if predicate(line):
                return idx
        return None

    if kind == "env-file":
        for idx, line in enumerate(lines, start=1):
            if _generic_hits_in_line(line, idx) or _URL_PASSWORD_RE.search(line):
                return [Hit("env-file-secret", "secret assignment in .env file", idx)]
        return []
    if kind == "netrc-file":
        idx = first_line(
            lambda ln: bool(re.search(r"(?i)\bpassword\s+\S+", ln))
            and not is_placeholder(re.search(r"(?i)\bpassword\s+(\S+)", ln).group(1))  # type: ignore[union-attr]
        )
        return [Hit("netrc-password", "password line present", idx)] if idx else []
    if kind == "git-credentials-file":
        idx = first_line(
            lambda ln: bool(
                re.search(r"://[^:\s/@]+:([^@\s]+)@", ln)
                and not is_placeholder(re.search(r"://[^:\s/@]+:([^@\s]+)@", ln).group(1))  # type: ignore[union-attr]
            )
        )
        return [Hit("git-credentials-url", "credential URL present", idx)] if idx else []
    if kind == "kubeconfig-file":
        for idx, line in enumerate(lines, start=1):
            match = re.search(r"(?i)\b(?:client-key-data|token|password)\s*:\s*(\S+)", line)
            if match and not is_placeholder(match.group(1).strip("\"'")):
                return [Hit("kubeconfig-secret", "kubeconfig secret field present", idx)]
        return []
    if kind == "docker-config-file":
        if re.search(r'"(?:auth|identitytoken)"\s*:\s*"([^"]+)"', text):
            match = re.search(r'"(?:auth|identitytoken)"\s*:\s*"([^"]+)"', text)
            if match and not is_placeholder(match.group(1)):
                return [Hit("docker-config-auth", match.group(1), None)]
        return []
    if kind in ("npmrc-file", "pypirc-file", "aws-credentials-file"):
        # The pattern/generic passes already produce hits for these; the
        # marker only matters if a value shape slipped past both.
        for idx, line in enumerate(lines, start=1):
            if _generic_hits_in_line(line, idx):
                return [Hit("credential-file-secret", "secret assignment in credential file", idx)]
        return []
    if kind in (
        "ssh-private-key-file",
        "password-database-file",
        "pkcs12-keystore",
        "key-file",
    ):
        # A non-empty key/password file is worth reporting on its own
        # shape even when no header line is present (e.g. raw key
        # material or a binary keystore that decoded to noise).
        if text.strip():
            return [Hit("sensitive-file", f"{kind} ({path})", None)]
        return []
    return []


_ENCODED_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{20,}={0,2}")


def encoded_hits(text: str, found_values: set[str]) -> list[Hit]:
    """Base64-looking tokens whose decoded text a normal detector matches.

    Opt-in only (``--scan-encoded``): decoding every long token in every
    file is noisy and slow. A candidate must decode cleanly to printable
    text and match a known-format or generic-assignment detector there;
    the entropy pass does not run on decoded text. The hit value is the
    decoded secret, so its fingerprint matches the same secret found in
    plain text, and reports redact it like any other value.
    """
    hits: list[Hit] = []
    seen: set[tuple[str, int | None]] = set()
    for line_no, line in enumerate(text.splitlines(), start=1):
        if len(hits) >= 3:
            break
        for match in _ENCODED_TOKEN_RE.finditer(line):
            if len(hits) >= 3:
                break
            token = match.group(0)
            if token in found_values:
                continue
            if _HEX_HASH_RE.fullmatch(token) or _UUID_RE.search(token):
                continue
            standard = token.translate(str.maketrans("-_", "+/"))
            if len(standard) % 4 == 1:
                continue
            padded = standard + "=" * (-len(standard) % 4)
            try:
                decoded = base64.b64decode(padded, validate=True)
            except (binascii.Error, ValueError):
                continue
            if len(decoded) < 8 or b"\x00" in decoded[:8192]:
                continue
            try:
                decoded_text = decoded.decode("utf-8")
            except UnicodeDecodeError:
                continue
            sample = decoded_text[:8192]
            printable = sum(
                1 for ch in sample if ch in "\t\n\r" or 32 <= ord(ch) < 127
            )
            if not sample or printable / len(sample) <= 0.85:
                continue
            inner = scan_text(
                "encoded-content",
                decoded_text,
                include_entropy=False,
                include_encoded=False,
            )
            for inner_hit in inner.hits:
                key = (inner_hit.value, line_no)
                if key in seen or inner_hit.value in found_values:
                    continue
                seen.add(key)
                hits.append(Hit("base64-encoded-secret", inner_hit.value, line_no))
                if len(hits) >= 3:
                    break
    return hits


@dataclass
class ScanResult:
    hits: list[Hit] = field(default_factory=list)
    sensitive: str | None = None


def scan_text(
    path: str,
    text: str,
    *,
    entropy_threshold: float = 4.7,
    include_entropy: bool = True,
    include_encoded: bool = False,
) -> ScanResult:
    """Scan one text blob. *path* is only used for credential-file rules."""
    hits: list[Hit] = []
    found_values: set[str] = set()
    for line_no, line in enumerate(text.splitlines(), start=1):
        for name, (pattern, _severity, _points) in PATTERNS.items():
            for match in pattern.finditer(line):
                value = match.group(1) if match.groups() else match.group(0)
                if value and not is_placeholder(value):
                    hits.append(Hit(name, value, line_no))
                    found_values.add(value)
        for hit in _generic_hits_in_line(line, line_no):
            hits.append(hit)
            found_values.add(hit.value)
    kind = sensitive_kind(path)
    if not hits:
        # A credential-file marker is the fallback label when no known
        # format matched; adding it on top only duplicates evidence.
        for hit in _credential_marker_hits(path, text, kind):
            if hit.detector not in {h.detector for h in hits}:
                hits.append(hit)
    if include_encoded:
        hits.extend(encoded_hits(text, found_values))
    if include_entropy:
        hits.extend(entropy_hits(text, entropy_threshold, found_values))
    # Same value on the same line can match two patterns (an npm token in
    # an _authToken= line, for instance). Keep the strongest label only.
    strongest: dict[tuple[str, int | None], Hit] = {}
    for hit in hits:
        key = (hit.value, hit.line_no)
        current = strongest.get(key)
        if current is None or DETECTOR_POINTS.get(hit.detector, 0) > DETECTOR_POINTS.get(
            current.detector, 0
        ):
            strongest[key] = hit
    hits = list(strongest.values())
    if len(hits) > 20:
        # Keep the strongest detectors, not just the earliest lines, so a
        # critical token at the end of a noisy file is never dropped.
        hits = sorted(
            hits,
            key=lambda h: (-DETECTOR_POINTS.get(h.detector, 0), h.line_no or 0),
        )[:20]
    hits = sorted(hits, key=lambda h: (h.line_no or 0, h.detector))
    return ScanResult(hits=hits, sensitive=kind)


def scan_value(value: str) -> list[Hit]:
    """Scan a single metadata value (history command, Env entry, label).

    Known formats and the generic key list run first. If nothing matched,
    a secret-named key with a plain literal value (``ARG MY_SECRET_TOKEN=x``,
    the ``ENV KEY value`` space form) is still evidence in metadata, where
    a literal never belongs. References ($VAR, env lookups) are not.
    """
    result = scan_text("metadata", value, include_entropy=False)
    if result.hits:
        return result.hits
    hits: list[Hit] = []
    seen: set[str] = set()
    for pattern in (_ASSIGN_RE, _ENV_SPACE_RE):
        for match in pattern.finditer(value):
            key, found = match.group(1), match.group(2).strip("\"'")
            if found in seen or not has_secretish_key(key):
                continue
            if is_placeholder(found) or _is_reference_value(found):
                continue
            seen.add(found)
            hits.append(Hit("secret-assignment", found, 1))
    return hits


def _replace_group(match: re.Match[str], group: int, value: str) -> str:
    start, _end = match.span(group)
    whole = match.group(0)
    rel = start - match.start()
    return whole[:rel] + redact_value(value) + whole[rel + len(value):]


def redact_text(text: str, show_secrets: bool) -> str:
    """Redact known secret shapes inside free text (e.g. a history line).

    Every pass is a ``re.sub`` so replacements never shift the spans of
    matches that are still to come.
    """
    if show_secrets:
        return text
    redacted = text
    for _name, (pattern, _sev, _pts) in PATTERNS.items():
        def _sub(match: re.Match[str]) -> str:
            value = match.group(1) if match.groups() else match.group(0)
            if match.groups() and match.group(1) is not None:
                return _replace_group(match, 1, value)
            return redact_value(value)

        redacted = pattern.sub(_sub, redacted)

    def _generic_sub(match: re.Match[str]) -> str:
        if not _secret_named_key(match.group(2)):
            return match.group(0)
        for group in (3, 4, 5):
            value = match.group(group)
            if value is not None:
                if is_placeholder(value) or _is_reference_value(value):
                    return match.group(0)
                return _replace_group(match, group, value)
        return match.group(0)

    redacted = _GENERIC_RE.sub(_generic_sub, redacted)

    def _url_sub(match: re.Match[str]) -> str:
        value = match.group(1)
        if is_placeholder(value):
            return match.group(0)
        return _replace_group(match, 1, value)

    redacted = _URL_PASSWORD_RE.sub(_url_sub, redacted)

    def _assign_sub(match: re.Match[str]) -> str:
        key, value = match.group(1), match.group(2)
        if not has_secretish_key(key):
            return match.group(0)
        if is_placeholder(value) or _is_reference_value(value):
            return match.group(0)
        return _replace_group(match, 2, value)

    redacted = _ASSIGN_RE.sub(_assign_sub, redacted)
    redacted = _ENV_SPACE_RE.sub(_assign_sub, redacted)
    return redacted


# Detector categories used to pick a finding code.
PATTERN_DETECTORS = set(PATTERNS) | {"aws-secret-access-key", "url-password"}
GENERIC_DETECTORS = {"secret-assignment"}
CREDENTIAL_DETECTORS = {
    "env-file-secret",
    "netrc-password",
    "git-credentials-url",
    "kubeconfig-secret",
    "docker-config-auth",
    "credential-file-secret",
    "sensitive-file",
}
ENTROPY_DETECTORS = {"high-entropy-string"}
ENCODED_DETECTORS = {"base64-encoded-secret"}

DETECTOR_SEVERITY: dict[str, str] = {
    name: severity for name, (_pat, severity, _pts) in PATTERNS.items()
}
DETECTOR_SEVERITY.update(
    {
        "aws-secret-access-key": "critical",
        "secret-assignment": "high",
        "url-password": "high",
        "high-entropy-string": "medium",
        "env-file-secret": "high",
        "netrc-password": "high",
        "git-credentials-url": "high",
        "kubeconfig-secret": "high",
        "docker-config-auth": "high",
        "credential-file-secret": "high",
        "sensitive-file": "high",
        "base64-encoded-secret": "medium",
    }
)
DETECTOR_POINTS: dict[str, int] = {
    name: points for name, (_pat, _sev, points) in PATTERNS.items()
}
DETECTOR_POINTS.update(
    {
        "aws-secret-access-key": 45,
        "secret-assignment": 30,
        "url-password": 35,
        "high-entropy-string": 15,
        "env-file-secret": 25,
        "netrc-password": 25,
        "git-credentials-url": 25,
        "kubeconfig-secret": 25,
        "docker-config-auth": 25,
        "credential-file-secret": 25,
        "sensitive-file": 25,
        "base64-encoded-secret": 20,
    }
)
