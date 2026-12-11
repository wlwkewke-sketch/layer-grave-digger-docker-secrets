"""Turn layer occurrences and history into findings with scores.

Scores are arithmetic, not a model. Every finding lists its inputs:
base points for the strongest detector, exposure points for where the
secret ended up, and a bonus when the name itself says "secret".
"""

from __future__ import annotations

from dataclasses import dataclass, field

from layer_grave_digger import detectors
from layer_grave_digger.image import ImageData, Occurrence

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

CHECKS: dict[str, dict[str, str]] = {
    "DELETED-SECRET": {
        "title": "Secret in a deleted layer, still in the image",
        "what": (
            "A recognised secret was added in one layer and removed in a "
            "later layer (whiteout, opaque directory, or overwrite)."
        ),
        "why": (
            "Deleting a file in a later layer only hides it in the final "
            "filesystem. Anyone who can pull the image can unpack the "
            "earlier layer and read the secret."
        ),
        "false_positives": (
            "Placeholders and example values are filtered out. A real "
            "production credential will still fire; rotate it either way."
        ),
        "next_step": (
            "Rotate or revoke the credential now, then rebuild without it: "
            "multi-stage build, BuildKit secret mount, and .dockerignore "
            "entries (snippet at the end of the report). Old images already "
            "distributed still contain it."
        ),
        "references": (
            "Docker docs, BuildKit secrets: "
            "https://docs.docker.com/build/building/secrets/ ; "
            "OWASP Docker Security Cheat Sheet: "
            "https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html ; "
            "CWE-798: https://cwe.mitre.org/data/definitions/798.html"
        ),
    },
    "VISIBLE-SECRET": {
        "title": "Secret still visible in the final image",
        "what": "A recognised secret is present in the final filesystem view of the image.",
        "why": (
            "Anyone who can pull or run the image can read the file or "
            "value directly, with no layer archaeology needed."
        ),
        "false_positives": (
            "Placeholders and example values are filtered out. Test-suite "
            "fixtures that happen to look like tokens can still fire."
        ),
        "next_step": (
            "Remove the secret from the image, rotate it, and deliver it at "
            "runtime instead (secret mount or orchestrator secret store). "
            "See the fix snippet at the end of the report."
        ),
        "references": (
            "Docker docs, BuildKit secrets: "
            "https://docs.docker.com/build/building/secrets/ ; "
            "CWE-798: https://cwe.mitre.org/data/definitions/798.html"
        ),
    },
    "CREDENTIAL-FILE": {
        "title": "Credential file baked into an image layer",
        "what": (
            "A file whose name and contents mark it as a credential store "
            "(.env, .npmrc, .netrc, ssh key file, kubeconfig, docker "
            "config auth, and similar) is present in a layer."
        ),
        "why": (
            "Credential stores are built to hold live tokens and passwords. "
            "Even when no single value matches a known token format yet, "
            "shipping the store ships the credentials inside it."
        ),
        "false_positives": (
            "The rule is content-backed: a benign .env with only PORT=8080, "
            "an .env.example, a public .pub key, or a docker config with no "
            "auth entries does not fire."
        ),
        "next_step": (
            "Keep credential files out of the build context (.dockerignore) "
            "and mount only the one secret a build step needs with "
            "BuildKit. Rotate anything already shipped in an image."
        ),
        "references": (
            "Docker docs, .dockerignore: "
            "https://docs.docker.com/build/building/dockerignore/ ; "
            "CWE-798: https://cwe.mitre.org/data/definitions/798.html"
        ),
    },
    "HISTORY-SECRET": {
        "title": "Secret in image history or config metadata",
        "what": (
            "A secret-shaped value appears in the image config: a history "
            "created_by command, a config Env value, or a label."
        ),
        "why": (
            "Image history and config travel with every copy of the image "
            "and are readable with docker history/inspect or by unpacking "
            "the config blob. ARG and ENV values used at build time are "
            "recorded there even when the build step later deletes files."
        ),
        "false_positives": (
            "Variable references (${VAR}) and placeholder values are "
            "ignored. Public identifiers that match a token shape can fire."
        ),
        "next_step": (
            "Never pass secrets via ARG or ENV. Use a BuildKit secret "
            "mount (--mount=type=secret) or inject at runtime, rotate the "
            "exposed value, and rebuild: old images keep the old history."
        ),
        "references": (
            "Docker docs, BuildKit secrets: "
            "https://docs.docker.com/build/building/secrets/ ; "
            "CWE-798: https://cwe.mitre.org/data/definitions/798.html"
        ),
    },
    "ENCODED-SECRET": {
        "title": "Secret hidden in a base64-encoded value",
        "what": (
            "A base64-looking token in a text file decodes cleanly to text "
            "that a normal secret detector matches. Only reported with "
            "--scan-encoded. The evidence value is the decoded secret, "
            "redacted unless --show-secrets is given."
        ),
        "why": (
            "Base64 is an encoding, not encryption: anyone with the file "
            "can decode it in seconds. Encoding a credential only hides "
            "it from a plain-text scan."
        ),
        "false_positives": (
            "Decoded text must match a known-format or generic-assignment "
            "detector, and binary or non-printable decodings are skipped. "
            "A base64 blob that happens to decode to a password-shaped "
            "string still needs a look by hand."
        ),
        "next_step": (
            "Treat the decoded value as exposed: rotate it, remove the "
            "encoded copy from the image, and deliver the secret at "
            "runtime instead. Rebuild so no layer carries the token."
        ),
        "references": (
            "Docker docs, BuildKit secrets: "
            "https://docs.docker.com/build/building/secrets/ ; "
            "CWE-798: https://cwe.mitre.org/data/definitions/798.html"
        ),
    },
    "ENTROPY-CANDIDATE": {
        "title": "High-entropy string that may be a secret",
        "what": (
            "A long, high-entropy string with no recognised token format "
            "was found in a text file. Hashes, UUIDs, and path-like "
            "strings are excluded before this fires."
        ),
        "why": (
            "Many real API keys and passwords have no public format to "
            "match. A strict entropy pass is a weaker signal than a known "
            "format, so a person still has to confirm what this is."
        ),
        "false_positives": (
            "Encoded blobs, build asset names, and minified data can "
            "cross the threshold. Treat this as 'inspect by hand', not proof."
        ),
        "next_step": (
            "Read the surrounding file. If the value authenticates anything, "
            "rotate it and remove it from the image as with a known secret; "
            "if it is data (a hash, a blob), document why and move on."
        ),
        "references": (
            "OWASP, Secrets Management Cheat Sheet: "
            "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html"
        ),
    },
}


@dataclass
class Evidence:
    layer_index: int | None
    layer_digest: str | None
    path: str | None
    line_no: int | None
    detector: str
    value: str  # raw in memory; reports redact unless --show-secrets
    fingerprint: str
    instruction: str | None = None
    source: str | None = None  # history/config source label
    status_note: str | None = None

    def display_value(self, show_secrets: bool) -> str:
        if show_secrets:
            return self.value
        return detectors.redact_value(self.value)


@dataclass
class Finding:
    code: str
    title: str
    severity: str
    score: int
    score_parts: list[str]
    what: str
    why: str
    next_step: str
    evidence: list[Evidence] = field(default_factory=list)
    detectors: list[str] = field(default_factory=list)
    still_visible: bool = False
    deleted_in_layer: int | None = None

    @property
    def path_label(self) -> str:
        paths = [ev.path for ev in self.evidence if ev.path]
        if paths:
            return paths[0]
        sources = [ev.source for ev in self.evidence if ev.source]
        return sources[0] if sources else "(unknown)"


def _strongest(hits: list[detectors.Hit]) -> tuple[str, str, int]:
    """(detector, severity, points) for the strongest hit in a file."""
    best = ("sensitive-file", "high", 25)
    best_rank = -1
    for hit in hits:
        severity = detectors.DETECTOR_SEVERITY.get(hit.detector, "high")
        points = detectors.DETECTOR_POINTS.get(hit.detector, 25)
        rank = SEVERITY_RANK.get(severity, 3) * 100 + points
        if rank > best_rank:
            best = (hit.detector, severity, points)
            best_rank = rank
    return best


def _score(
    base_points: int,
    base_label: str,
    *,
    still_visible: bool,
    history: bool,
    secret_named: bool,
) -> tuple[int, list[str]]:
    parts = [f"base {base_points} ({base_label})"]
    total = base_points
    if still_visible:
        parts.append("still in final image +25")
        total += 25
    elif history:
        parts.append("in image history/config, travels with every copy +20")
        total += 20
    else:
        parts.append("in a layer of the shipped image (deleted later, still extractable) +20")
        total += 20
    if secret_named:
        parts.append("secret-named path or key +10")
        total += 10
    total = min(total, 100)
    parts.append(f"total {total}")
    return total, parts


def _instruction_for(image: ImageData, layer_index: int) -> str | None:
    if 0 <= layer_index < len(image.layers):
        return image.layers[layer_index].instruction
    return None


def _status_note(image: ImageData, occ: Occurrence) -> str:
    if image.is_visible(occ):
        return "still visible in the final image"
    if occ.deletion_kind == "whiteout":
        return f"deleted by a whiteout in layer {occ.deleted_in_layer}"
    if occ.deletion_kind == "opaque":
        return f"hidden by an opaque whiteout in layer {occ.deleted_in_layer}"
    if occ.deletion_kind == "overwritten":
        return f"overwritten in layer {occ.deleted_in_layer}"
    return "not in the final filesystem view"


def _file_code(
    image: ImageData, occ: Occurrence, categories: set[str]
) -> str:
    if "pattern" in categories or "generic" in categories:
        return "VISIBLE-SECRET" if image.is_visible(occ) else "DELETED-SECRET"
    if "credential" in categories:
        return "CREDENTIAL-FILE"
    if "encoded" in categories:
        return "ENCODED-SECRET"
    return "ENTROPY-CANDIDATE"


def build_findings(image: ImageData) -> list[Finding]:
    merged: dict[tuple, Finding] = {}
    order: list[tuple] = []

    for occ in image.occurrences:
        if not occ.hits:
            continue
        categories: set[str] = set()
        for hit in occ.hits:
            if hit.detector in detectors.PATTERN_DETECTORS:
                categories.add("pattern")
            elif hit.detector in detectors.GENERIC_DETECTORS:
                categories.add("generic")
            elif hit.detector in detectors.CREDENTIAL_DETECTORS:
                categories.add("credential")
            elif hit.detector in detectors.ENTROPY_DETECTORS:
                categories.add("entropy")
            elif hit.detector in detectors.ENCODED_DETECTORS:
                categories.add("encoded")
        if not categories:
            categories.add("credential")
        detector_name, severity, points = _strongest(occ.hits)
        code = _file_code(image, occ, categories)
        visible = image.is_visible(occ)
        secret_named = detectors.has_secretish_key(occ.path) or (
            occ.sensitive is not None
        )
        score, score_parts = _score(
            points,
            detector_name,
            still_visible=visible,
            history=False,
            secret_named=bool(secret_named),
        )
        key = (
            code,
            occ.path,
            tuple(sorted({hit.detector for hit in occ.hits})),
            tuple(sorted({hit.fingerprint for hit in occ.hits})),
        )
        if key not in merged:
            meta = CHECKS[code]
            finding = Finding(
                code=code,
                title=meta["title"],
                severity=severity,
                score=score,
                score_parts=score_parts,
                what=meta["what"],
                why=meta["why"],
                next_step=meta["next_step"],
                detectors=sorted({hit.detector for hit in occ.hits}),
                still_visible=visible,
                deleted_in_layer=occ.deleted_in_layer,
            )
            merged[key] = finding
            order.append(key)
        finding = merged[key]
        instruction = _instruction_for(image, occ.layer_index)
        digest = (
            image.layers[occ.layer_index].short_digest
            if occ.layer_index < len(image.layers)
            else None
        )
        for hit in occ.hits:
            finding.evidence.append(
                Evidence(
                    layer_index=occ.layer_index,
                    layer_digest=digest,
                    path=occ.path,
                    line_no=hit.line_no,
                    detector=hit.detector,
                    value=hit.value,
                    fingerprint=hit.fingerprint,
                    instruction=instruction,
                    status_note=_status_note(image, occ),
                )
            )
        finding.still_visible = finding.still_visible or visible

    findings = [merged[key] for key in order]

    # The same value recorded in both history and config Env (the usual
    # case for an ENV instruction) is one secret, not two findings:
    # merge by fingerprint and list every source as evidence.
    history_merged: dict[tuple, Finding] = {}
    for source in image.history_sources:
        hits = detectors.scan_value(source.text)
        # Env/label entries arrive as KEY=value: a secret-named key with a
        # non-placeholder value is evidence even without a known format.
        secret_named = detectors.has_secretish_key(source.text.split("=", 1)[0])
        if (
            not hits
            and secret_named
            and source.label.startswith(("config.Env", "config.Labels"))
        ):
            value = source.text.split("=", 1)[1] if "=" in source.text else ""
            if value and not detectors.is_placeholder(value):
                hits = [detectors.Hit("secret-assignment", value)]
        if not hits:
            continue
        detector_name, severity, points = _strongest(hits)
        score, score_parts = _score(
            points,
            detector_name,
            still_visible=False,
            history=True,
            secret_named=secret_named,
        )
        merge_key = (
            "HISTORY-SECRET",
            tuple(sorted({hit.fingerprint for hit in hits})),
        )
        finding = history_merged.get(merge_key)
        if finding is None:
            meta = CHECKS["HISTORY-SECRET"]
            finding = Finding(
                code="HISTORY-SECRET",
                title=meta["title"],
                severity=severity,
                score=score,
                score_parts=score_parts,
                what=meta["what"],
                why=meta["why"],
                next_step=meta["next_step"],
                detectors=sorted({hit.detector for hit in hits}),
                still_visible=False,
            )
            history_merged[merge_key] = finding
        else:
            finding.detectors = sorted(
                set(finding.detectors) | {hit.detector for hit in hits}
            )
            if SEVERITY_RANK.get(severity, 0) > SEVERITY_RANK.get(
                finding.severity, 0
            ) or (
                severity == finding.severity and score > finding.score
            ):
                finding.severity = severity
                finding.score = score
                finding.score_parts = score_parts
        for hit in hits:
            finding.evidence.append(
                Evidence(
                    layer_index=None,
                    layer_digest=None,
                    path=None,
                    line_no=hit.line_no,
                    detector=hit.detector,
                    value=hit.value,
                    fingerprint=hit.fingerprint,
                    instruction=source.instruction,
                    source=source.label,
                    status_note="recorded in image config/history",
                )
            )
    findings.extend(history_merged.values())

    findings.sort(
        key=lambda f: (
            -SEVERITY_RANK.get(f.severity, 0),
            -f.score,
            f.code,
            f.path_label,
        )
    )
    return findings


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    return counts


def verdict_line(image: ImageData, findings: list[Finding]) -> str:
    name = image.image_name or image.input_path
    if not findings:
        return (
            f"Nothing needs your attention in {name}: no secrets found in "
            f"{len(image.layers)} layer(s)."
        )
    counts = severity_counts(findings)
    bits = [
        f"{counts[level]} {level}"
        for level in ("critical", "high", "medium", "low", "info")
        if counts.get(level)
    ]
    noun = "thing" if len(findings) == 1 else "things"
    return (
        f"{len(findings)} {noun} need your attention in {name} "
        f"({', '.join(bits)})."
    )
