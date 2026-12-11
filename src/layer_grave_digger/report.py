"""Human, JSON, and HTML reports. Secrets are redacted unless asked not to."""

from __future__ import annotations

import hashlib
import html
import json

from layer_grave_digger import __version__, detectors
from layer_grave_digger.findings import (
    CHECKS,
    Finding,
    severity_counts,
    verdict_line,
)
from layer_grave_digger.image import ImageData

ANSI = {
    "critical": "\033[31m",
    "high": "\033[91m",
    "medium": "\033[33m",
    "low": "\033[36m",
    "info": "\033[37m",
}
RESET = "\033[0m"


def _one_line(text: str) -> str:
    """One printable line: control characters (newlines, ANSI escapes in
    a hostile path or instruction) become ``?`` so report text cannot
    spoof extra lines or terminal sequences."""
    return "".join("?" if ord(char) < 32 or ord(char) == 127 else char for char in text)


def build_fix_snippet(findings: list[Finding]) -> str:
    """A labelled starting-point fix, built from the actual findings."""
    ignore_paths: list[str] = []
    for finding in findings:
        for ev in finding.evidence:
            if ev.path:
                # Paths land in comment lines of a snippet people paste
                # into builds; a newline in one must not become a new,
                # uncommented line.
                candidate = _one_line("/" + ev.path.lstrip("/"))
                if candidate not in ignore_paths:
                    ignore_paths.append(candidate)
    lines = [
        "# Fix starting point - adapt to your build, then rotate anything exposed.",
        "# 1) Keep credential files out of the build context (.dockerignore):",
    ]
    if ignore_paths:
        lines.extend(f"#  current findings touch: {path}" for path in ignore_paths[:12])
    lines.extend(
        [
            "**/.env",
            "**/.npmrc",
            "**/.pypirc",
            "**/.netrc",
            "**/.git-credentials",
            "**/id_rsa",
            "**/id_ed25519",
            "**/kubeconfig",
            "**/.docker/config.json",
            "",
            "# 2) Deliver secrets at build time only where needed (BuildKit):",
            "# RUN --mount=type=secret,id=npmrc,target=/root/.npmrc npm ci",
            "# RUN --mount=type=secret,id=db_password,env=DB_PASSWORD ./migrate.sh",
            "",
            "# 3) Keep secrets out of the final image with a multi-stage build:",
            "FROM node:22 AS builder",
            "WORKDIR /src",
            "RUN --mount=type=secret,id=npmrc,target=/root/.npmrc npm ci && npm run build",
            "",
            "FROM gcr.io/distroless/static-debian12",
            "COPY --from=builder /src/dist /app",
            "",
            "# Never pass secrets as ARG/ENV values: they are recorded in image history.",
            "# Gate the published image in CI (starting point):",
            "#   docker save myimage:latest -o image.tar",
            "#   pip install layer-grave-digger",
            "#   layer-grave-digger --fail-on high image.tar",
        ]
    )
    return "\n".join(lines) + "\n"


def _evidence_line(finding: Finding, ev, show_secrets: bool) -> str:
    where = ""
    if ev.layer_index is not None:
        where = f"layer {ev.layer_index}"
        if ev.layer_digest:
            where += f" ({ev.layer_digest})"
    if ev.path:
        where = f"{where} {_one_line(ev.path)}" if where else _one_line(ev.path)
        if ev.line_no:
            where += f":{ev.line_no}"
    if ev.source:
        where = f"{where} {_one_line(ev.source)}" if where else _one_line(ev.source)
    parts = [where] if where else []
    parts.append(f"detector={ev.detector}")
    parts.append(f"value={_one_line(ev.display_value(show_secrets))}")
    if ev.status_note:
        parts.append(_one_line(ev.status_note))
    line = "  ".join(part for part in parts if part)
    if ev.instruction:
        shown = _one_line(detectors.redact_text(ev.instruction, show_secrets))
        if len(shown) > 160:
            shown = shown[:157] + "..."
        line += f"\n      created by: {shown}"
    return line


def format_human(
    image: ImageData,
    findings: list[Finding],
    *,
    show_secrets: bool = False,
    use_color: bool = False,
) -> str:
    name = image.image_name or image.input_path
    lines: list[str] = []
    lines.append(_one_line(verdict_line(image, findings)))
    lines.append(
        f"Input: {_one_line(image.input_path)} detected as {_one_line(image.detected_format)}; "
        f"image={_one_line(name)}; layers={len(image.layers)}; "
        f"files seen={image.file_count}; in final view={len(image.final_view)}; "
        f"deleted from final view={image.deleted_count}."
    )
    if findings:
        lines.append(
            "Scores are shown per finding as base points for the strongest "
            "detector plus exposure points; inputs are listed on each finding."
        )
    lines.append("")
    if not findings:
        lines.append(
            "No secrets, credential files, history secrets, or high-entropy "
            "candidates were found in any layer."
        )
    for finding in findings:
        label = f"[{finding.severity.upper()}] {finding.code}"
        if use_color:
            label = f"{ANSI.get(finding.severity, '')}{label}{RESET}"
        lines.append(f"{label} score={finding.score} - {finding.title}")
        lines.append(f"  What: {finding.what}")
        lines.append(f"  Why: {finding.why}")
        lines.append("  Evidence:")
        for ev in finding.evidence:
            lines.append(f"    - {_evidence_line(finding, ev, show_secrets)}")
        lines.append(
            "  Score inputs: "
            + "; ".join(finding.score_parts)
            + f"; detectors: {', '.join(finding.detectors)}"
        )
        lines.append(f"  Next step: {finding.next_step}")
        lines.append("")
    if findings:
        lines.append("Fix starting point (adapt it; rotate exposed values first):")
        lines.append(build_fix_snippet(findings).rstrip("\n"))
        lines.append("")
    counts_note = _notes_text(image)
    if counts_note:
        lines.append("Notes:")
        for note in counts_note:
            lines.append(f"  - {_one_line(note)}")
    summary = ", ".join(
        f"{level}={count}"
        for level, count in severity_counts(findings).items()
    )
    lines.append(f"Summary: {summary}")
    return "\n".join(lines).rstrip() + "\n"


def _notes_text(image: ImageData) -> list[str]:
    notes = list(image.notes)
    counters = image.counters
    if counters.get("skipped_large_files"):
        notes.append(
            f"{counters['skipped_large_files']} file(s) exceeded the size cap "
            "and were not content-scanned (names still checked)"
        )
    if counters.get("skipped_traversal"):
        notes.append(
            f"{counters['skipped_traversal']} member(s) with path traversal "
            "were skipped"
        )
    if counters.get("links_skipped"):
        notes.append(
            f"{counters['links_skipped']} symlink/hardlink member(s) were not followed"
        )
    if counters.get("skipped_unreadable_files"):
        notes.append(
            f"{counters['skipped_unreadable_files']} file(s) could not be read "
            "and were only name-checked"
        )
    if counters.get("binary_files_skipped"):
        notes.append(
            f"{counters['binary_files_skipped']} binary file(s) were not content-scanned"
        )
    if counters.get("orphan_whiteouts"):
        notes.append(
            f"{counters['orphan_whiteouts']} whiteout(s) matched no lower-layer file"
        )
    return notes


def _finding_to_dict(finding: Finding, show_secrets: bool) -> dict:
    return {
        "code": finding.code,
        "title": finding.title,
        "severity": finding.severity,
        "score": finding.score,
        "score_inputs": finding.score_parts,
        "what": finding.what,
        "why": finding.why,
        "next_step": finding.next_step,
        "detectors": finding.detectors,
        "still_visible": finding.still_visible,
        "deleted_in_layer": finding.deleted_in_layer,
        "path": finding.evidence[0].path if finding.evidence else None,
        "evidence": [
            {
                "layer_index": ev.layer_index,
                "layer_digest": ev.layer_digest,
                "path": ev.path,
                "line": ev.line_no,
                "detector": ev.detector,
                "value": ev.display_value(show_secrets),
                "fingerprint_sha256_8": ev.fingerprint,
                "instruction": (
                    detectors.redact_text(ev.instruction, show_secrets)
                    if ev.instruction
                    else None
                ),
                "source": ev.source,
                "status": ev.status_note,
            }
            for ev in finding.evidence
        ],
    }


def format_json(
    image: ImageData,
    findings: list[Finding],
    *,
    show_secrets: bool = False,
) -> str:
    payload = {
        "tool": "layer-grave-digger",
        "verdict": verdict_line(image, findings),
        "input": {
            "path": image.input_path,
            "format": image.detected_format,
            "image": image.image_name,
            "layers": [
                {
                    "index": layer.index,
                    "digest": layer.digest,
                    "short_digest": layer.short_digest,
                    "size": layer.size,
                    "instruction": (
                        detectors.redact_text(layer.instruction, show_secrets)
                        if layer.instruction
                        else None
                    ),
                }
                for layer in image.layers
            ],
            "files_seen": image.file_count,
            "files_in_final_view": len(image.final_view),
            "files_deleted_from_final_view": image.deleted_count,
        },
        "summary": {
            "total": len(findings),
            "by_severity": severity_counts(findings),
        },
        "findings": [_finding_to_dict(f, show_secrets) for f in findings],
        "fix_starting_point": build_fix_snippet(findings) if findings else None,
        "notes": _notes_text(image),
    }
    return json.dumps(payload, indent=2) + "\n"


_CSS = """
body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;
margin:2rem auto;max-width:1100px;padding:0 1rem;color:#111827;background:#f9fafb}
h1{font-size:1.5rem} h2{font-size:1.15rem;margin-top:2rem}
.card{background:#fff;border:1px solid #e5e7eb;border-radius:8px;
padding:1rem 1.25rem;margin:1rem 0}
table{border-collapse:collapse;width:100%;background:#fff}
th,td{border:1px solid #e5e7eb;padding:.45rem .6rem;text-align:left;font-size:.92rem}
th{cursor:pointer;background:#f3f4f6;user-select:none}
code,pre{font-family:ui-monospace,Consolas,monospace}
pre{white-space:pre-wrap;background:#111827;color:#e5e7eb;
padding:1rem;border-radius:8px;overflow:auto}
.sev-critical{color:#b91c1c;font-weight:700}.sev-high{color:#dc2626;font-weight:700}
.sev-medium{color:#b45309;font-weight:700}.sev-low{color:#0e7490;font-weight:700}
details{margin:.5rem 0} summary{cursor:pointer;font-weight:600}
"""

_SORT_JS = """
document.querySelectorAll('#findings th[data-sort]').forEach(function(th){
 th.addEventListener('click',function(){
  var table=th.closest('table'); var tbody=table.tBodies[0];
  var rows=Array.from(tbody.rows); var idx=th.cellIndex;
  var dir=th.dataset.dir==='asc'?'desc':'asc'; th.dataset.dir=dir;
  var rank={'CRITICAL':0,'HIGH':1,'MEDIUM':2,'LOW':3,'INFO':4};
  rows.sort(function(a,b){
    var av=a.cells[idx].innerText.trim(), bv=b.cells[idx].innerText.trim();
    var an=parseFloat(av), bn=parseFloat(bv);
    var cmp;
    if(!isNaN(an)&&!isNaN(bn)){cmp=an-bn;}
    else if(rank[av]!==undefined&&rank[bv]!==undefined){cmp=rank[av]-rank[bv];}
    else{cmp=av.localeCompare(bv);}
    return dir==='asc'?cmp:-cmp;
  });
  rows.forEach(function(r){tbody.appendChild(r);});
 });
});
"""


def format_html(
    image: ImageData,
    findings: list[Finding],
    *,
    show_secrets: bool = False,
) -> str:
    esc = html.escape
    name = image.image_name or image.input_path
    counts = severity_counts(findings)
    rows = []
    for finding in findings:
        layers = sorted(
            {
                str(ev.layer_index)
                for ev in finding.evidence
                if ev.layer_index is not None
            }
        )
        rows.append(
            "<tr>"
            f'<td class="sev-{esc(finding.severity)}">{esc(finding.severity.upper())}</td>'
            f"<td>{esc(finding.code)}</td>"
            f"<td>{esc(finding.path_label)}</td>"
            f"<td>{esc(', '.join(layers) if layers else '-')}</td>"
            f"<td>{'yes' if finding.still_visible else 'no'}</td>"
            f"<td>{finding.score}</td>"
            f"<td>{esc(', '.join(finding.detectors))}</td>"
            "</tr>"
        )
    detail_blocks = []
    for finding in findings:
        ev_items = ""
        for ev in finding.evidence:
            line = esc(_evidence_line(finding, ev, show_secrets))
            line = line.replace("\n", "<br>\n")
            ev_items += f"<li>{line}</li>"
        detail_blocks.append(
            '<div class="card">'
            f'<h3><span class="sev-{esc(finding.severity)}">'
            f"[{esc(finding.severity.upper())}]</span> "
            f"{esc(finding.code)} score={finding.score} - {esc(finding.title)}</h3>"
            f"<p><strong>What:</strong> {esc(finding.what)}</p>"
            f"<p><strong>Why:</strong> {esc(finding.why)}</p>"
            f"<p><strong>Score inputs:</strong> {esc('; '.join(finding.score_parts))}</p>"
            f"<p><strong>Next step:</strong> {esc(finding.next_step)}</p>"
            f"<details open><summary>Evidence ({len(finding.evidence)})</summary>"
            f"<ul>{ev_items}</ul></details>"
            "</div>"
        )
    def _layer_row(layer) -> str:
        instruction = (
            detectors.redact_text(layer.instruction, show_secrets)
            if layer.instruction
            else "-"
        )
        return (
            "<tr>"
            f"<td>{layer.index}</td>"
            f"<td>{esc(layer.short_digest)}</td>"
            f"<td>{esc(instruction)}</td>"
            "</tr>"
        )

    layer_rows = "".join(_layer_row(layer) for layer in image.layers)
    notes = _notes_text(image)
    notes_html = (
        "<h2>Notes</h2><ul>"
        + "".join(f"<li>{esc(note)}</li>" for note in notes)
        + "</ul>"
        if notes
        else ""
    )
    fix_html = (
        f"<h2>Fix starting point</h2><p>Adapt it to your build. Rotate exposed values first.</p>"
        f"<pre>{esc(build_fix_snippet(findings))}</pre>"
        if findings
        else ""
    )
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>layer-grave-digger report - {esc(name)}</title>"
        f"<style>{_CSS}</style></head><body>"
        "<h1>layer-grave-digger report</h1>"
        f'<div class="card"><p><strong>{esc(verdict_line(image, findings))}</strong></p>'
        f"<p>Input: {esc(image.input_path)} &middot; detected as {esc(image.detected_format)} "
        f"&middot; image: {esc(name)} &middot; layers: {len(image.layers)} "
        f"&middot; files seen: {image.file_count} &middot; final view: {len(image.final_view)} "
        f"&middot; deleted from final view: {image.deleted_count}</p>"
        f"<p>Summary: critical={counts['critical']} high={counts['high']} "
        f"medium={counts['medium']} low={counts['low']} info={counts['info']}</p></div>"
        "<h2>Findings (click a column header to sort)</h2>"
        '<table id="findings"><thead><tr>'
        "<th data-sort>Severity</th><th data-sort>Code</th><th data-sort>Path / source</th>"
        "<th data-sort>Layers</th><th data-sort>Still visible</th><th data-sort>Score</th>"
        "<th data-sort>Detectors</th></tr></thead><tbody>"
        + ("\n".join(rows) if rows else '<tr><td colspan="7">No findings.</td></tr>')
        + "</tbody></table>"
        + "".join(detail_blocks)
        + "<h2>Layers</h2><table><thead><tr><th>Layer</th><th>Digest</th>"
        "<th>Instruction (history)</th></tr></thead><tbody>"
        + layer_rows
        + "</tbody></table>"
        + fix_html
        + notes_html
        + f"<script>{_SORT_JS}</script>"
        + "</body></html>\n"
    )


_SARIF_LEVELS = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def _sarif_uri(path: str) -> str:
    uri = path.replace("\\", "/").lstrip("/")
    return uri.replace(" ", "%20")


def format_sarif(image: ImageData, findings: list[Finding]) -> str:
    """SARIF 2.1.0 log for code-scanning upload.

    One rule per finding code present, one result per finding, one
    location per evidence entry. Values are always redacted here, even
    with --show-secrets: a SARIF file is normally uploaded to a hosting
    service, where a revealed credential would persist.
    """
    codes = sorted({finding.code for finding in findings})
    rules = []
    for code in codes:
        meta = CHECKS[code]
        worst = max(
            (f.severity for f in findings if f.code == code),
            key=lambda sev: {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}.get(
                sev, 0
            ),
        )
        rules.append(
            {
                "id": code,
                "shortDescription": {"text": meta["title"]},
                "fullDescription": {"text": meta["what"]},
                "help": {"text": f"{meta['why']} Next step: {meta['next_step']}"},
                "defaultConfiguration": {"level": _SARIF_LEVELS.get(worst, "note")},
                "properties": {"worstSeverity": worst},
            }
        )
    results = []
    for finding in findings:
        locations = []
        for ev in finding.evidence:
            uri_source = ev.path or ev.source or (image.image_name or image.input_path)
            location: dict = {
                "physicalLocation": {"artifactLocation": {"uri": _sarif_uri(str(uri_source))}}
            }
            if ev.line_no:
                location["physicalLocation"]["region"] = {"startLine": ev.line_no}
            locations.append(location)
        fingerprint_source = "|".join(
            [finding.code, finding.path_label]
            + sorted({ev.fingerprint for ev in finding.evidence})
        )
        fingerprint = hashlib.sha256(fingerprint_source.encode()).hexdigest()[:32]
        first = finding.evidence[0] if finding.evidence else None
        message_bits = [f"{finding.title} in {finding.path_label} (score {finding.score})."]
        if first is not None:
            message_bits.append(
                f"Detector {first.detector}, value {first.display_value(False)}."
            )
            if first.status_note:
                message_bits.append(first.status_note)
        results.append(
            {
                "ruleId": finding.code,
                "level": _SARIF_LEVELS.get(finding.severity, "note"),
                "kind": "fail",
                "message": {"text": " ".join(_one_line(bit) for bit in message_bits)},
                "locations": locations,
                "partialFingerprints": {f"layerGraveDigger/{finding.code}/v1": fingerprint},
                "properties": {
                    "score": finding.score,
                    "scoreInputs": finding.score_parts,
                    "detectors": finding.detectors,
                    "stillVisible": finding.still_visible,
                    "deletedInLayer": finding.deleted_in_layer,
                },
            }
        )
    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "layer-grave-digger",
                        "version": __version__,
                        "informationUri": "https://github.com/kayal-cyber/layer-grave-digger-docker-secrets",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(payload, indent=2) + "\n"


def explain_code(code: str) -> str | None:
    meta = CHECKS.get(code.upper())
    if meta is None:
        return None
    return (
        f"{code.upper()} - {meta['title']}\n"
        f"What it looks for: {meta['what']}\n"
        f"Why it matters: {meta['why']}\n"
        f"False positives: {meta['false_positives']}\n"
        f"Next step: {meta['next_step']}\n"
        f"References: {meta['references']}\n"
    )


__all__ = [
    "build_fix_snippet",
    "explain_code",
    "format_html",
    "format_human",
    "format_json",
    "format_sarif",
]
