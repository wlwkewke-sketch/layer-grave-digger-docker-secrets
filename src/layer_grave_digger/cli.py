"""Command-line interface for layer-grave-digger.

Usage shapes:

    layer-grave-digger <image.tar | oci-folder | extracted-folder>
    layer-grave-digger demo [--out DIR]
    layer-grave-digger --explain <CODE>

Exit codes: 0 = no finding at or above --fail-on, 1 = findings, 2 = input
or usage error. JSON and the human report go to stdout.
"""

from __future__ import annotations

import argparse
import math
import os
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path

from layer_grave_digger import __version__
from layer_grave_digger.demo import build_demo_image
from layer_grave_digger.findings import (
    CHECKS,
    SEVERITY_RANK,
    build_findings,
)
from layer_grave_digger.image import InputError, detect_and_load
from layer_grave_digger.report import (
    explain_code,
    format_html,
    format_human,
    format_json,
    format_sarif,
)

FAIL_ON_CHOICES = ("critical", "high", "medium", "low", "info", "none")


def _safe_streams() -> None:
    # A cp1252 console (the Windows default) would raise UnicodeEncodeError
    # on a path or value outside that code page, losing the whole report.
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(errors="replace")
            except (AttributeError, OSError, ValueError):
                pass


def _silence_broken_pipe() -> None:
    """Point stdout at devnull so interpreter shutdown stays quiet
    when a downstream pipe (``| head``) has already closed."""
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
    except (AttributeError, OSError, ValueError):
        pass


def _add_common_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        help="Emit JSON on stdout instead of the human report",
    )
    parser.add_argument(
        "--html",
        metavar="FILE",
        default=None,
        help="Write a self-contained HTML report to FILE (human report still prints)",
    )
    parser.add_argument(
        "--sarif",
        metavar="FILE",
        default=None,
        help=(
            "Write a SARIF 2.1.0 report to FILE for code-scanning upload "
            "(values always redacted; human report still prints)"
        ),
    )
    parser.add_argument(
        "--scan-encoded",
        action="store_true",
        help=(
            "Also decode base64-looking tokens (20+ chars) and run the "
            "normal detectors on text that decodes cleanly. Off by "
            "default: noisier and slower."
        ),
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Never use colour, even on a terminal",
    )
    parser.add_argument(
        "--show-secrets",
        action="store_true",
        help=(
            "Reveal matched secret values instead of redacting them. "
            "Keep reports with revealed values private."
        ),
    )
    parser.add_argument(
        "--fail-on",
        choices=FAIL_ON_CHOICES,
        default="low",
        metavar="LEVEL",
        help=(
            "Lowest severity that exits 1 (default: low, so any finding "
            "fails; use none to always exit 0 on a readable image)"
        ),
    )
    parser.add_argument(
        "--max-file-size-mib",
        type=float,
        default=10.0,
        metavar="N",
        help="Skip content-scanning files larger than N MiB (default: 10)",
    )
    parser.add_argument(
        "--entropy-threshold",
        type=float,
        default=4.7,
        metavar="N",
        help="Shannon entropy threshold for the entropy pass (default: 4.7)",
    )
    parser.add_argument(
        "--image",
        metavar="TAG",
        default=None,
        help=(
            "Select a specific image by RepoTag (docker save) or OCI ref "
            "name when an archive lists several"
        ),
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="layer-grave-digger",
        description=(
            "Find secrets that a Dockerfile deleted only on the surface: "
            "credentials in earlier image layers, blown away by whiteouts "
            "later, plus secrets recorded in image history and config. "
            "Reads a docker save tarball, an OCI layout folder or tarball, "
            "or an extracted folder. Never contacts a registry, never "
            "extracts layers to disk."
        ),
        epilog=(
            "Examples:\n"
            "  layer-grave-digger app.tar\n"
            "  layer-grave-digger --json app.tar\n"
            "  layer-grave-digger --html report.html app.tar\n"
            "  layer-grave-digger --sarif results.sarif app.tar\n"
            "  layer-grave-digger --scan-encoded app.tar\n"
            "  layer-grave-digger demo\n"
            "  layer-grave-digger --explain DELETED-SECRET\n"
            "Exit codes: 0 clean, 1 findings at or above --fail-on, "
            "2 input or usage error."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "input",
        nargs="?",
        metavar="INPUT",
        help=(
            "docker save tarball (.tar/.tar.gz), OCI layout folder or "
            "tarball, or extracted image folder. Or the word demo."
        ),
    )
    parser.add_argument(
        "--explain",
        metavar="CODE",
        default=None,
        help=(
            "Print what a finding code checks, why, false-positive notes, "
            "and references, then exit. Use 'list' for all codes."
        ),
    )
    _add_common_options(parser)
    parser.add_argument(
        "--out",
        metavar="DIR",
        default=None,
        help="With the demo command: keep the synthetic image tarball in DIR",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
        help="Show the tool version and exit",
    )
    return parser


def _build_demo_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="layer-grave-digger demo",
        description=(
            "Create a synthetic docker-save image (a .env and an .npmrc "
            "deleted in a later layer, a visible ssh key file, a secret in "
            "config Env, plus benign look-alikes) and run the full "
            "analysis on it."
        ),
    )
    parser.add_argument(
        "--out",
        metavar="DIR",
        default=None,
        help="Keep the synthetic tarball in DIR instead of a temp folder",
    )
    _add_common_options(parser)
    return parser


def _exit_code(findings, fail_on: str) -> int:
    if fail_on == "none":
        return 0
    threshold = SEVERITY_RANK.get(fail_on, 1)
    for finding in findings:
        if SEVERITY_RANK.get(finding.severity, 0) >= threshold:
            return 1
    return 0


def _run_analysis(
    input_path: str,
    *,
    json_output: bool,
    html_path: str | None,
    sarif_path: str | None,
    no_color: bool,
    show_secrets: bool,
    fail_on: str,
    max_file_size_mib: float,
    entropy_threshold: float,
    requested_image: str | None,
    scan_encoded: bool,
    use_color: bool,
) -> int:
    if (
        not math.isfinite(max_file_size_mib)
        or max_file_size_mib <= 0
        or not math.isfinite(entropy_threshold)
        or entropy_threshold < 0
    ):
        print(
            "error: --max-file-size-mib must be positive and "
            "--entropy-threshold must be a non-negative number",
            file=sys.stderr,
        )
        return 2
    try:
        image = detect_and_load(
            input_path,
            max_file_size=max(1, int(max_file_size_mib * 1024 * 1024)),
            entropy_threshold=entropy_threshold,
            requested_image=requested_image,
            scan_encoded=scan_encoded,
        )
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    findings = build_findings(image)
    if html_path:
        try:
            Path(html_path).write_text(
                format_html(image, findings, show_secrets=show_secrets),
                encoding="utf-8",
            )
        except OSError as exc:
            print(f"error: cannot write HTML report: {exc}", file=sys.stderr)
            return 2
    if sarif_path:
        try:
            Path(sarif_path).write_text(
                format_sarif(image, findings),
                encoding="utf-8",
            )
        except OSError as exc:
            print(f"error: cannot write SARIF report: {exc}", file=sys.stderr)
            return 2
    if json_output:
        print(
            format_json(image, findings, show_secrets=show_secrets),
            end="",
        )
    else:
        print(
            format_human(
                image,
                findings,
                show_secrets=show_secrets,
                use_color=use_color and not no_color,
            ),
            end="",
        )
    return _exit_code(findings, fail_on)


def _demo_main(argv: Sequence[str]) -> int:
    parser = _build_demo_parser()
    args = parser.parse_args(list(argv))
    demo_stream = sys.stderr if args.json_output else sys.stdout
    if args.out:
        out_dir = Path(args.out)
        try:
            out_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            print(f"error: cannot create demo folder {args.out}: {exc}", file=sys.stderr)
            return 2
        tar_path = build_demo_image(out_dir / "demo-image.tar")
        print(
            f"Demo image: {tar_path} (synthetic values, safe to delete)",
            file=demo_stream,
        )
        return _run_analysis(
            str(tar_path),
            json_output=args.json_output,
            html_path=args.html,
            sarif_path=args.sarif,
            no_color=args.no_color,
            show_secrets=args.show_secrets,
            fail_on=args.fail_on,
            max_file_size_mib=args.max_file_size_mib,
            entropy_threshold=args.entropy_threshold,
            requested_image=args.image,
            scan_encoded=args.scan_encoded,
            use_color=sys.stdout.isatty(),
        )
    with tempfile.TemporaryDirectory(prefix="layer-grave-digger-demo-") as tmp:
        tar_path = build_demo_image(Path(tmp) / "demo-image.tar")
        print(
            f"Demo image: {tar_path} (synthetic values, temp folder)",
            file=demo_stream,
        )
        return _run_analysis(
            str(tar_path),
            json_output=args.json_output,
            html_path=args.html,
            sarif_path=args.sarif,
            no_color=args.no_color,
            show_secrets=args.show_secrets,
            fail_on=args.fail_on,
            max_file_size_mib=args.max_file_size_mib,
            entropy_threshold=args.entropy_threshold,
            requested_image=args.image,
            scan_encoded=args.scan_encoded,
            use_color=sys.stdout.isatty(),
        )


def main(argv: Sequence[str] | None = None) -> int:
    _safe_streams()
    raw = list(sys.argv[1:] if argv is None else argv)
    if raw and raw[0] == "demo":
        try:
            return _demo_main(raw[1:])
        except BrokenPipeError:
            _silence_broken_pipe()
            return 2
        except Exception as exc:
            print(f"error: demo failed: {exc}", file=sys.stderr)
            return 2
    parser = build_parser()
    args = parser.parse_args(raw)

    if args.explain:
        if args.explain.lower() == "list":
            for code in sorted(CHECKS):
                print(f"{code}: {CHECKS[code]['title']}")
            print("\nRun --explain <CODE> for details on one check.")
            return 0
        text = explain_code(args.explain)
        if text is None:
            available = ", ".join(sorted(CHECKS))
            print(
                f"error: unknown finding code {args.explain!r}. "
                f"Known codes: {available}",
                file=sys.stderr,
            )
            return 2
        print(text, end="")
        return 0

    if not args.input:
        parser.print_help(file=sys.stderr)
        print(
            "error: provide an INPUT (docker save tarball, OCI layout, or "
            "folder), or run 'layer-grave-digger demo'",
            file=sys.stderr,
        )
        return 2

    try:
        return _run_analysis(
            args.input,
            json_output=args.json_output,
            html_path=args.html,
            sarif_path=args.sarif,
            no_color=args.no_color,
            show_secrets=args.show_secrets,
            fail_on=args.fail_on,
            max_file_size_mib=args.max_file_size_mib,
            entropy_threshold=args.entropy_threshold,
            requested_image=args.image,
            scan_encoded=args.scan_encoded,
            use_color=sys.stdout.isatty(),
        )
    except BrokenPipeError:
        _silence_broken_pipe()
        return 2
    except Exception as exc:  # calm on garbage input: no traceback reaches the user
        print(f"error: could not analyse input: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
