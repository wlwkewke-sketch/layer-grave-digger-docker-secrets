"""Regression tests from review: redaction leaks, ./ whiteouts, hostile
metadata, traversal in folder layouts, wrapped/nested OCI archives."""

import io
import json
import os
import tarfile
from pathlib import Path

import pytest
from helpers import (
    AWS_ID,
    GITHUB_TOKEN,
    PRIVATE_HEADER,
    _digest,
    layer_bytes,
    write_legacy_tar,
    write_oci_layout,
)

from layer_grave_digger import image as image_module
from layer_grave_digger.cli import main
from layer_grave_digger.detectors import (
    Hit,
    has_secretish_key,
    redact_text,
    scan_text,
    scan_value,
    sensitive_kind,
)
from layer_grave_digger.findings import Evidence, Finding, build_findings
from layer_grave_digger.image import (
    ImageData,
    InputError,
    LayerInfo,
    Occurrence,
    _process_layer,
    detect_and_load,
)
from layer_grave_digger.report import build_fix_snippet, format_human


def load(path, **kwargs):
    kwargs.setdefault("max_file_size", 10 * 1024 * 1024)
    kwargs.setdefault("entropy_threshold", 4.7)
    return detect_and_load(str(path), **kwargs)


def codes(findings):
    return [finding.code for finding in findings]


def run(argv, capsys):
    code = main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


# --- detectors: redaction, references, quoted values ---------------------


def test_redact_text_multiple_generic_secrets_do_not_leak():
    source = "RUN export DB_PASSWORD=FirstSecret99 API_KEY=SecondSecret88 curl x"
    redacted = redact_text(source, show_secrets=False)
    assert "FirstSecret99" not in redacted
    assert "SecondSecret88" not in redacted
    assert redacted.count("sha256:") == 2


def test_redact_text_url_password_in_instruction():
    source = "RUN curl https://svc:UrlPass99@db.example.test/x"
    redacted = redact_text(source, show_secrets=False)
    assert "UrlPass99" not in redacted
    assert "@db.example.test" in redacted


def test_generic_assignment_ignores_code_references():
    code = (
        'password = os.environ["DB_PASSWORD"]\n'
        "api_key = os.getenv('API_KEY')\n"
        'secret_key = config["SECRET_KEY"]\n'
        "password = getpass.getpass()\n"
        'db_password = input("db password")\n'
    )
    assert scan_text("app.py", code).hits == []


def test_generic_assignment_single_quoted_value_with_spaces():
    hits = scan_text(".env", "DB_PASSWORD='My Pass Phrase 99'\n").hits
    assert [hit.value for hit in hits] == ["My Pass Phrase 99"]


def test_slack_webhook_positive_and_short_lookalike_negative():
    url = "https://hooks.slack.com/services/T00000000/B00000000/AbCdEfGhIjKlMnOpQrStUv"
    found = {hit.detector for hit in scan_text("notes.txt", url + "\n").hits}
    assert "slack-webhook" in found
    short = "https://hooks.slack.com/services/T00000000/B00000000/short"
    found_short = {hit.detector for hit in scan_text("notes.txt", short + "\n").hits}
    assert "slack-webhook" not in found_short


def test_aws_credentials_and_pypirc_positives():
    aws = "[default]\naws_secret_access_key = SyntheticSecretValueForTests1234\n"
    found = {h.detector for h in scan_text("/root/.aws/credentials", aws).hits}
    assert "aws-secret-access-key" in found
    pypirc = "[pypi]\nusername = svc\npassword = SyntheticPass99\n"
    found_pypi = {h.detector for h in scan_text("/root/.pypirc", pypirc).hits}
    assert "secret-assignment" in found_pypi


def test_secretish_key_is_segment_aware():
    assert has_secretish_key("SERVICE_PASSWORD")
    assert has_secretish_key("API_TOKEN")
    assert has_secretish_key("API_KEY")
    assert has_secretish_key("mySecret")
    assert not has_secretish_key("AUTHOR")
    assert not has_secretish_key("AUTHORS")
    assert not has_secretish_key("API_URL")
    assert not has_secretish_key("AUTH_PROVIDER")


def test_kubeconfig_placeholder_token_does_not_fire():
    text = "users:\n- name: x\n  user:\n    token: changeme\n"
    assert scan_text("/home/u/.kube/config", text).hits == []


def test_public_key_file_does_not_fire_by_name():
    body = "-----BEGIN PUBLIC KEY-----\nMFwwDQYJ\n-----END PUBLIC KEY-----\n"
    assert sensitive_kind("tls/public.key") is None
    assert scan_text("tls/public.key", body).hits == []


def test_history_scan_value_arg_env_space_and_reference():
    arg_hits = scan_value("/bin/sh -c #(nop) ARG MY_SECRET_TOKEN=PlainValue99")
    assert [(h.detector, h.value) for h in arg_hits] == [
        ("secret-assignment", "PlainValue99")
    ]
    env_hits = scan_value("/bin/sh -c #(nop) ENV SERVICE_PASSWORD PlainValue99")
    assert [(h.detector, h.value) for h in env_hits] == [
        ("secret-assignment", "PlainValue99")
    ]
    ref_hits = scan_value("/bin/sh -c #(nop) ARG API_TOKEN=$API_TOKEN")
    assert ref_hits == []


# --- layers: ./ whiteouts, symlink replacement, history merge -----------


def test_dot_slash_whiteout_marks_secret_deleted(tmp_path):
    path = write_legacy_tar(
        tmp_path / "img.tar",
        [
            ({"./app/.env": f"AWS_ACCESS_KEY_ID={AWS_ID}\n"}, []),
            ({"app/x.txt": "hi\n"}, ["./app/.wh..env"]),
        ],
    )
    image = load(path)
    assert "app/.env" not in image.final_view
    assert codes(build_findings(image)) == ["DELETED-SECRET"]


def test_dot_slash_root_opaque_whiteout(tmp_path):
    path = write_legacy_tar(
        tmp_path / "img.tar",
        [
            ({".env": f"AWS_ACCESS_KEY_ID={AWS_ID}\n"}, []),
            ({"new.txt": "hi\n"}, ["./.wh..wh..opq"]),
        ],
    )
    image = load(path)
    assert ".env" not in image.final_view
    assert codes(build_findings(image)) == ["DELETED-SECRET"]


def test_symlink_replacement_hides_previous_file(tmp_path):
    layer1 = layer_bytes({"app/.env": f"AWS_ACCESS_KEY_ID={AWS_ID}\n"}, [])
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tf:
        link = tarfile.TarInfo("app/.env")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/hostname"
        tf.addfile(link)
    config = {
        "config": {"Env": []},
        "rootfs": {
            "type": "layers",
            "diff_ids": ["sha256:" + "a" * 64, "sha256:" + "b" * 64],
        },
        "history": [{"created_by": "COPY app"}, {"created_by": "RUN ln -s"}],
    }
    manifest = [
        {"Config": "cfg.json", "RepoTags": ["t:1"], "Layers": ["l1/layer.tar", "l2/layer.tar"]}
    ]
    path = tmp_path / "img.tar"
    with tarfile.open(path, "w") as tf:
        for name, data in [
            ("cfg.json", json.dumps(config).encode()),
            ("manifest.json", json.dumps(manifest).encode()),
            ("l1/layer.tar", layer1),
            ("l2/layer.tar", buffer.getvalue()),
        ]:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    image = load(path)
    findings = build_findings(image)
    assert codes(findings) == ["DELETED-SECRET"]
    assert findings[0].still_visible is False


def test_history_duplicate_value_merges_into_one_finding(tmp_path):
    path = write_legacy_tar(
        tmp_path / "img.tar",
        [({"app/x.txt": "hi\n"}, [])],
        history=[
            {
                "created_by": "/bin/sh -c #(nop) ENV DB_PASSWORD=HistDupPass99",
                "empty_layer": True,
            }
        ],
        env=["DB_PASSWORD=HistDupPass99"],
    )
    findings = build_findings(load(path))
    history = [finding for finding in findings if finding.code == "HISTORY-SECRET"]
    assert len(history) == 1
    assert {ev.source for ev in history[0].evidence} == {
        "history[0]",
        "config.Env DB_PASSWORD",
    }


def test_secret_named_label_key_is_history_evidence():
    from layer_grave_digger.image import HistorySource

    image = ImageData(input_path="x.tar", detected_format="test")
    image.history_sources.append(
        HistorySource(
            label="config.Labels com.example.api_token",
            text="com.example.api_token=PlainLabelValue9",
        )
    )
    findings = build_findings(image)
    assert codes(findings) == ["HISTORY-SECRET"]
    assert findings[0].evidence[0].value == "PlainLabelValue9"


# --- folder layouts: containment, positive load, non-regular files ------


def _legacy_folder(folder: Path, layer_rel: str) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    config = {
        "config": {"Env": []},
        "rootfs": {"type": "layers", "diff_ids": ["sha256:" + "a" * 64]},
        "history": [{"created_by": "COPY app"}],
    }
    (folder / "cfg.json").write_text(json.dumps(config), encoding="utf-8")
    (folder / "manifest.json").write_text(
        json.dumps(
            [{"Config": "cfg.json", "RepoTags": ["folder-app:1"], "Layers": [layer_rel]}]
        ),
        encoding="utf-8",
    )
    return folder


def test_legacy_folder_loads_with_contained_layer(tmp_path):
    layer = layer_bytes({"app/.env": f"AWS_ACCESS_KEY_ID={AWS_ID}\n"}, [])
    layer_file = tmp_path / "layer.tar"
    layer_file.write_bytes(layer)
    folder = _legacy_folder(tmp_path / "saved", "../layer.tar")
    # The layer sits next to the folder, not inside it: refused.
    with pytest.raises(InputError):
        load(folder)
    inside = tmp_path / "saved" / "layer.tar"
    inside.write_bytes(layer)
    folder = _legacy_folder(tmp_path / "saved", "layer.tar")
    image = load(folder)
    assert "legacy" in image.detected_format
    assert codes(build_findings(image)) == ["VISIBLE-SECRET"]
    assert image.layers[0].size == len(layer)


def test_legacy_folder_traversal_layer_rejected(tmp_path):
    outside = tmp_path / "outside-layer.tar"
    outside.write_bytes(layer_bytes({"app/.env": f"AWS_ACCESS_KEY_ID={AWS_ID}\n"}, []))
    folder = _legacy_folder(tmp_path / "saved", "../outside-layer.tar")
    with pytest.raises(InputError):
        load(folder)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX only")
def test_extracted_folder_skips_fifo(tmp_path):
    root = tmp_path / "rootfs"
    root.mkdir()
    (root / "ok.txt").write_text("hello\n", encoding="utf-8")
    os.mkfifo(root / "pipe")
    image = load(root)
    assert list(image.final_view) == ["ok.txt"]


def test_unreadable_member_is_name_checked_not_fatal():
    class BadReader:
        def read(self, size=-1):
            raise OSError("cannot read")

    image = ImageData(input_path="x.tar", detected_format="test")
    _process_layer(
        image,
        0,
        [("app/.env", 12, "file", BadReader())],
        max_file_size=100,
        entropy_threshold=4.7,
    )
    assert image.counters.get("skipped_unreadable_files") == 1
    assert image.occurrences[0].hits[0].detector == "sensitive-file"


def test_extracted_and_single_layer_digests_are_honest_labels(tmp_path):
    root = tmp_path / "rootfs"
    root.mkdir()
    (root / "ok.txt").write_text("hello\n", encoding="utf-8")
    extracted = load(root)
    assert extracted.layers[0].digest.startswith("extracted-folder:")

    single = tmp_path / "layer.tar"
    single.write_bytes(
        layer_bytes({"app/key.pem": PRIVATE_HEADER + "\nAAAA\n"}, [])
    )
    image = load(single)
    assert image.layers[0].digest.startswith("single-layer-tar:")
    assert codes(build_findings(image)) == ["VISIBLE-SECRET"]


# --- wrapped and nested OCI archives -------------------------------------


def test_wrapped_oci_tarball_detected(tmp_path):
    root = write_oci_layout(
        tmp_path / "ociroot",
        [({"app/.env": f"AWS_ACCESS_KEY_ID={AWS_ID}\n"}, [])],
    )
    wrapped = tmp_path / "wrapped.tar"
    with tarfile.open(wrapped, "w") as tf:
        for entry in sorted(root.rglob("*")):
            if entry.is_file():
                tf.add(entry, "bundle/" + entry.relative_to(root).as_posix())
    image = load(wrapped)
    assert "OCI" in image.detected_format
    assert codes(build_findings(image)) == ["VISIBLE-SECRET"]


def test_wrapped_legacy_tarball_detected(tmp_path):
    inner = write_legacy_tar(
        tmp_path / "inner.tar",
        [({"app/.env": f"AWS_ACCESS_KEY_ID={AWS_ID}\n"}, [])],
    )
    wrapped = tmp_path / "wrapped.tar"
    with tarfile.open(inner, "r") as src, tarfile.open(wrapped, "w") as dst:
        for member in src:
            data = src.extractfile(member).read() if member.isfile() else b""
            info = tarfile.TarInfo("bundle/" + member.name)
            info.size = len(data)
            dst.addfile(info, io.BytesIO(data))
    image = load(wrapped)
    assert "legacy" in image.detected_format
    assert codes(build_findings(image)) == ["VISIBLE-SECRET"]


def test_nested_oci_index_resolves_to_image_manifest(tmp_path):
    root = tmp_path / "nested"
    blobs = root / "blobs" / "sha256"
    blobs.mkdir(parents=True)
    layer = layer_bytes({"app/.env": f"AWS_ACCESS_KEY_ID={AWS_ID}\n"}, [], gzip=True)
    layer_digest = _digest("nested-layer")
    (blobs / layer_digest).write_bytes(layer)
    config_digest = _digest("nested-config")
    (blobs / config_digest).write_bytes(
        json.dumps(
            {"config": {"Env": []}, "history": [{"created_by": "COPY app"}]}
        ).encode()
    )
    manifest = {
        "schemaVersion": 2,
        "config": {"digest": f"sha256:{config_digest}"},
        "layers": [{"digest": f"sha256:{layer_digest}", "size": len(layer)}],
    }
    manifest_digest = _digest("nested-manifest")
    (blobs / manifest_digest).write_bytes(json.dumps(manifest).encode())
    index_digest = _digest("nested-index")
    (blobs / index_digest).write_bytes(
        json.dumps(
            {
                "schemaVersion": 2,
                "manifests": [{"digest": f"sha256:{manifest_digest}"}],
            }
        ).encode()
    )
    (root / "index.json").write_text(
        json.dumps(
            {
                "schemaVersion": 2,
                "manifests": [
                    {
                        "mediaType": "application/vnd.oci.image.index.v1+json",
                        "digest": f"sha256:{index_digest}",
                        "annotations": {
                            "org.opencontainers.image.ref.name": "nested:1"
                        },
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    (root / "oci-layout").write_text(
        json.dumps({"imageLayoutVersion": "1.0.0"}), encoding="utf-8"
    )
    image = load(root)
    assert "OCI" in image.detected_format
    assert image.image_name == "nested:1"
    assert codes(build_findings(image)) == ["VISIBLE-SECRET"]


# --- HTML escaping, fix snippet injection, human control chars ----------


def test_html_hostile_path_and_instruction_escaped(tmp_path, capsys):
    hostile_path = "<script>alert(2)</script>.txt"
    dirty = write_legacy_tar(
        tmp_path / "dirty.tar",
        [({hostile_path: f"{GITHUB_TOKEN}\n"}, [])],
        history=[
            {
                "created_by": (
                    "RUN echo </title><script>alert(1)</script> " + GITHUB_TOKEN
                )
            }
        ],
        repo_tag="<script>alert(4)</script>:1",
    )
    report_path = tmp_path / "report.html"
    code, _out, _err = run(["--html", str(report_path), str(dirty)], capsys)
    assert code == 1
    report = report_path.read_text(encoding="utf-8")
    assert "<script>alert(1)" not in report
    assert "<script>alert(2)" not in report
    assert "<script>alert(4)" not in report
    assert "</title><script>" not in report
    assert "&lt;script&gt;alert(1)" in report
    assert GITHUB_TOKEN not in report
    # Revealed values are escaped too.
    code2, _out2, _err2 = run(
        ["--show-secrets", "--html", str(report_path), str(dirty)], capsys
    )
    assert code2 == 1
    report2 = report_path.read_text(encoding="utf-8")
    assert GITHUB_TOKEN in report2
    assert "<script>alert(1)" not in report2


def test_fix_snippet_path_newline_cannot_inject_lines():
    finding = Finding(
        code="VISIBLE-SECRET",
        title="t",
        severity="high",
        score=1,
        score_parts=[],
        what="",
        why="",
        next_step="",
        evidence=[
            Evidence(
                layer_index=0,
                layer_digest=None,
                path="app/x\nRUN evil-command",
                line_no=1,
                detector="github-token",
                value="v",
                fingerprint="00",
            )
        ],
    )
    snippet = build_fix_snippet([finding])
    assert all(
        not line.startswith("RUN evil") for line in snippet.splitlines()
    )
    assert any(
        line.startswith("#") and "evil-command" in line
        for line in snippet.splitlines()
    )
    assert "**/.env" in snippet
    assert "golang" not in snippet
    assert "FROM node:22" in snippet


def test_human_report_sanitizes_newline_in_path():
    image = ImageData(input_path="in.tar", detected_format="test", image_name="app:1")
    image.layers.append(LayerInfo(index=0, digest="sha256:" + "a" * 64))
    occ = Occurrence(
        path="app/bad\n[CRITICAL] fake",
        layer_index=0,
        size=3,
        hits=[Hit("github-token", "x" * 30, 1)],
    )
    image.occurrences.append(occ)
    image.final_view[occ.path] = 0
    out = format_human(image, build_findings(image))
    assert "bad\n[CRITICAL]" not in out
    assert "bad?[CRITICAL] fake" in out


def test_cli_rejects_bad_numeric_options(tmp_path, capsys):
    clean = write_legacy_tar(
        tmp_path / "clean.tar", [({"app/main.py": "print(1)\n"}, [])]
    )
    code, _out, err = run(["--max-file-size-mib", "0", str(clean)], capsys)
    assert code == 2
    assert "max-file-size" in err
    assert "Traceback" not in err
    code2, _out2, err2 = run(["--entropy-threshold", "nan", str(clean)], capsys)
    assert code2 == 2
    assert "entropy" in err2


# --- break it: empty, truncated, malformed, binary, CRLF, duplicates ----


def test_empty_truncated_and_badmanifest_inputs_exit_2(tmp_path, capsys):
    empty = tmp_path / "empty.tar"
    empty.write_bytes(b"")
    code, _out, err = run([str(empty)], capsys)
    assert code == 2
    assert "Traceback" not in err

    valid = write_legacy_tar(
        tmp_path / "valid.tar", [({"app/x.txt": "hi\n"}, [])]
    )
    truncated = tmp_path / "truncated.tar"
    data = valid.read_bytes()
    truncated.write_bytes(data[: max(1, len(data) // 3)])
    code2, _out2, err2 = run([str(truncated)], capsys)
    assert code2 == 2
    assert "Traceback" not in err2

    bad = tmp_path / "bad.tar"
    with tarfile.open(bad, "w") as tf:
        payload = b"{not json"
        info = tarfile.TarInfo("manifest.json")
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    code3, _out3, err3 = run([str(bad)], capsys)
    assert code3 == 2
    assert "Traceback" not in err3
    assert "manifest.json" in err3


def test_crlf_line_numbers_and_unicode_values(tmp_path):
    path = write_legacy_tar(
        tmp_path / "img.tar",
        [
            (
                {
                    "app/.env": "PORT=8080\r\nDB_PASSWORD=S0me-Real-Password-9\r\n",
                    "app/notes.txt": "motd café ☃\n",
                },
                [],
            )
        ],
    )
    findings = build_findings(load(path))
    assert codes(findings) == ["VISIBLE-SECRET"]
    assert findings[0].evidence[0].line_no == 2
    hits = scan_text(".env", "DB_PASSWORD=pässwörd-☃-12345\n").hits
    assert [hit.value for hit in hits] == ["pässwörd-☃-12345"]


def test_binary_layer_file_is_skipped_not_fatal(tmp_path):
    path = write_legacy_tar(
        tmp_path / "img.tar",
        [
            (
                {
                    "app/blob.bin": b"\x00\x01\x02" + bytes(range(256)) * 4,
                    "app/.env": "DB_PASSWORD=S0me-Real-Password-9\n",
                },
                [],
            )
        ],
    )
    image = load(path)
    assert image.counters.get("binary_files_skipped", 0) >= 1
    assert codes(build_findings(image)) == ["VISIBLE-SECRET"]


def test_duplicate_member_same_layer_second_wins():
    image = ImageData(input_path="x.tar", detected_format="test")
    secret = f"AWS_ACCESS_KEY_ID={AWS_ID}\n".encode()
    clean = b"nothing here\n"
    _process_layer(
        image,
        0,
        [
            ("app/x.txt", len(secret), "file", io.BytesIO(secret)),
            ("app/x.txt", len(clean), "file", io.BytesIO(clean)),
        ],
        max_file_size=100,
        entropy_threshold=4.7,
    )
    assert image.occurrences[0].deletion_kind == "overwritten"
    assert image.occurrences[0].deleted_in_layer == 0
    assert codes(build_findings(image)) == ["DELETED-SECRET"]
    assert build_findings(image)[0].still_visible is False


def test_utf16_encoded_env_is_scanned(tmp_path):
    content = "DB_PASSWORD=S0me-Real-Password-9\n".encode("utf-16")
    path = write_legacy_tar(
        tmp_path / "img.tar",
        [({"app/.env": content}, [])],
    )
    assert codes(build_findings(load(path))) == ["VISIBLE-SECRET"]


def test_dot_slash_oci_tarball_detected(tmp_path):
    root = write_oci_layout(
        tmp_path / "ociroot",
        [({"app/.env": f"AWS_ACCESS_KEY_ID={AWS_ID}\n"}, [])],
    )
    dotted = tmp_path / "dotted.tar"
    with tarfile.open(dotted, "w") as tf:
        for entry in sorted(root.rglob("*")):
            if entry.is_file():
                tf.add(entry, "./" + entry.relative_to(root).as_posix())
    image = load(dotted)
    assert "OCI" in image.detected_format
    assert codes(build_findings(image)) == ["VISIBLE-SECRET"]


def test_single_layer_top_folder_own_manifest_files_not_wrapped(tmp_path):
    single = tmp_path / "layer.tar"
    single.write_bytes(
        layer_bytes(
            {
                "app/.env": f"AWS_ACCESS_KEY_ID={AWS_ID}\n",
                "app/manifest.json": '{"name": "pwa", "short_name": "pwa"}\n',
                "app/index.json": '{"routes": ["/", "/about"]}\n',
            },
            [],
        )
    )
    image = load(single)
    assert "single layer" in image.detected_format
    assert codes(build_findings(image)) == ["VISIBLE-SECRET"]


def test_member_cap_stops_layer_early(monkeypatch):
    monkeypatch.setattr(image_module, "MAX_LAYER_MEMBERS", 3)
    image = ImageData(input_path="x.tar", detected_format="test")
    members = [
        (f"app/f{i}.txt", 2, "file", io.BytesIO(b"x\n")) for i in range(6)
    ]
    _process_layer(
        image,
        0,
        members,
        max_file_size=100,
        entropy_threshold=4.7,
    )
    assert len(image.occurrences) == 3
    assert any("member cap" in note for note in image.notes)
