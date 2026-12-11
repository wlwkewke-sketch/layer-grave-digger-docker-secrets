"""Review 2 regressions: prefixed/JSON generic keys, concatenated key
names, basic-auth shapes, hit-cap priority, malformed config degrade."""

import io
import json
import tarfile

from helpers import AWS_ID, GITHUB_TOKEN, layer_bytes, write_legacy_tar

from layer_grave_digger.cli import main
from layer_grave_digger.detectors import (
    has_secretish_key,
    redact_text,
    scan_text,
    scan_value,
)
from layer_grave_digger.findings import build_findings
from layer_grave_digger.image import detect_and_load


def load(path, **kwargs):
    kwargs.setdefault("max_file_size", 10 * 1024 * 1024)
    kwargs.setdefault("entropy_threshold", 4.7)
    return detect_and_load(str(path), **kwargs)


def codes(findings):
    return [finding.code for finding in findings]


def detectors_for(path, text):
    return {hit.detector for hit in scan_text(path, text).hits}


# --- generic assignments: prefixed, JSON-quoted, camelCase keys ----------


def test_prefixed_secret_keys_fire_in_files():
    cases = [
        "OPENAI_API_KEY=PlainLiteralKey123456\n",
        "POSTGRES_PASSWORD=PlainLiteralPass123\n",
        "APP_SECRET=PlainLiteralSecret123\n",
        "GITHUB_TOKEN=PlainLiteralToken1234\n",
        "MY_DATABASE_PASSWORD=PlainLiteralPass123\n",
    ]
    for text in cases:
        found = detectors_for(".env", text)
        assert "secret-assignment" in found, text


def test_json_quoted_secret_keys_fire():
    found = detectors_for("config.json", '{"password": "PlainLiteralPass123"}\n')
    assert "secret-assignment" in found
    found2 = detectors_for("config.json", '{"db_password": "PlainLiteralPass123"}\n')
    assert "secret-assignment" in found2
    found3 = detectors_for("settings.py", "{'api_key': 'PlainLiteralKey123'}\n")
    assert "secret-assignment" in found3


def test_camelcase_prefixed_keys_fire():
    assert "secret-assignment" in detectors_for(
        "app.py", 'myDbPassword = "PlainLiteralPass123"\n'
    )
    assert "secret-assignment" in detectors_for(
        "app.py", 'openAiApiKey = "PlainLiteralKey1234"\n'
    )


def test_benign_key_lookalikes_do_not_fire():
    text = (
        'password_hint = "rex-the-dog-99"\n'
        'token_type = "bearer-token"\n'
        "token_count = 42\n"
        "api_url = 'https://db.example.test'\n"
    )
    assert scan_text("app.py", text).hits == []


def test_password_comparison_is_not_an_assignment():
    assert scan_text("app.py", 'if api_key == "PlainLiteralKey12345":\n').hits == []


def test_secret_lookups_with_quoted_args_do_not_fire():
    code = (
        'password = vault.read("secret/db")\n'
        'api_key = client.get_secret_value("api_key")\n'
        "token = self.config.token\n"
        'secret = session.get("https://vault.internal/secret")\n'
    )
    assert scan_text("app.py", code).hits == []


def test_basic_auth_reference_password_does_not_fire():
    assert detectors_for("run.sh", 'curl -u svc:${PASS} https://x.internal\n') == set()


def test_database_url_reports_embedded_password_once():
    text = "DATABASE_URL=postgres://svc:RealPass12345@db.internal.test/app\n"
    hits = scan_text(".env", text).hits
    assert [hit.detector for hit in hits] == ["url-password"]


# --- secret-named keys: concatenated names, non-secret suffixes ----------


def test_secretish_key_concatenated_and_terminal():
    assert has_secretish_key("DBPASSWORD")
    assert has_secretish_key("PGPASSWORD")
    assert has_secretish_key("APITOKEN")
    assert has_secretish_key("SERVICE_PASSWORD")
    assert has_secretish_key("com.example.api_token")
    assert not has_secretish_key("TOKEN_TYPE")
    assert not has_secretish_key("PASSWORD_POLICY")
    assert not has_secretish_key("API_KEY_ID")
    assert not has_secretish_key("AUTHOR")
    assert not has_secretish_key("MONKEY")


def test_history_env_benign_secretish_names_do_not_fire(tmp_path):
    path = write_legacy_tar(
        tmp_path / "img.tar",
        [({"app/x.txt": "hi\n"}, [])],
        env=["TOKEN_TYPE=bearer", "PASSWORD_POLICY=long-and-strong"],
    )
    findings = build_findings(load(path))
    assert codes(findings) == []


def test_history_concatenated_pgpassword_fires_and_redacts():
    hits = scan_value("ENV PGPASSWORD=PlainLiteralPass123")
    assert [(h.detector, h.value) for h in hits] == [
        ("secret-assignment", "PlainLiteralPass123")
    ]
    redacted = redact_text("ENV PGPASSWORD=PlainLiteralPass123", show_secrets=False)
    assert "PlainLiteralPass123" not in redacted


# --- basic-auth shapes in files, history and redaction --------------------


def test_curl_basic_auth_fires_and_redacts():
    text = "curl -u svc:PlainPass99 https://db.example.test/x\n"
    hits = scan_text("run.sh", text).hits
    assert [hit.value for hit in hits if hit.detector == "basic-auth"] == ["PlainPass99"]
    assert "PlainPass99" not in redact_text(text, show_secrets=False)


def test_curl_user_without_password_does_not_fire():
    assert detectors_for("run.sh", "curl -u svc https://db.example.test\n") == set()


def test_long_password_flag_fires_and_redacts():
    text = "mysql --password=PlainPass99 -h db.example.test\n"
    hits = scan_text("run.sh", text).hits
    assert "cli-password" in {hit.detector for hit in hits}
    assert "PlainPass99" not in redact_text(text, show_secrets=False)
    benign = "docker login --password-stdin < token.txt\n"
    assert "cli-password" not in detectors_for("run.sh", benign)


# --- hit cap keeps the strongest detectors --------------------------------


def test_many_secrets_keep_critical_over_later_lines():
    lines = "".join(f"DB_PASSWORD_{i}=PlainPass{i:04d}x\n" for i in range(24))
    text = lines + f"token={GITHUB_TOKEN}\n"
    hits = scan_text(".env", text).hits
    assert len(hits) <= 20
    assert "github-token" in {hit.detector for hit in hits}


# --- malformed image config degrades to a note, scan continues ------------


def _tar_with_bad_config(path, config_bytes: bytes):
    layer = layer_bytes({"app/.env": f"AWS_ACCESS_KEY_ID={AWS_ID}\n"}, [])
    config = {"config": {"Env": []}, "history": [{"created_by": "COPY app"}]}
    manifest = [
        {"Config": "cfg.json", "RepoTags": ["t:1"], "Layers": ["l/layer.tar"]}
    ]
    with tarfile.open(path, "w") as tf:
        for name, data in [
            ("cfg.json", config_bytes),
            ("manifest.json", json.dumps(manifest).encode()),
            ("l/layer.tar", layer),
        ]:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return config


def test_legacy_tar_bad_config_json_degrades_to_note(tmp_path):
    path = tmp_path / "img.tar"
    _tar_with_bad_config(path, b"{not json")
    image = load(path)
    assert codes(build_findings(image)) == ["VISIBLE-SECRET"]
    assert any("history unavailable" in note for note in image.notes)


def test_legacy_folder_bad_config_json_degrades_to_note(tmp_path, capsys):
    folder = tmp_path / "saved"
    folder.mkdir()
    layer = layer_bytes({"app/.env": f"AWS_ACCESS_KEY_ID={AWS_ID}\n"}, [])
    (folder / "layer.tar").write_bytes(layer)
    (folder / "cfg.json").write_bytes(b"{not json")
    manifest = [
        {"Config": "cfg.json", "RepoTags": ["t:1"], "Layers": ["layer.tar"]}
    ]
    (folder / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    image = load(folder)
    assert codes(build_findings(image)) == ["VISIBLE-SECRET"]
    assert any("history unavailable" in note for note in image.notes)


def test_oci_folder_bad_config_blob_degrades_to_note(tmp_path):
    from helpers import write_oci_layout

    root = write_oci_layout(
        tmp_path / "oci",
        [({"app/.env": f"AWS_ACCESS_KEY_ID={AWS_ID}\n"}, [])],
    )
    index = json.loads((root / "index.json").read_text(encoding="utf-8"))
    manifest_digest = index["manifests"][0]["digest"].split(":", 1)[1]
    manifest = json.loads(
        (root / "blobs" / "sha256" / manifest_digest).read_text(encoding="utf-8")
    )
    config_digest = manifest["config"]["digest"].split(":", 1)[1]
    (root / "blobs" / "sha256" / config_digest).write_bytes(b"{not json")
    image = load(root)
    assert codes(build_findings(image)) == ["VISIBLE-SECRET"]
    assert any("history unavailable" in note for note in image.notes)


def test_corrupt_gzip_layer_exit_2_no_traceback(tmp_path, capsys):
    import gzip

    layer = gzip.compress(b"this is not a tar archive" * 4)[:24]
    manifest = [
        {"Config": "cfg.json", "RepoTags": ["t:1"], "Layers": ["l/layer.tar"]}
    ]
    config = {"config": {"Env": []}, "history": [{"created_by": "COPY /"}]}
    path = tmp_path / "img.tar"
    with tarfile.open(path, "w") as tf:
        for name, data in [
            ("cfg.json", json.dumps(config).encode()),
            ("manifest.json", json.dumps(manifest).encode()),
            ("l/layer.tar", layer),
        ]:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    code = main([str(path)])
    captured = capsys.readouterr()
    assert code == 2
    assert "Traceback" not in captured.out + captured.err


def test_json_instruction_redacted_unless_shown(tmp_path, capsys):
    path = write_legacy_tar(
        tmp_path / "img.tar",
        [({"app/x.txt": "hi\n"}, [])],
        history=[
            {"created_by": "/bin/sh -c #(nop) ENV DB_PASSWORD=JsonPass12345"}
        ],
    )
    code = main(["--json", str(path)])
    captured = capsys.readouterr()
    assert code == 1
    assert "JsonPass12345" not in captured.out
    code2 = main(["--json", "--show-secrets", str(path)])
    captured2 = capsys.readouterr()
    assert code2 == 1
    assert "JsonPass12345" in captured2.out


def test_bad_manifest_still_exit_2(tmp_path, capsys):
    path = tmp_path / "img.tar"
    _tar_with_bad_config(path, b"{}")
    data = path.read_bytes()
    bad = tmp_path / "bad.tar"
    with tarfile.open(bad, "w") as tf:
        payload = b"{not json"
        info = tarfile.TarInfo("manifest.json")
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    code = main([str(bad)])
    captured = capsys.readouterr()
    assert code == 2
    assert "Traceback" not in captured.out + captured.err
    assert data  # the valid tar above also parses; guard against empty fixture
