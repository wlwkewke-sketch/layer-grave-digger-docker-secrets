"""SARIF output and the opt-in base64-encoded pass."""

import base64
import json

from helpers import AWS_ID, GITHUB_TOKEN, write_legacy_tar

from layer_grave_digger.cli import main
from layer_grave_digger.detectors import scan_text
from layer_grave_digger.image import detect_and_load


def run(argv, capsys):
    code = main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_sarif_file_structure_and_redaction(tmp_path, capsys):
    dirty = write_legacy_tar(
        tmp_path / "dirty.tar",
        [({"app/token.txt": f"{GITHUB_TOKEN}\n"}, [])],
    )
    sarif_path = tmp_path / "results.sarif"
    code, out, _ = run(["--sarif", str(sarif_path), "--show-secrets", str(dirty)], capsys)
    assert code == 1
    assert "VISIBLE-SECRET" in out  # human report still prints

    payload = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert payload["version"] == "2.1.0"
    assert "$schema" in payload
    run_obj = payload["runs"][0]
    driver = run_obj["tool"]["driver"]
    assert driver["name"] == "layer-grave-digger"
    rules = {rule["id"]: rule for rule in driver["rules"]}
    assert "VISIBLE-SECRET" in rules
    assert rules["VISIBLE-SECRET"]["defaultConfiguration"]["level"] == "error"

    results = run_obj["results"]
    assert len(results) == 1
    result = results[0]
    assert result["ruleId"] == "VISIBLE-SECRET"
    assert result["level"] == "error"
    locations = result["locations"]
    assert locations[0]["physicalLocation"]["artifactLocation"]["uri"] == "app/token.txt"
    assert locations[0]["physicalLocation"]["region"]["startLine"] == 1
    assert result["partialFingerprints"]
    # SARIF is uploaded off-box: values stay redacted even with
    # --show-secrets, and no raw token appears anywhere in the file.
    text = sarif_path.read_text(encoding="utf-8")
    assert GITHUB_TOKEN not in text
    assert "value" in result["message"]["text"]


def test_sarif_clean_image_has_no_results(tmp_path, capsys):
    clean = write_legacy_tar(
        tmp_path / "clean.tar", [({"app/main.py": "print(1)\n"}, [])]
    )
    sarif_path = tmp_path / "clean.sarif"
    code, _out, _ = run(["--sarif", str(sarif_path), str(clean)], capsys)
    assert code == 0
    payload = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert payload["runs"][0]["results"] == []
    assert payload["runs"][0]["tool"]["driver"]["rules"] == []


def test_sarif_unwritable_path_exit_two_without_traceback(tmp_path, capsys):
    dirty = write_legacy_tar(
        tmp_path / "dirty.tar",
        [({"app/token.txt": f"{GITHUB_TOKEN}\n"}, [])],
    )
    code, out, err = run(
        ["--sarif", str(tmp_path / "no-such-dir" / "x.sarif"), str(dirty)], capsys
    )
    assert code == 2
    assert "cannot write SARIF" in err
    assert "Traceback" not in err


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def test_encoded_secret_found_only_with_scan_encoded(tmp_path, capsys):
    secret_line = "DB_PASSWORD=S0me-Real-Password-9\n"
    encoded = _b64(secret_line)
    dirty = write_legacy_tar(
        tmp_path / "enc.tar",
        [({"app/blob.txt": f"payload={encoded}\n"}, [])],
    )

    # Default: the encoded copy is not decoded, so nothing fires on it.
    code, out, _ = run([str(dirty)], capsys)
    assert "ENCODED-SECRET" not in out
    assert "S0me-Real-Password-9" not in out

    code, out, _ = run(["--scan-encoded", str(dirty)], capsys)
    assert code == 1
    assert "ENCODED-SECRET" in out
    # The decoded secret is redacted by default like any other value.
    assert "S0me-Real-Password-9" not in out


def test_encoded_aws_key_decodes_to_known_detector(tmp_path):
    encoded = _b64(f"key={AWS_ID}\n")
    tar = write_legacy_tar(
        tmp_path / "enc2.tar",
        [({"app/data.txt": encoded + "\n"}, [])],
    )
    image = detect_and_load(
        str(tar),
        max_file_size=10 * 1024 * 1024,
        entropy_threshold=4.7,
        scan_encoded=True,
    )
    detectors_found = {
        hit.detector for occ in image.occurrences for hit in occ.hits
    }
    assert "base64-encoded-secret" in detectors_found
    values = {hit.value for occ in image.occurrences for hit in occ.hits}
    assert AWS_ID in values  # in memory; reports redact it


def test_encoded_pass_ignores_binary_and_plain_words():
    # Random bytes base64-encoded decode to binary: no hit.
    blob = base64.b64encode(bytes(range(200))).decode()
    result = scan_text("app/blob.txt", blob + "\n", include_encoded=True)
    assert all(h.detector != "base64-encoded-secret" for h in result.hits)

    # Ordinary prose with long words does not decode to a secret either.
    prose = "the quick brown fox jumps over the lazy dog repeatedly today\n"
    result = scan_text("app/readme.txt", prose, include_encoded=True)
    assert all(h.detector != "base64-encoded-secret" for h in result.hits)


def test_encoded_pass_off_by_default_in_scan_text():
    encoded = _b64("DB_PASSWORD=S0me-Real-Password-9\n")
    result = scan_text("app/blob.txt", f"payload={encoded}\n")
    assert all(h.detector != "base64-encoded-secret" for h in result.hits)


def test_explain_encoded_secret(capsys):
    code, out, _ = run(["--explain", "ENCODED-SECRET"], capsys)
    assert code == 0
    assert "base64" in out.lower()
    assert "References:" in out
