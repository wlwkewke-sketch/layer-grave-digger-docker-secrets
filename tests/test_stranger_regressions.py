"""Regressions from stranger testing: huge lines, tiny unicode files,
cp1252 consoles, and deeply nested config JSON."""

import hashlib
import io
import json
import tarfile

from helpers import layer_bytes

from layer_grave_digger import detectors
from layer_grave_digger.cli import main


def _digest(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def test_long_single_line_token_scan_is_not_quadratic():
    text = "x" * 200_000 + "\npassword=LongLineSecret99\n"
    result = detectors.scan_text("app/big.txt", text)
    assert any(
        hit.detector == "secret-assignment" and hit.value == "LongLineSecret99"
        for hit in result.hits
    )


def test_long_token_with_short_value_does_not_hang():
    text = "x" * 200_000 + "=ab\npassword=LongLineSecret99\n"
    result = detectors.scan_text("app/big.txt", text)
    assert any(hit.value == "LongLineSecret99" for hit in result.hits)


def test_long_token_same_line_as_secret_still_found():
    text = "x" * 50_000 + " password=SameLineSecret99\n"
    result = detectors.scan_text("app/big.txt", text)
    assert any(hit.value == "SameLineSecret99" for hit in result.hits)


def test_tiny_unicode_text_file_is_content_scanned(tmp_path, capsys):
    folder = tmp_path / "rootfs"
    (folder / "app").mkdir(parents=True)
    # Two snowmen push the ASCII-printable byte ratio under 0.85; the file
    # is valid UTF-8 text and must not be skipped as binary.
    (folder / "app" / "s.txt").write_bytes(
        "\u2603\u2603\npassword=TinyUnicodeSecret1\n".encode("utf-8")
    )
    code = main(["--json", str(folder)])
    out = capsys.readouterr().out
    assert code == 1
    payload = json.loads(out)
    assert [f["code"] for f in payload["findings"]] == ["VISIBLE-SECRET"]
    assert not any("binary" in note for note in payload["notes"])


def test_unicode_path_on_cp1252_stdout_keeps_findings(tmp_path, monkeypatch):
    folder = tmp_path / "rootfs"
    sub = folder / "caf\u00e9-\u2603"
    sub.mkdir(parents=True)
    (sub / "s.txt").write_text("password=UnicodePathSecret1\n", encoding="utf-8")
    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding="cp1252", errors="strict", newline="\n")
    monkeypatch.setattr("sys.stdout", stream)
    code = main([str(folder)])
    stream.flush()
    assert code == 1
    assert "VISIBLE-SECRET" in raw.getvalue().decode("cp1252")


def _write_tar_with_config(path, config_bytes: bytes):
    layer_id = _digest("layer-x")
    layer = layer_bytes({"app/x.txt": "hi\n"})
    manifest = [{
        "Config": "c.json",
        "RepoTags": ["x:1"],
        "Layers": [f"{layer_id}/layer.tar"],
    }]
    members = [
        ("manifest.json", json.dumps(manifest).encode()),
        ("c.json", config_bytes),
        (f"{layer_id}/layer.tar", layer),
    ]
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, "w") as tf:
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 0
            tf.addfile(info, io.BytesIO(data))
    return path


def test_deeply_nested_config_degrades_to_note(tmp_path, capsys):
    deep = ('{"a":' * 3000 + "1" + "}" * 3000).encode()
    path = _write_tar_with_config(tmp_path / "deep.tar", deep)
    code = main(["--json", str(path)])
    out = capsys.readouterr().out
    assert code == 0
    payload = json.loads(out)
    assert payload["findings"] == []
    assert any("config unreadable" in note for note in payload["notes"])


def test_deeply_nested_manifest_is_one_clean_error(tmp_path, capsys):
    path = tmp_path / "deepman.tar"
    deep = ("[" * 5000 + "]" * 5000).encode()
    with tarfile.open(path, "w") as tf:
        info = tarfile.TarInfo("manifest.json")
        info.size = len(deep)
        tf.addfile(info, io.BytesIO(deep))
    code = main([str(path)])
    captured = capsys.readouterr()
    assert code == 2
    assert captured.out == ""
    assert captured.err.count("\n") == 1
    assert "Traceback" not in captured.err
