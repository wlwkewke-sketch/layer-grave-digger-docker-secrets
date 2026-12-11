"""CLI behaviour: demo, formats, exit codes, calm failures."""

import json

from helpers import AWS_ID, GITHUB_TOKEN, write_legacy_tar

from layer_grave_digger.cli import main


def run(argv, capsys):
    code = main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_demo_runs_and_finds_deleted_secrets(tmp_path, capsys):
    code, out, err = run(["demo", "--out", str(tmp_path / "demo-out")], capsys)
    assert code == 1
    assert "Demo image:" in out
    assert "things need your attention" in out
    assert "DELETED-SECRET" in out
    assert "HISTORY-SECRET" in out
    assert AWS_ID not in out  # redacted by default in the demo report
    assert (tmp_path / "demo-out" / "demo-image.tar").is_file()
    assert err == ""  # offline tool: no banner on stderr


def test_demo_json_is_pure_json(tmp_path, capsys):
    code, out, _err = run(["demo", "--out", str(tmp_path / "d"), "--json"], capsys)
    payload = json.loads(out)
    assert code == 1
    assert payload["input"]["image"] == "demo-app:latest"
    assert payload["summary"]["total"] >= 3
    assert payload["fix_starting_point"]


def test_json_output_and_exit_codes(tmp_path, capsys):
    dirty = write_legacy_tar(
        tmp_path / "dirty.tar",
        [({"app/.env": "DB_PASSWORD=S0me-Real-Password-9\n"}, [])],
    )
    code, out, _ = run(["--json", str(dirty)], capsys)
    assert code == 1
    payload = json.loads(out)
    assert payload["findings"][0]["code"] == "VISIBLE-SECRET"
    assert payload["findings"][0]["score"] > 0
    assert payload["findings"][0]["score_inputs"]

    clean = write_legacy_tar(
        tmp_path / "clean.tar", [({"app/main.py": "print(1)\n"}, [])]
    )
    code2, out2, _ = run(["--json", str(clean)], capsys)
    assert code2 == 0
    assert json.loads(out2)["findings"] == []
    assert "Nothing needs your attention" in json.loads(out2)["verdict"]


def test_html_report_self_contained_and_sortable(tmp_path, capsys):
    dirty = write_legacy_tar(
        tmp_path / "dirty.tar",
        [({"app/token.txt": f"{GITHUB_TOKEN}\n"}, [])],
    )
    html_path = tmp_path / "report.html"
    code, out, _ = run(["--html", str(html_path), str(dirty)], capsys)
    assert code == 1
    report = html_path.read_text(encoding="utf-8")
    assert "data-sort" in report
    assert "VISIBLE-SECRET" in report
    assert "http://" not in report and "https://" not in report
    assert "<style>" in report and "<script>" in report
    assert GITHUB_TOKEN not in report


def test_show_secrets_reveals_only_when_asked(tmp_path, capsys):
    dirty = write_legacy_tar(
        tmp_path / "dirty.tar",
        [({"app/.env": f"AWS_ACCESS_KEY_ID={AWS_ID}\n"}, [])],
    )
    _code, out_default, _ = run([str(dirty)], capsys)
    assert AWS_ID not in out_default
    _code2, out_shown, _ = run(["--show-secrets", str(dirty)], capsys)
    assert AWS_ID in out_shown


def test_explain_known_and_unknown_codes(capsys):
    code, out, _ = run(["--explain", "DELETED-SECRET"], capsys)
    assert code == 0
    assert "Whiteout" in out or "whiteout" in out
    assert "References:" in out

    code2, out2, err2 = run(["--explain", "NOPE-CODE"], capsys)
    assert code2 == 2
    assert "Traceback" not in out2 + err2

    code3, out3, _ = run(["--explain", "list"], capsys)
    assert code3 == 0
    assert "ENTROPY-CANDIDATE" in out3


def test_garbage_and_missing_input_exit_2_without_traceback(tmp_path, capsys):
    garbage = tmp_path / "garbage.bin"
    garbage.write_bytes(b"this is not a tar archive at all" * 10)
    code, out, err = run([str(garbage)], capsys)
    assert code == 2
    assert "Traceback" not in out + err
    assert "error:" in err

    code2, _out2, err2 = run([str(tmp_path / "missing.tar")], capsys)
    assert code2 == 2
    assert "not found" in err2

    code3, _out3, err3 = run([], capsys)
    assert code3 == 2
    assert "Traceback" not in err3


def test_no_color_has_no_ansi_in_pipe_and_flag(tmp_path, capsys):
    dirty = write_legacy_tar(
        tmp_path / "dirty.tar",
        [({"app/.env": "DB_PASSWORD=S0me-Real-Password-9\n"}, [])],
    )
    code, out, _ = run(["--no-color", str(dirty)], capsys)
    assert code == 1
    assert "\x1b[" not in out


def test_fail_on_none_and_critical(tmp_path, capsys):
    dirty = write_legacy_tar(
        tmp_path / "dirty.tar",
        [({"app/.env": "DB_PASSWORD=S0me-Real-Password-9\n"}, [])],
    )
    code, _out, _ = run(["--fail-on", "none", str(dirty)], capsys)
    assert code == 0
    code2, _out2, _ = run(["--fail-on", "critical", str(dirty)], capsys)
    assert code2 == 0  # high finding only


def test_image_selection_by_tag(tmp_path, capsys):
    dirty = write_legacy_tar(
        tmp_path / "dirty.tar",
        [({"app/.env": "DB_PASSWORD=S0me-Real-Password-9\n"}, [])],
        repo_tag="chosen:2.0",
    )
    code, out, _ = run(["--image", "chosen:2.0", str(dirty)], capsys)
    assert code == 1
    assert "chosen:2.0" in out
    code2, _out2, err2 = run(["--image", "missing:9", str(dirty)], capsys)
    assert code2 == 2
    assert "not found" in err2
