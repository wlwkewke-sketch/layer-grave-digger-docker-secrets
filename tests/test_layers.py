"""Layer walking: whiteouts, overwrites, history, formats."""

import gzip
import tarfile

from helpers import (
    AWS_ID,
    GITHUB_TOKEN,
    PRIVATE_HEADER,
    PRIVATE_KEY_TEXT,
    write_legacy_tar,
    write_oci_layout,
    write_oci_tar,
)

from layer_grave_digger.findings import build_findings
from layer_grave_digger.image import detect_and_load


def load(path, **kwargs):
    kwargs.setdefault("max_file_size", 10 * 1024 * 1024)
    kwargs.setdefault("entropy_threshold", 4.7)
    return detect_and_load(str(path), **kwargs)


def codes(findings):
    return [finding.code for finding in findings]


def test_deleted_secret_via_whiteout(tmp_path):
    path = write_legacy_tar(
        tmp_path / "img.tar",
        [
            ({"app/main.py": "print('ok')\n"}, []),
            ({"app/.env": f"AWS_ACCESS_KEY_ID={AWS_ID}\n"}, []),
            ({"app/README": "clean\n"}, ["app/.wh..env"]),
        ],
        history=[
            {"created_by": "/bin/sh -c #(nop) COPY base /"},
            {"created_by": "/bin/sh -c #(nop) COPY .env /app/"},
            {"created_by": "/bin/sh -c RUN rm /app/.env"},
        ],
    )
    image = load(path)
    findings = build_findings(image)
    assert "DELETED-SECRET" in codes(findings)
    deleted = [f for f in findings if f.code == "DELETED-SECRET"][0]
    assert deleted.evidence[0].layer_index == 1
    assert "deleted by a whiteout in layer 2" in (deleted.evidence[0].status_note or "")
    assert deleted.evidence[0].instruction == "/bin/sh -c #(nop) COPY .env /app/"
    assert "app/.env" not in image.final_view


def test_visible_secret_in_final_layer(tmp_path):
    path = write_legacy_tar(
        tmp_path / "img.tar",
        [({"app/id_rsa": PRIVATE_KEY_TEXT}, [])],
    )
    findings = build_findings(load(path))
    assert codes(findings) == ["VISIBLE-SECRET"]
    assert findings[0].severity == "critical"
    assert findings[0].still_visible is True


def test_opaque_whiteout_hides_lower_dir(tmp_path):
    path = write_legacy_tar(
        tmp_path / "img.tar",
        [
            ({"secret/token.txt": f"{GITHUB_TOKEN}\n", "secret/readme": "x\n"}, []),
            ({"secret/new.txt": "fresh\n"}, ["secret/.wh..wh..opq"]),
        ],
    )
    image = load(path)
    findings = build_findings(image)
    assert "DELETED-SECRET" in codes(findings)
    deleted = [f for f in findings if f.code == "DELETED-SECRET"][0]
    assert "opaque" in (deleted.evidence[0].status_note or "")
    assert "secret/new.txt" in image.final_view


def test_overwritten_secret_is_deleted_kind(tmp_path):
    path = write_legacy_tar(
        tmp_path / "img.tar",
        [
            ({"app/config.txt": f"token={GITHUB_TOKEN}\n"}, []),
            ({"app/config.txt": "token=rotated-clean-value\n"}, []),
        ],
    )
    findings = build_findings(load(path))
    assert "DELETED-SECRET" in codes(findings)
    deleted = [f for f in findings if f.code == "DELETED-SECRET"][0]
    assert "overwritten in layer 1" in (deleted.evidence[0].status_note or "")


def test_history_and_env_secrets(tmp_path):
    path = write_legacy_tar(
        tmp_path / "img.tar",
        [({"app/main.py": "print(1)\n"}, [])],
        history=[
            {"created_by": f"/bin/sh -c curl -H 'Authorization: Bearer {GITHUB_TOKEN}' https://x.invalid"},
            {"created_by": "/bin/sh -c #(nop) ENV PLAIN=1", "empty_layer": True},
        ],
        env=["SERVICE_PASSWORD=Hist0ry-Secret-99", "PATH=/usr/bin"],
    )
    findings = build_findings(load(path))
    history_findings = [f for f in findings if f.code == "HISTORY-SECRET"]
    assert len(history_findings) == 2
    sources = {f.evidence[0].source for f in history_findings}
    assert "history[0]" in sources
    assert any(str(source).startswith("config.Env") for source in sources)


def test_clean_image_has_no_findings(tmp_path):
    path = write_legacy_tar(
        tmp_path / "img.tar",
        [
            (
                {
                    "app/main.py": "print('hello')\n",
                    "app/.env.example": "API_KEY=your-key-here-for-example\n",
                    "app/settings.py": "DEBUG=False\nPORT=8080\n",
                },
                [],
            ),
            ({"app/README": "docs\n"}, ["app/.wh.main.py"]),
        ],
    )
    image = load(path)
    assert build_findings(image) == []
    assert "app/main.py" not in image.final_view


def test_gzip_layer_tar_loads(tmp_path):
    path = write_legacy_tar(
        tmp_path / "img.tar",
        [({"app/.env": "DB_PASSWORD=S0me-Real-Password-9\n"}, [])],
        gzip_layers=True,
    )
    findings = build_findings(load(path))
    assert codes(findings) == ["VISIBLE-SECRET"]


def test_gzipped_outer_tarball(tmp_path):
    plain = write_legacy_tar(
        tmp_path / "img.tar",
        [
            ({"app/.env": f"AWS_ACCESS_KEY_ID={AWS_ID}\n"}, []),
            ({"app/x.txt": "hi\n"}, ["app/.wh..env"]),
            ({"app/y.txt": "bye\n"}, []),
        ],
    )
    gz_path = tmp_path / "img.tar.gz"
    with open(plain, "rb") as src, gzip.open(gz_path, "wb") as dst:
        dst.write(src.read())
    findings = build_findings(load(gz_path))
    assert "DELETED-SECRET" in codes(findings)


def test_oci_layout_folder(tmp_path):
    root = write_oci_layout(
        tmp_path / "oci",
        [
            ({"app/.env": f"AWS_ACCESS_KEY_ID={AWS_ID}\n"}, []),
            ({"app/x": "y\n"}, ["app/.wh..env"]),
        ],
        env=["API_TOKEN=Oc1-Secret-Value-42"],
    )
    image = load(root)
    assert "OCI" in image.detected_format
    findings = build_findings(image)
    assert "DELETED-SECRET" in codes(findings)
    assert any(f.code == "HISTORY-SECRET" for f in findings)


def test_oci_layout_tarball(tmp_path):
    tar_path = write_oci_tar(
        tmp_path / "oci.tar",
        [({"app/id_rsa": PRIVATE_KEY_TEXT}, [])],
    )
    image = load(tar_path)
    assert "OCI" in image.detected_format
    assert codes(build_findings(image)) == ["VISIBLE-SECRET"]


def test_extracted_folder_is_single_layer(tmp_path):
    root = tmp_path / "rootfs"
    (root / "app").mkdir(parents=True)
    (root / "app" / ".env").write_text("DB_PASSWORD=S0me-Real-Password-9\n", encoding="utf-8")
    image = load(root)
    assert "extracted folder" in image.detected_format
    findings = build_findings(image)
    assert codes(findings) == ["VISIBLE-SECRET"]
    assert any("no layer history" in note for note in image.notes)


def test_traversal_members_skipped_and_links_not_followed(tmp_path):
    path = tmp_path / "img.tar"
    evil_layer = __import__("io").BytesIO()
    with tarfile.open(fileobj=evil_layer, mode="w") as tf:
        import io as _io

        data = f"AWS_ACCESS_KEY_ID={AWS_ID}\n".encode()
        info = tarfile.TarInfo("../escape/.env")
        info.size = len(data)
        tf.addfile(info, _io.BytesIO(data))
        link = tarfile.TarInfo("app/link.env")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/passwd"
        tf.addfile(link)
        ok = tarfile.TarInfo("app/ok.txt")
        ok_data = b"hello\n"
        ok.size = len(ok_data)
        tf.addfile(ok, _io.BytesIO(ok_data))
    layer = evil_layer.getvalue()
    import io
    import json

    config = {"config": {"Env": []}, "history": [{"created_by": "COPY /"}]}
    manifest = [{"Config": "cfg.json", "RepoTags": ["t:1"], "Layers": ["l/layer.tar"]}]
    with tarfile.open(path, "w") as tf:
        for name, data in (
            ("cfg.json", json.dumps(config).encode()),
            ("manifest.json", json.dumps(manifest).encode()),
            ("l/layer.tar", layer),
        ):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    image = load(path)
    assert image.counters.get("skipped_traversal", 0) == 1
    assert image.counters.get("links_skipped", 0) >= 1
    assert build_findings(image) == []


def test_oversize_file_skipped_but_filename_checked(tmp_path):
    path = write_legacy_tar(
        tmp_path / "img.tar",
        [
            (
                {
                    "app/big.txt": f"AWS_ACCESS_KEY_ID={AWS_ID}\n" ,
                    "app/id_rsa": PRIVATE_KEY_TEXT,
                },
                [],
            )
        ],
    )
    image = load(path, max_file_size=10)
    assert image.counters.get("skipped_large_files", 0) >= 1
    findings = build_findings(image)
    # The private key file is tiny enough via its marker? No: both files are
    # scanned under a 10-byte cap only by name; id_rsa is 70+ bytes so it is
    # reported by filename, big.txt is skipped entirely.
    assert any(f.code == "CREDENTIAL-FILE" for f in findings)
    assert all(AWS_ID not in _evidence_values(f) for f in findings)


def _evidence_values(finding) -> str:
    return " ".join(ev.value for ev in finding.evidence)


def test_credential_file_deleted(tmp_path):
    path = write_legacy_tar(
        tmp_path / "img.tar",
        [
            ({"root/.netrc": "machine db.example.test login svc password S0mePassw0rd9\n"}, []),
            ({"root/readme": "x\n"}, ["root/.wh..netrc"]),
        ],
    )
    findings = build_findings(load(path))
    assert any(f.code == "CREDENTIAL-FILE" for f in findings)


def test_single_layer_tar_without_manifest(tmp_path):
    import io

    path = tmp_path / "layer.tar"
    with tarfile.open(path, "w") as tf:
        data = (PRIVATE_HEADER + "\nU1lOVEgUVElDLURFTU8=\n").encode()
        info = tarfile.TarInfo("app/key.pem")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    image = load(path)
    assert "single layer" in image.detected_format
    assert codes(build_findings(image)) == ["VISIBLE-SECRET"]
