"""Regression tests for the quality review findings Q1, Q2 and Q3."""

import hashlib
import io
import json
import tarfile

import pytest
from helpers import AWS_ID, layer_bytes, write_legacy_tar, write_oci_layout

from layer_grave_digger.cli import main
from layer_grave_digger.image import InputError, detect_and_load


def run(argv, capsys):
    code = main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha512_hex(data: bytes) -> str:
    return hashlib.sha512(data).hexdigest()


def _add_attestation(root, *, by_annotation=True, by_platform=True):
    """Prepend an attestation manifest entry to an OCI layout's index."""
    blobs = root / "blobs" / "sha256"
    att_layer = layer_bytes(
        {
            "attestation.json": (
                '{"_type":"https://in-toto.io/Statement/v0.1",'
                '"predicateType":"https://slsa.dev/provenance/v0.2"}'
            )
        }
    )
    att_layer_digest = _sha256_hex(att_layer)
    (blobs / att_layer_digest).write_bytes(att_layer)
    att_config = (
        b'{"architecture":"unknown","os":"unknown","config":{},'
        b'"rootfs":{"type":"layers","diff_ids":[]}}'
    )
    att_config_digest = _sha256_hex(att_config)
    (blobs / att_config_digest).write_bytes(att_config)
    att_manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": f"sha256:{att_config_digest}",
            "size": len(att_config),
        },
        "layers": [
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": f"sha256:{att_layer_digest}",
                "size": len(att_layer),
            }
        ],
    }
    if by_annotation:
        att_manifest["annotations"] = {
            "vnd.docker.reference.type": "attestation-manifest"
        }
    blob = json.dumps(att_manifest).encode()
    (blobs / _sha256_hex(blob)).write_bytes(blob)
    entry = {
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "digest": f"sha256:{_sha256_hex(blob)}",
        "size": len(blob),
    }
    if by_annotation:
        entry["annotations"] = {"vnd.docker.reference.type": "attestation-manifest"}
    if by_platform:
        entry["platform"] = {"architecture": "unknown", "os": "unknown"}
    index = json.loads((root / "index.json").read_text(encoding="utf-8"))
    index["manifests"] = [entry] + index["manifests"]
    (root / "index.json").write_text(json.dumps(index), encoding="utf-8")
    return att_manifest, blob


def _dirty_layers():
    return [
        ({"app/.env": f"AWS_ACCESS_KEY_ID={AWS_ID}\n"}, []),
        ({}, ["app/.wh..env"]),
    ]


def test_attestation_manifest_first_is_not_scanned_as_image(tmp_path, capsys):
    root = write_oci_layout(tmp_path / "attest-first", _dirty_layers())
    _add_attestation(root)
    code, out, _err = run([str(root)], capsys)
    assert code == 1
    assert "DELETED-SECRET" in out
    assert "app/.env" in out


def test_attestation_by_platform_only_is_skipped(tmp_path, capsys):
    root = write_oci_layout(tmp_path / "attest-platform", _dirty_layers())
    _add_attestation(root, by_annotation=False, by_platform=True)
    code, out, _err = run([str(root)], capsys)
    assert code == 1
    assert "DELETED-SECRET" in out


def test_attestation_by_annotation_only_is_skipped(tmp_path, capsys):
    root = write_oci_layout(tmp_path / "attest-annot", _dirty_layers())
    _add_attestation(root, by_annotation=True, by_platform=False)
    code, out, _err = run([str(root)], capsys)
    assert code == 1
    assert "DELETED-SECRET" in out


def test_index_with_only_attestation_falls_back_without_error(tmp_path, capsys):
    root = tmp_path / "only-attest"
    write_oci_layout(root, [({"app/main.py": "print(1)\n"}, [])])
    index = json.loads((root / "index.json").read_text(encoding="utf-8"))
    _add_attestation(root)
    # Drop the real image entry, leaving only the attestation entry.
    index = json.loads((root / "index.json").read_text(encoding="utf-8"))
    index["manifests"] = index["manifests"][:1]
    (root / "index.json").write_text(json.dumps(index), encoding="utf-8")
    code, out, err = run([str(root)], capsys)
    assert code == 0
    assert "Traceback" not in out + err


def test_nested_index_attestation_first_is_skipped(tmp_path, capsys):
    root = write_oci_layout(tmp_path / "nested-attest", _dirty_layers())
    _manifest, att_blob = _add_attestation(root)
    blobs = root / "blobs" / "sha256"
    index = json.loads((root / "index.json").read_text(encoding="utf-8"))
    inner_blob = json.dumps(index).encode()
    inner_digest = _sha256_hex(inner_blob)
    (blobs / inner_digest).write_bytes(inner_blob)
    outer = {
        "schemaVersion": 2,
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "digest": f"sha256:{inner_digest}",
                "size": len(inner_blob),
            }
        ],
    }
    (root / "index.json").write_text(json.dumps(outer), encoding="utf-8")
    code, out, _err = run([str(root)], capsys)
    assert code == 1
    assert "DELETED-SECRET" in out


def _write_sha512_layout(root):
    root.mkdir(parents=True, exist_ok=True)
    bdir = root / "blobs" / "sha512"
    bdir.mkdir(parents=True, exist_ok=True)
    layer_ids = [hashlib.sha256(f"q2-layer-{i}".encode()).hexdigest() for i in range(2)]
    layer_blobs = [
        layer_bytes({"app/.env": f"AWS_ACCESS_KEY_ID={AWS_ID}\n"}),
        layer_bytes({}, ["app/.wh..env"]),
    ]
    layer_refs = []
    for blob in layer_blobs:
        digest = _sha512_hex(blob)
        (bdir / digest).write_bytes(blob)
        layer_refs.append(
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": f"sha512:{digest}",
                "size": len(blob),
            }
        )
    config = {
        "config": {"Env": []},
        "rootfs": {"type": "layers", "diff_ids": [f"sha256:{i}" for i in layer_ids]},
        "history": [{"created_by": f"step {i}"} for i in range(2)],
    }
    config_blob = json.dumps(config).encode()
    config_digest = _sha512_hex(config_blob)
    (bdir / config_digest).write_bytes(config_blob)
    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": f"sha512:{config_digest}",
            "size": len(config_blob),
        },
        "layers": layer_refs,
    }
    manifest_blob = json.dumps(manifest).encode()
    manifest_digest = _sha512_hex(manifest_blob)
    (bdir / manifest_digest).write_bytes(manifest_blob)
    index = {
        "schemaVersion": 2,
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": f"sha512:{manifest_digest}",
                "size": len(manifest_blob),
                "annotations": {"org.opencontainers.image.ref.name": "sha512-app:1.0"},
            }
        ],
    }
    (root / "index.json").write_text(json.dumps(index), encoding="utf-8")
    (root / "oci-layout").write_text(
        json.dumps({"imageLayoutVersion": "1.0.0"}), encoding="utf-8"
    )
    return root


def test_sha512_oci_layout_folder_scans(tmp_path, capsys):
    root = _write_sha512_layout(tmp_path / "oci-sha512")
    code, out, _err = run([str(root)], capsys)
    assert code == 1
    assert "DELETED-SECRET" in out


def test_sha512_oci_tar_scans(tmp_path, capsys):
    root = _write_sha512_layout(tmp_path / "oci-sha512-src")
    archive = tmp_path / "oci-sha512.tar"
    with tarfile.open(archive, "w") as tf:
        for file in sorted(root.rglob("*")):
            if file.is_file():
                tf.add(file, file.relative_to(root).as_posix())
    code, out, _err = run([str(archive)], capsys)
    assert code == 1
    assert "DELETED-SECRET" in out


def test_unknown_digest_algorithm_is_rejected(tmp_path):
    root = _write_sha512_layout(tmp_path / "bad-algo")
    index = json.loads((root / "index.json").read_text(encoding="utf-8"))
    digest = index["manifests"][0]["digest"].replace("sha512:", "sha999:")
    index["manifests"][0]["digest"] = digest
    (root / "index.json").write_text(json.dumps(index), encoding="utf-8")
    with pytest.raises(InputError, match="malformed"):
        detect_and_load(
            str(root), max_file_size=1024 * 1024, entropy_threshold=4.5
        )


def _write_multi_tag_tar(path):
    write_legacy_tar(
        path,
        [({"app/.env": f"AWS_ACCESS_KEY_ID={AWS_ID}\n"}, [])],
        repo_tag="app:1.0",
    )
    members = {}
    with tarfile.open(path) as tf:
        for member in tf.getmembers():
            members[member.name] = tf.extractfile(member).read()
    manifest = json.loads(members["manifest.json"])
    manifest[0]["RepoTags"] = ["app:1.0", "app:other"]
    members["manifest.json"] = json.dumps(manifest).encode()
    with tarfile.open(path, "w") as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 0
            tf.addfile(info, io.BytesIO(data))
    return path


def test_second_repo_tag_selects_legacy_entry(tmp_path, capsys):
    archive = _write_multi_tag_tar(tmp_path / "multi-tag.tar")
    code, out, _err = run(["--image", "app:other", str(archive)], capsys)
    assert code == 1
    assert "app:other" in out
    code2, out2, _err2 = run(["--image", "app:1.0", str(archive)], capsys)
    assert code2 == 1
    assert "app:1.0" in out2


def test_missing_image_error_lists_all_repo_tags(tmp_path, capsys):
    archive = _write_multi_tag_tar(tmp_path / "multi-tag.tar")
    code, _out, err = run(["--image", "nope:9", str(archive)], capsys)
    assert code == 2
    assert "app:1.0" in err
    assert "app:other" in err
