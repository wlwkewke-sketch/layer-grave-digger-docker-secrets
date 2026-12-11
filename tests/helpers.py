"""Synthetic image builders for tests. All values are invented."""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from pathlib import Path

AWS_ID = "AKIA" + "7Q2M9XK4P8W3ZN5R"
GITHUB_TOKEN = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"
PRIVATE_HEADER = "-" * 5 + "BEGIN " + "RSA PRIVATE KEY" + "-" * 5
PRIVATE_KEY_TEXT = PRIVATE_HEADER + "\nU1lOVEgUVElDLURFTU8tS0VZLU5PVA1SRUFMLUtFWQ==\n"


def _digest(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def layer_bytes(
    files: dict[str, str | bytes],
    extra_names: list[str] | None = None,
    *,
    gzip: bool = False,
) -> bytes:
    buffer = io.BytesIO()
    mode = "w:gz" if gzip else "w"
    with tarfile.open(fileobj=buffer, mode=mode) as tf:
        for name, content in files.items():
            data = content.encode() if isinstance(content, str) else content
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 0
            tf.addfile(info, io.BytesIO(data))
        for name in extra_names or []:
            info = tarfile.TarInfo(name)
            info.size = 0
            info.mtime = 0
            tf.addfile(info, io.BytesIO(b""))
    return buffer.getvalue()


def _config(layer_ids: list[str], history: list[dict] | None, env: list[str] | None) -> dict:
    return {
        "config": {"Env": env or []},
        "rootfs": {
            "type": "layers",
            "diff_ids": [f"sha256:{layer_id}" for layer_id in layer_ids],
        },
        "history": history
        or [
            {"created_by": f"/bin/sh -c #(nop) step {i}"}
            for i in range(len(layer_ids))
        ],
    }


def write_legacy_tar(
    path: Path,
    layers: list[tuple[dict[str, str | bytes], list[str]]],
    *,
    history: list[dict] | None = None,
    env: list[str] | None = None,
    repo_tag: str = "test-app:1.0",
    gzip_layers: bool = False,
) -> Path:
    layer_ids = [_digest(f"layer-{i}-{path.name}") for i in range(len(layers))]
    config = _config(layer_ids, history, env)
    config_name = _digest(f"config-{path.name}") + ".json"
    layer_blobs = [
        layer_bytes(files, whiteouts, gzip=gzip_layers) for files, whiteouts in layers
    ]
    manifest = [
        {
            "Config": config_name,
            "RepoTags": [repo_tag],
            "Layers": [f"{layer_id}/layer.tar" for layer_id in layer_ids],
        }
    ]
    path.parent.mkdir(parents=True, exist_ok=True)
    members = [
        (config_name, json.dumps(config).encode()),
        ("manifest.json", json.dumps(manifest).encode()),
    ] + [
        (f"{layer_id}/layer.tar", blob)
        for layer_id, blob in zip(layer_ids, layer_blobs, strict=True)
    ]
    with tarfile.open(path, "w") as tf:
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 0
            tf.addfile(info, io.BytesIO(data))
    return path


def write_oci_layout(
    root: Path,
    layers: list[tuple[dict[str, str | bytes], list[str]]],
    *,
    env: list[str] | None = None,
    repo_name: str = "test-app:1.0",
) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    blobs = root / "blobs" / "sha256"
    blobs.mkdir(parents=True, exist_ok=True)
    layer_ids = [_digest(f"oci-layer-{i}-{root.name}") for i in range(len(layers))]
    layer_refs = []
    for layer_id, (files, whiteouts) in zip(layer_ids, layers, strict=True):
        blob = layer_bytes(files, whiteouts, gzip=True)
        digest = _digest(f"oci-blob-{layer_id}")
        (blobs / digest).write_bytes(blob)
        layer_refs.append(
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": f"sha256:{digest}",
                "size": len(blob),
            }
        )
    config = _config(layer_ids, None, env)
    config_blob = json.dumps(config).encode()
    config_digest = _digest(f"oci-config-{root.name}")
    (blobs / config_digest).write_bytes(config_blob)
    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": f"sha256:{config_digest}",
            "size": len(config_blob),
        },
        "layers": layer_refs,
    }
    manifest_blob = json.dumps(manifest).encode()
    manifest_digest = _digest(f"oci-manifest-{root.name}")
    (blobs / manifest_digest).write_bytes(manifest_blob)
    index = {
        "schemaVersion": 2,
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": f"sha256:{manifest_digest}",
                "size": len(manifest_blob),
                "annotations": {"org.opencontainers.image.ref.name": repo_name},
            }
        ],
    }
    (root / "index.json").write_text(json.dumps(index), encoding="utf-8")
    (root / "oci-layout").write_text(
        json.dumps({"imageLayoutVersion": "1.0.0"}), encoding="utf-8"
    )
    return root


def write_oci_tar(path: Path, layers) -> Path:
    """Pack an OCI layout folder into a tar at *path*."""
    layout = path.with_suffix(".oci-dir")
    write_oci_layout(layout, layers)
    with tarfile.open(path, "w") as tf:
        for file in sorted(layout.rglob("*")):
            if file.is_file():
                tf.add(file, file.relative_to(layout).as_posix())
    return path
