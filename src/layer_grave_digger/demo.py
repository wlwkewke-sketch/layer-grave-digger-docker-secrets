"""Build a small synthetic docker-save image for `layer-grave-digger demo`.

Everything here is invented for the demo. Token-shaped values are built
at runtime so no literal secret-shaped string sits in the source tree.
"""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from pathlib import Path


def _aws_key_id() -> str:
    return "AKIA" + "7Q2M9XK4P8W3ZN5R"


def _npm_token() -> str:
    return "npm_" + "Xk7Qa29Lm4Pz8Rt6Vw1Ys5Nb3Hj0Cd"


def _private_key_block() -> str:
    header = "-" * 5 + "BEGIN " + "RSA PRIVATE KEY" + "-" * 5
    body = "U1lOVEgUVElDLURFTU8tS0VZLU5PVA1SRUFMLUtFWQ=="
    footer = "-" * 5 + "END " + "RSA PRIVATE KEY" + "-" * 5
    return f"{header}\n{body}\n{footer}\n"


def _layer_tar(files: dict[str, str], whiteouts: list[str]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tf:
        for name, content in files.items():
            data = content.encode("utf-8")
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 0
            tf.addfile(info, io.BytesIO(data))
        for name in whiteouts:
            info = tarfile.TarInfo(name)
            info.size = 0
            info.mtime = 0
            tf.addfile(info, io.BytesIO(b""))
    return buffer.getvalue()


def _digest(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def build_demo_image(out_path: Path) -> Path:
    """Write a synthetic docker-save tarball to *out_path* and return it."""
    layer_ids = [_digest(f"demo-layer-{i}") for i in range(4)]

    env_file = (
        "# demo application settings (synthetic values)\n"
        f"AWS_ACCESS_KEY_ID={_aws_key_id()}\n"
        "DB_PASSWORD=DemoOnly-Battery-9123\n"
        "PORT=8080\n"
    )
    npmrc = f"//registry.npmjs.org/:_authToken={_npm_token()}\n"
    settings_example = (
        "API_KEY=your-key-here-for-example\n"
        "DB_PASSWORD=changeme\n"
    )

    layers = [
        _layer_tar(
            {
                "app/main.py": "print('hello from the demo image')\n",
                "etc/motd": "demo image\n",
            },
            [],
        ),
        _layer_tar(
            {
                "app/.env": env_file,
                "root/.npmrc": npmrc,
                "app/settings.example": settings_example,
            },
            [],
        ),
        _layer_tar(
            {
                "app/dist/bundle.js": (
                    "// build 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\n"
                    "console.log('bundle');\n"
                ),
                "app/id_rsa": _private_key_block(),
            },
            [],
        ),
        _layer_tar(
            {"app/README.txt": "cleaned up\n"},
            ["app/.wh..env", "root/.wh..npmrc"],
        ),
    ]

    config = {
        "architecture": "amd64",
        "os": "linux",
        "config": {
            "Env": [
                "PATH=/usr/local/bin:/usr/bin:/bin",
                "SERVICE_PASSWORD=DemoOnly-Service-4711",
            ],
            "Labels": {"app": "demo"},
        },
        "rootfs": {
            "type": "layers",
            "diff_ids": [f"sha256:{layer_id}" for layer_id in layer_ids],
        },
        "history": [
            {"created": "2026-01-01T00:00:00Z", "created_by": "/bin/sh -c #(nop) COPY base /"},
            {
                "created": "2026-01-01T00:01:00Z",
                "created_by": "/bin/sh -c #(nop) COPY app/.env root/.npmrc /app/",
            },
            {
                "created": "2026-01-01T00:02:00Z",
                "created_by": "/bin/sh -c #(nop) COPY app /app",
            },
            {
                "created": "2026-01-01T00:03:00Z",
                "created_by": "/bin/sh -c RUN rm /app/.env /root/.npmrc",
            },
        ],
    }
    config_name = _digest("demo-config") + ".json"
    manifest = [
        {
            "Config": config_name,
            "RepoTags": ["demo-app:latest"],
            "Layers": [f"{layer_id}/layer.tar" for layer_id in layer_ids],
        }
    ]

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(out_path, "w") as tf:
        def add_bytes(name: str, data: bytes) -> None:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 0
            tf.addfile(info, io.BytesIO(data))

        add_bytes(config_name, json.dumps(config, indent=2).encode("utf-8"))
        add_bytes("manifest.json", json.dumps(manifest, indent=2).encode("utf-8"))
        for layer_id, data in zip(layer_ids, layers, strict=True):
            add_bytes(f"{layer_id}/layer.tar", data)
    return out_path
