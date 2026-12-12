"""Image archive loading: docker-save tar, OCI layout, extracted folder.

Layers are walked in order. Nothing is extracted to disk. Whiteouts
(``.wh.<name>`` and opaque ``.wh..wh..opq``) remove lower-layer files from
the final view, but the earlier occurrence is kept: a deleted secret is
still in the archive and still pullable by anyone with the image.
"""

from __future__ import annotations

import json
import os
import re
import stat
import tarfile
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO

from layer_grave_digger import _safe_json as safe_json
from layer_grave_digger import detectors

MAX_JSON_BYTES = 10 * 1024 * 1024
MAX_LAYER_MEMBERS = 200_000
_DIGEST_RE = re.compile(r"[0-9a-fA-F]{64}")
_DIGEST_HEX_LENGTHS = {"sha256": 64, "sha384": 96, "sha512": 128}


class InputError(ValueError):
    """User-facing input problem. Printed without a traceback."""


@dataclass
class LayerInfo:
    index: int
    digest: str
    size: int = 0
    instruction: str | None = None

    @property
    def short_digest(self) -> str:
        digest = self.digest
        if digest.startswith("sha256:"):
            return "sha256:" + digest[7:19]
        if _DIGEST_RE.fullmatch(digest):
            return "sha256:" + digest[:12]
        return digest


@dataclass
class Occurrence:
    path: str
    layer_index: int
    size: int
    hits: list[detectors.Hit] = field(default_factory=list)
    sensitive: str | None = None
    deleted_in_layer: int | None = None
    deletion_kind: str | None = None  # whiteout | opaque | overwritten


@dataclass
class HistorySource:
    label: str  # e.g. history[3], config.Env, config.Labels.<key>
    text: str
    instruction: str | None = None


@dataclass
class ImageData:
    input_path: str
    detected_format: str
    image_name: str | None = None
    layers: list[LayerInfo] = field(default_factory=list)
    occurrences: list[Occurrence] = field(default_factory=list)
    final_view: dict[str, int] = field(default_factory=dict)  # path -> occurrence idx
    notes: list[str] = field(default_factory=list)
    history_sources: list[HistorySource] = field(default_factory=list)
    counters: dict[str, int] = field(default_factory=dict)

    def bump(self, key: str, amount: int = 1) -> None:
        self.counters[key] = self.counters.get(key, 0) + amount

    @property
    def file_count(self) -> int:
        return len(self.occurrences)

    @property
    def deleted_count(self) -> int:
        return sum(1 for occ in self.occurrences if occ.deleted_in_layer is not None)

    def is_visible(self, occ: Occurrence) -> bool:
        idx = self.final_view.get(occ.path)
        return (
            idx is not None
            and self.occurrences[idx] is occ
            and occ.deleted_in_layer is None
        )


def _normalize_member_name(name: str) -> str | None:
    """Normalise a tar member name to a safe relative POSIX path.

    Returns None for names that escape the root (``..`` segments); those
    are counted and skipped, never followed.
    """
    cleaned = name.replace("\\", "/")
    parts = [part for part in cleaned.split("/") if part not in ("", ".")]
    if any(part == ".." for part in parts):
        return None
    if not parts:
        return None
    return "/".join(parts)


def _contained_path(root: Path, candidate: Path) -> Path | None:
    """Resolved *candidate* if it stays inside *root* (symlinks resolved).

    Folder loaders take layer/config/blob names from archive metadata, so
    a hostile ``../`` or a symlink must not turn into a read outside the
    folder the user pointed at.
    """
    try:
        resolved_root = root.resolve()
        resolved = candidate.resolve()
    except OSError:
        return None
    if resolved == resolved_root or resolved_root in resolved.parents:
        return resolved
    return None


def _read_json_file(path: Path, what: str, require_object: bool = True):
    with path.open("rb") as handle:
        data = handle.read(MAX_JSON_BYTES + 1)
    if len(data) > MAX_JSON_BYTES:
        raise InputError(f"{what} is too large to be metadata ({len(data)} bytes)")
    try:
        parsed = safe_json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise InputError(f"{what} is not valid JSON: {exc}") from exc
    if require_object and not isinstance(parsed, dict):
        raise InputError(f"{what} must be a JSON object")
    return parsed


def _repo_tags(entry) -> list[str]:
    if not isinstance(entry, dict):
        return []
    tags = entry.get("RepoTags")
    if isinstance(tags, list):
        return [tag for tag in tags if isinstance(tag, str)]
    return []


def _is_attestation_entry(entry) -> bool:
    """True for an OCI index entry that is not an image manifest.

    BuildKit/buildx pushes provenance and SBOM attestations into the
    same index as the platform images, marked with the
    attestation-manifest reference type and an unknown/unknown
    platform. Scanning one of those instead of the image reports the
    wrong layers.
    """
    if not isinstance(entry, dict):
        return False
    annotations = entry.get("annotations")
    if (
        isinstance(annotations, dict)
        and annotations.get("vnd.docker.reference.type") == "attestation-manifest"
    ):
        return True
    platform = entry.get("platform")
    return (
        isinstance(platform, dict)
        and platform.get("architecture") == "unknown"
        and platform.get("os") == "unknown"
    )


def _common_tar_prefix(names: list[str]) -> str:
    """Single top folder wrapping every entry, e.g. ``bundle/`` in a tar
    made with ``tar -cf x.tar bundle``. Returns "" when there is none."""
    normalized = [
        cleaned
        for cleaned in (_normalize_member_name(name) for name in names)
        if cleaned
    ]
    firsts = {name.split("/", 1)[0] for name in normalized if "/" in name}
    if len(firsts) != 1:
        return ""
    first = next(iter(firsts))
    if {name for name in normalized if "/" not in name} - {first}:
        return ""
    prefix = first + "/"
    stripped = {
        name[len(prefix):] for name in normalized if name.startswith(prefix)
    }
    if "manifest.json" in stripped or "index.json" in stripped:
        return prefix
    return ""


def _peek_json_member(path: Path, raw_name: str | None):
    """Parsed JSON of one tar member, or None when unreadable. Used to
    tell a wrapped docker/OCI archive from a plain layer tar whose top
    folder merely contains its own manifest.json/index.json file."""
    if raw_name is None:
        return None
    try:
        with tarfile.open(path, "r:*") as tf:
            handle = tf.extractfile(tf.getmember(raw_name))
            if handle is None:
                return None
            data = handle.read(MAX_JSON_BYTES + 1)
            if len(data) > MAX_JSON_BYTES:
                return None
            return safe_json.loads(data.decode("utf-8"))
    except (
        tarfile.TarError,
        OSError,
        EOFError,
        KeyError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        RecursionError,
    ):
        return None


def _is_text_like(data: bytes) -> bool:
    if not data:
        return True
    sample = data[:8192]
    if b"\x00" in sample:
        return False
    # Valid UTF-8 is text even when multi-byte characters push the ASCII
    # printable ratio under the threshold (a tiny file whose whole content
    # is a few unicode characters plus one secret line).
    try:
        text_sample = sample.decode("utf-8")
    except UnicodeDecodeError:
        # The 8192-byte cut may split one multi-byte character at the end.
        text_sample = None
        for trim in (1, 2, 3):
            try:
                text_sample = sample[:-trim].decode("utf-8")
                break
            except UnicodeDecodeError:
                continue
        if text_sample is None:
            printable = sum(1 for byte in sample if byte in (9, 10, 13) or 32 <= byte < 127)
            return printable / len(sample) > 0.85
    controls = sum(
        1 for ch in text_sample if (ord(ch) < 32 and ch not in "\t\n\r") or ord(ch) == 127
    )
    return controls / max(1, len(text_sample)) <= 0.15


def _delete_under(
    image: ImageData, target: str, layer_index: int, kind: str
) -> int:
    removed = 0
    for path in list(image.final_view):
        if path == target or path.startswith(target + "/"):
            occ = image.occurrences[image.final_view.pop(path)]
            if occ.deleted_in_layer is None:
                occ.deleted_in_layer = layer_index
                occ.deletion_kind = kind
            removed += 1
    return removed


def _drop_final_view(image: ImageData, path: str, layer_index: int) -> None:
    """A link or directory now sits where a file was: the earlier file
    content is no longer the thing at that path in the final view."""
    idx = image.final_view.pop(path, None)
    if idx is None:
        return
    occ = image.occurrences[idx]
    if occ.deleted_in_layer is None:
        occ.deleted_in_layer = layer_index
        occ.deletion_kind = "overwritten"


def _process_layer(
    image: ImageData,
    layer_index: int,
    members: Iterable[tuple[str, int, str, IO[bytes] | None]],
    *,
    max_file_size: int,
    entropy_threshold: float,
    scan_encoded: bool = False,
) -> None:
    """members yields (name, size, kind, reader); kind is file/dir/link."""
    opaque_dirs: list[str] = []
    member_count = 0
    for raw_name, size, kind, reader in members:
        member_count += 1
        if member_count > MAX_LAYER_MEMBERS:
            image.notes.append(
                f"layer {layer_index}: stopped after {MAX_LAYER_MEMBERS} members "
                "(member cap); later files in this layer were not scanned"
            )
            break
        # Normalise first: layer tars in the wild prefix entries with
        # "./" (or "/"), and a whiteout must match the same normalised
        # path space as the files it deletes.
        path = _normalize_member_name(raw_name)
        if path is None:
            image.bump("skipped_traversal")
            continue
        parts = path.split("/")
        base = parts[-1]
        directory = "/".join(parts[:-1])
        if base == ".wh..wh..opq":
            opaque_dirs.append(directory)
            continue
        if base.startswith(".wh.") and len(base) > 4:
            target_name = base[4:]
            if target_name not in ("", ".", ".."):
                target = f"{directory}/{target_name}" if directory else target_name
                removed = _delete_under(image, target, layer_index, "whiteout")
                image.bump("whiteouts", removed)
                if removed == 0:
                    image.bump("orphan_whiteouts")
            continue
        if kind == "link":
            image.bump("links_skipped")
            _drop_final_view(image, path, layer_index)
            continue
        if kind == "dir":
            _drop_final_view(image, path, layer_index)
            continue
        # Regular file.
        kind_sensitive = detectors.sensitive_kind(path)
        hits: list[detectors.Hit] = []
        sensitive: str | None = None
        if size > max_file_size:
            image.bump("skipped_large_files")
            if kind_sensitive and size > 0:
                sensitive = kind_sensitive
                hits = [detectors.Hit("sensitive-file", f"{kind_sensitive} ({path})")]
        else:
            data = b""
            read_failed = False
            if reader is not None:
                try:
                    data = reader.read(max_file_size + 1)
                except (OSError, EOFError, tarfile.TarError):
                    read_failed = True
            if read_failed:
                image.bump("skipped_unreadable_files")
                if kind_sensitive and size > 0:
                    sensitive = kind_sensitive
                    hits = [detectors.Hit("sensitive-file", f"{kind_sensitive} ({path})")]
            elif len(data) > max_file_size:
                image.bump("skipped_large_files")
                if kind_sensitive and size > 0:
                    sensitive = kind_sensitive
                    hits = [detectors.Hit("sensitive-file", f"{kind_sensitive} ({path})")]
            elif data.startswith((b"\xff\xfe", b"\xfe\xff")) or _is_text_like(data):
                encoding = "utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8"
                text = data.decode(encoding, "ignore")
                result = detectors.scan_text(
                    path,
                    text,
                    entropy_threshold=entropy_threshold,
                    include_encoded=scan_encoded,
                )
                hits = result.hits
                sensitive = result.sensitive
                if sensitive and not hits and size > 0:
                    # Binary-ish sensitive file with no text hits: the name
                    # plus a non-empty body is still reportable evidence.
                    if sensitive in (
                        "ssh-private-key-file",
                        "password-database-file",
                        "pkcs12-keystore",
                        "key-file",
                    ):
                        hits = [
                            detectors.Hit("sensitive-file", f"{sensitive} ({path})")
                        ]
            else:
                image.bump("binary_files_skipped")
                if kind_sensitive and size > 0:
                    sensitive = kind_sensitive
                    hits = [detectors.Hit("sensitive-file", f"{kind_sensitive} ({path})")]
        previous = image.final_view.get(path)
        occ = Occurrence(
            path=path,
            layer_index=layer_index,
            size=size,
            hits=hits,
            sensitive=sensitive,
        )
        image.occurrences.append(occ)
        if previous is not None:
            prev_occ = image.occurrences[previous]
            if prev_occ.deleted_in_layer is None:
                prev_occ.deleted_in_layer = layer_index
                prev_occ.deletion_kind = "overwritten"
        image.final_view[path] = len(image.occurrences) - 1
    for directory in opaque_dirs:
        prefix = (directory + "/") if directory else ""
        for path in list(image.final_view):
            occ = image.occurrences[image.final_view[path]]
            if occ.layer_index < layer_index and (
                path == directory or (prefix and path.startswith(prefix)) or not prefix
            ):
                if occ.deleted_in_layer is None:
                    occ.deleted_in_layer = layer_index
                    occ.deletion_kind = "opaque"
                image.final_view.pop(path, None)
                image.bump("whiteouts")


def _tar_members(
    tf: tarfile.TarFile,
) -> Iterator[tuple[str, int, str, IO[bytes] | None]]:
    # Iterate lazily: getmembers() would read every header (and, for a
    # compressed layer, decompress toward the end) before the member cap
    # in _process_layer ever applies. The consumer reads each file before
    # the iterator advances, so extractfile stays valid.
    for member in tf:
        name = member.name
        if member.isdir():
            yield name, member.size, "dir", None
        elif member.issym() or member.islnk():
            yield name, member.size, "link", None
        elif member.isfile():
            reader = tf.extractfile(member)
            yield name, member.size, "file", reader
        else:
            yield name, member.size, "link", None


def _read_json_bytes(data: bytes, what: str) -> dict:
    if len(data) > MAX_JSON_BYTES:
        raise InputError(f"{what} is too large to be metadata ({len(data)} bytes)")
    try:
        parsed = safe_json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise InputError(f"{what} is not valid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise InputError(f"{what} must be a JSON object")
    return parsed


def _read_json_from_tar(tf: tarfile.TarFile, name: str) -> dict | None:
    member = tf.getmember(name) if name in tf.getnames() else None
    if member is None:
        return None
    handle = tf.extractfile(member)
    if handle is None:
        return None
    return _read_json_bytes(handle.read(MAX_JSON_BYTES + 1), name)


def _apply_config(image: ImageData, config: dict | None, config_label: str) -> None:
    if config is None:
        image.notes.append(f"no image config found ({config_label}); history unavailable")
        return
    if not isinstance(config, dict):
        image.notes.append("image config was not a JSON object; history unavailable")
        return
    history = config.get("history")
    if isinstance(history, list):
        empty_note_needed = False
        for pos, entry in enumerate(history):
            if not isinstance(entry, dict):
                continue
            created_by = entry.get("created_by")
            if isinstance(created_by, str) and created_by.strip():
                image.history_sources.append(
                    HistorySource(label=f"history[{pos}]", text=created_by)
                )
            if entry.get("empty_layer"):
                empty_note_needed = True
        if empty_note_needed:
            pass  # empty-layer entries still carry Env/ARG records worth scanning
    inner = config.get("config") if isinstance(config.get("config"), dict) else {}
    env = inner.get("Env") if isinstance(inner, dict) else None
    if isinstance(env, list):
        for item in env:
            if isinstance(item, str) and "=" in item:
                key, value = item.split("=", 1)
                if value and not detectors.is_placeholder(value):
                    image.history_sources.append(
                        HistorySource(
                            label=f"config.Env {key}",
                            text=f"{key}={value}",
                            instruction=f"ENV {key}",
                        )
                    )
    labels = inner.get("Labels") if isinstance(inner, dict) else None
    if isinstance(labels, dict):
        for key, value in labels.items():
            if isinstance(key, str) and isinstance(value, str) and value:
                # Keep the key in the scanned text: a secret-named label
                # key is context a bare value does not carry.
                image.history_sources.append(
                    HistorySource(
                        label=f"config.Labels {key}", text=f"{key}={value}"
                    )
                )
    # Map non-empty history entries onto layers in order.
    if isinstance(history, list) and image.layers:
        commands = [
            entry.get("created_by")
            for entry in history
            if isinstance(entry, dict)
            and not entry.get("empty_layer")
            and isinstance(entry.get("created_by"), str)
        ]
        for layer in image.layers:
            if layer.index < len(commands):
                layer.instruction = commands[layer.index]
            else:
                image.notes.append(
                    f"layer {layer.index} has no matching history entry "
                    f"({len(commands)} non-empty history entries for "
                    f"{len(image.layers)} layers)"
                )
                break


def _select_manifest_entry(
    entries: list, names: list[str | list[str] | None], requested: str | None
) -> int:
    if not entries:
        raise InputError("image manifest lists no images")
    if requested:
        for idx, name in enumerate(names):
            if name == requested or (
                isinstance(name, (list, tuple)) and requested in name
            ):
                return idx
        available_parts: list[str] = []
        for name in names:
            if isinstance(name, (list, tuple)):
                available_parts.extend(tag for tag in name if isinstance(tag, str))
            elif isinstance(name, str):
                available_parts.append(name)
        available = ", ".join(available_parts) or "(unnamed)"
        raise InputError(
            f"image {requested!r} not found; available images: {available}"
        )
    for idx, entry in enumerate(entries):
        if not _is_attestation_entry(entry):
            return idx
    return 0


class _LoaderOptions:
    def __init__(
        self,
        max_file_size: int,
        entropy_threshold: float,
        requested_image: str | None,
        tar_prefix: str = "",
        scan_encoded: bool = False,
    ) -> None:
        self.max_file_size = max_file_size
        self.entropy_threshold = entropy_threshold
        self.requested_image = requested_image
        # Single top folder wrapping an archive's entries, if any.
        self.tar_prefix = tar_prefix
        self.scan_encoded = scan_encoded


def _load_legacy_tar(
    path: Path, opts: _LoaderOptions, prefix: str = ""
) -> ImageData:
    try:
        tf = tarfile.open(path, "r:*")
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise InputError(f"cannot read {path} as a tar archive: {exc}") from exc
    with tf:
        names: dict[str, str] = {}
        for raw_name in tf.getnames():
            normalized = _normalize_member_name(raw_name) or raw_name
            names[normalized] = raw_name
            if prefix and normalized.startswith(prefix):
                names.setdefault(normalized[len(prefix):], raw_name)
        manifest_raw_name = names.get("manifest.json")
        if manifest_raw_name is None:
            raise InputError("tar archive has no manifest.json at its root")
        raw = tf.extractfile(tf.getmember(manifest_raw_name))
        raw_bytes = raw.read(MAX_JSON_BYTES + 1) if raw else b""
        if len(raw_bytes) > MAX_JSON_BYTES:
            raise InputError("manifest.json is too large to be metadata")
        try:
            parsed = safe_json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
            raise InputError(f"manifest.json is not valid JSON: {exc}") from exc
        if not isinstance(parsed, list) or not parsed:
            raise InputError("manifest.json does not list any images")
        tags = [_repo_tags(entry) for entry in parsed]
        choice = _select_manifest_entry(parsed, tags, opts.requested_image)  # type: ignore[arg-type]
        entry = parsed[choice]
        if not isinstance(entry, dict):
            raise InputError("manifest.json entry is not an object")
        layer_paths = entry.get("Layers")
        if not isinstance(layer_paths, list) or not layer_paths:
            raise InputError("selected image in manifest.json has no layers")
        config_obj: dict | None = None
        config_error: str | None = None
        config_name = entry.get("Config")
        if isinstance(config_name, str):
            try:
                config_obj = _read_json_from_tar(tf, config_name)
                if config_obj is None and _normalize_member_name(config_name) in names:
                    config_obj = _read_json_from_tar(tf, names[_normalize_member_name(config_name)])  # type: ignore[arg-type]
            except InputError as exc:
                # A corrupt config must not abort the layer scan: the
                # layers are the evidence, history is a bonus.
                config_error = str(exc)
        diff_ids: list[str] = []
        if isinstance(config_obj, dict):
            rootfs = config_obj.get("rootfs")
            if isinstance(rootfs, dict) and isinstance(rootfs.get("diff_ids"), list):
                diff_ids = [d for d in rootfs["diff_ids"] if isinstance(d, str)]
        image = ImageData(
            input_path=str(path),
            detected_format="docker save tarball (legacy layout)",
            image_name=(
                opts.requested_image
                or (tags[choice][0] if choice < len(tags) and tags[choice] else None)
            ),
        )
        for idx, layer_path in enumerate(layer_paths):
            member_name = names.get(_normalize_member_name(str(layer_path)) or "")
            member = tf.getmember(member_name) if member_name else None
            if member is None:
                raise InputError(
                    f"layer {layer_path!r} from manifest.json is missing in the archive"
                )
            digest = diff_ids[idx] if idx < len(diff_ids) else str(layer_path)
            image.layers.append(LayerInfo(index=idx, digest=digest, size=member.size))
        if config_error is not None:
            image.notes.append(f"image config unreadable ({config_error}); history unavailable")
        else:
            _apply_config(image, config_obj, "manifest Config")
        if len(parsed) > 1:
            image.notes.append(
                f"archive lists {len(parsed)} images; analysed {image.image_name or 'the first'}"
            )
        for idx, layer_path in enumerate(layer_paths):
            member_name = names.get(_normalize_member_name(str(layer_path)) or "")
            member = tf.getmember(member_name)  # type: ignore[arg-type]
            handle = tf.extractfile(member)
            if handle is None:
                raise InputError(f"layer {layer_path!r} cannot be read")
            try:
                with tarfile.open(fileobj=handle, mode="r:*") as layer_tf:
                    _process_layer(
                        image,
                        idx,
                        _tar_members(layer_tf),
                        max_file_size=opts.max_file_size,
                        entropy_threshold=opts.entropy_threshold,
                        scan_encoded=opts.scan_encoded,
                    )
            except (tarfile.TarError, EOFError) as exc:
                raise InputError(
                    f"layer {idx} ({layer_path}) is not a readable tar: {exc}"
                ) from exc
        return image


def _folder_child(root: Path, rel_name: str) -> Path | None:
    """File *rel_name* inside *root*, or None if it escapes the folder."""
    candidate = root / rel_name
    safe = _contained_path(root, candidate)
    if safe is None or not safe.is_file():
        return None
    return safe


def _load_legacy_dir(path: Path, opts: _LoaderOptions) -> ImageData:
    manifest_file = _contained_path(path, path / "manifest.json")
    if manifest_file is None:
        raise InputError("manifest.json escapes the folder or is missing")
    try:
        parsed = _read_json_file(manifest_file, "manifest.json", require_object=False)
    except OSError as exc:
        raise InputError(f"manifest.json is not readable JSON: {exc}") from exc
    if not isinstance(parsed, list) or not parsed:
        raise InputError("manifest.json does not list any images")
    tags = [_repo_tags(entry) for entry in parsed]
    choice = _select_manifest_entry(parsed, tags, opts.requested_image)  # type: ignore[arg-type]
    entry = parsed[choice]
    if not isinstance(entry, dict):
        raise InputError("manifest.json entry is not an object")
    layer_paths = entry.get("Layers")
    if not isinstance(layer_paths, list) or not layer_paths:
        raise InputError("selected image in manifest.json has no layers")
    config_obj = None
    config_error: str | None = None
    config_name = entry.get("Config")
    if isinstance(config_name, str) and config_name:
        cfg_path = _folder_child(path, config_name)
        if cfg_path is not None:
            try:
                config_obj = _read_json_file(cfg_path, config_name)
            except (InputError, OSError) as exc:
                config_error = str(exc)
    diff_ids: list[str] = []
    if isinstance(config_obj, dict):
        rootfs = config_obj.get("rootfs")
        if isinstance(rootfs, dict) and isinstance(rootfs.get("diff_ids"), list):
            diff_ids = [d for d in rootfs["diff_ids"] if isinstance(d, str)]
    image = ImageData(
        input_path=str(path),
        detected_format="docker save folder (legacy layout)",
        image_name=(
            opts.requested_image
            or (tags[choice][0] if choice < len(tags) and tags[choice] else None)
        ),
    )
    for idx, layer_path in enumerate(layer_paths):
        digest = diff_ids[idx] if idx < len(diff_ids) else str(layer_path)
        size = 0
        child = _folder_child(path, str(layer_path))
        if child is not None:
            try:
                size = child.stat().st_size
            except OSError:
                size = 0
        image.layers.append(LayerInfo(index=idx, digest=digest, size=size))
    if config_error is not None:
        image.notes.append(f"image config unreadable ({config_error}); history unavailable")
    else:
        _apply_config(image, config_obj, "manifest Config")
    for idx, layer_path in enumerate(layer_paths):
        layer_file = _folder_child(path, str(layer_path))
        if layer_file is None:
            raise InputError(f"layer {layer_path!r} from manifest.json is missing in the folder")
        try:
            with tarfile.open(layer_file, "r:*") as layer_tf:
                _process_layer(
                    image,
                    idx,
                    _tar_members(layer_tf),
                    max_file_size=opts.max_file_size,
                    entropy_threshold=opts.entropy_threshold,
                    scan_encoded=opts.scan_encoded,
                )
        except (tarfile.TarError, EOFError) as exc:
            raise InputError(f"layer {idx} ({layer_path}) is not a readable tar: {exc}") from exc
    return image


def _first_manifest_entry(entries: list, requested: str | None) -> dict:
    """A usable manifest entry from a (possibly nested) OCI index.
    Matches the requested ref name when present, else takes the first
    entry that has a digest (one platform image, as with docker save),
    skipping attestation entries when an image entry is available."""
    if requested:
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            annotations = entry.get("annotations")
            if (
                isinstance(annotations, dict)
                and annotations.get("org.opencontainers.image.ref.name") == requested
            ):
                return entry
    for entry in entries:
        if (
            isinstance(entry, dict)
            and isinstance(entry.get("digest"), str)
            and not _is_attestation_entry(entry)
        ):
            return entry
    for entry in entries:
        if isinstance(entry, dict) and isinstance(entry.get("digest"), str):
            return entry
    raise InputError("OCI index manifest entry has no digest")


def _oci_manifest_choice(index: dict, requested: str | None) -> dict:
    manifests = index.get("manifests")
    if not isinstance(manifests, list) or not manifests:
        raise InputError("OCI index.json lists no manifests")
    names: list[str | None] = []
    for entry in manifests:
        name = None
        if isinstance(entry, dict):
            annotations = entry.get("annotations")
            if isinstance(annotations, dict):
                name = annotations.get("org.opencontainers.image.ref.name")
        names.append(name if isinstance(name, str) else None)
    choice = _select_manifest_entry(manifests, names, requested)
    entry = manifests[choice]
    if not isinstance(entry, dict) or not isinstance(entry.get("digest"), str):
        raise InputError("OCI index.json manifest entry has no digest")
    return entry


def _load_oci_dir(path: Path, opts: _LoaderOptions) -> ImageData:
    index_file = _contained_path(path, path / "index.json")
    if index_file is None:
        raise InputError("index.json escapes the folder or is missing")
    try:
        index = _read_json_file(index_file, "index.json")
    except OSError as exc:
        raise InputError(f"index.json is not readable: {exc}") from exc
    entry = _oci_manifest_choice(index, opts.requested_image)
    manifest = _read_blob_json(entry["digest"], path, None, "OCI manifest", "")
    if manifest is None:
        raise InputError(f"OCI manifest blob {entry['digest']} is missing")
    return _finish_oci(path, manifest, entry, opts, blob_root=path, tar_file=None)


def _finish_oci(
    root: Path,
    manifest: dict,
    index_entry: dict,
    opts: _LoaderOptions,
    *,
    blob_root: Path | None,
    tar_file: tarfile.TarFile | None,
) -> ImageData:
    # An OCI index may point at another index (a multi-arch manifest
    # list) instead of an image manifest. Follow it, bounded, to the
    # first image manifest.
    depth = 0
    while (
        not manifest.get("layers")
        and isinstance(manifest.get("manifests"), list)
        and manifest["manifests"]
    ):
        if depth >= 5:
            raise InputError("OCI index nesting is deeper than 5 levels")
        depth += 1
        nested = manifest["manifests"]
        nested_entry = _first_manifest_entry(nested, opts.requested_image)
        nested_manifest = _read_blob_json(
            nested_entry["digest"], blob_root, tar_file, "OCI manifest", opts.tar_prefix
        )
        if nested_manifest is None:
            raise InputError(f"OCI manifest blob {nested_entry['digest']} is missing")
        manifest = nested_manifest
        nested_annotations = nested_entry.get("annotations")
        if isinstance(nested_annotations, dict) and nested_annotations.get(
            "org.opencontainers.image.ref.name"
        ):
            index_entry = nested_entry
    annotations = index_entry.get("annotations") if isinstance(index_entry, dict) else None
    image_name = None
    if isinstance(annotations, dict):
        image_name = annotations.get("org.opencontainers.image.ref.name")
    config_obj = None
    config_error: str | None = None
    config_ref = manifest.get("config")
    if isinstance(config_ref, dict) and isinstance(config_ref.get("digest"), str):
        try:
            config_obj = _read_blob_json(
                config_ref["digest"], blob_root, tar_file, "OCI config", opts.tar_prefix
            )
        except InputError as exc:
            config_error = str(exc)
    layers_ref = manifest.get("layers")
    if not isinstance(layers_ref, list) or not layers_ref:
        if isinstance(manifest.get("manifests"), list):
            raise InputError("OCI index lists no image manifests")
        raise InputError("OCI manifest lists no layers")
    image = ImageData(
        input_path=str(root),
        detected_format="OCI layout" + (" tarball" if tar_file is not None else " folder"),
        image_name=image_name if isinstance(image_name, str) else None,
    )
    for idx, ref in enumerate(layers_ref):
        if not isinstance(ref, dict) or not isinstance(ref.get("digest"), str):
            raise InputError("OCI manifest layer entry has no digest")
        size = ref.get("size") if isinstance(ref.get("size"), int) else 0
        image.layers.append(LayerInfo(index=idx, digest=ref["digest"], size=size))
    if config_error is not None:
        image.notes.append(f"image config unreadable ({config_error}); history unavailable")
    else:
        _apply_config(image, config_obj, "OCI config blob")
    for idx, ref in enumerate(layers_ref):
        digest = ref["digest"]  # type: ignore[arg-type]
        handle, cleanup = _open_blob(digest, blob_root, tar_file, opts.tar_prefix)
        try:
            with tarfile.open(fileobj=handle, mode="r:*") as layer_tf:
                _process_layer(
                    image,
                    idx,
                    _tar_members(layer_tf),
                    max_file_size=opts.max_file_size,
                    entropy_threshold=opts.entropy_threshold,
                    scan_encoded=opts.scan_encoded,
                )
        except (tarfile.TarError, EOFError) as exc:
            raise InputError(f"OCI layer {idx} ({digest}) is not a readable tar: {exc}") from exc
        finally:
            cleanup()
    return image


def _read_blob_json(
    digest: str,
    blob_root: Path | None,
    tar_file: tarfile.TarFile | None,
    what: str,
    tar_prefix: str = "",
) -> dict | None:
    handle, cleanup = _open_blob(digest, blob_root, tar_file, tar_prefix)
    try:
        return _read_json_bytes(handle.read(MAX_JSON_BYTES + 1), what)
    except FileNotFoundError:
        return None
    finally:
        cleanup()


def _parse_blob_digest(digest: str) -> tuple[str, str]:
    """(algorithm, lowercase hex) for an OCI digest.

    The layout spec allows any registered algorithm
    (``<algorithm>:<hex>``), not only sha256. A bare 64-hex value is
    read as sha256 for older layouts that omitted the prefix.
    """
    if ":" in digest:
        algorithm, hexpart = digest.split(":", 1)
        algorithm = algorithm.lower()
        expected = _DIGEST_HEX_LENGTHS.get(algorithm)
        if (
            expected is None
            or len(hexpart) != expected
            or re.fullmatch(r"[0-9a-fA-F]+", hexpart) is None
        ):
            raise InputError(
                f"unsafe or malformed blob digest in OCI layout: {digest!r}"
            )
        return algorithm, hexpart.lower()
    if _DIGEST_RE.fullmatch(digest) is None:
        raise InputError(f"unsafe or malformed blob digest in OCI layout: {digest!r}")
    return "sha256", digest.lower()


def _open_blob(
    digest: str,
    blob_root: Path | None,
    tar_file: tarfile.TarFile | None,
    tar_prefix: str = "",
) -> tuple[IO[bytes], object]:
    algorithm, hexpart = _parse_blob_digest(digest)
    member_name = f"blobs/{algorithm}/{hexpart}"
    if tar_file is not None:
        candidates = []
        if tar_prefix:
            candidates.append(tar_prefix + member_name)
            candidates.append("./" + tar_prefix + member_name)
        candidates.extend([member_name, "./" + member_name, "/" + member_name])
        member = None
        for candidate in dict.fromkeys(candidates):
            try:
                member = tar_file.getmember(candidate)
                break
            except KeyError:
                continue
        if member is None:
            raise InputError(f"OCI blob {digest} is missing in the archive")
        handle = tar_file.extractfile(member)
        if handle is None:
            raise InputError(f"OCI blob {digest} cannot be read")
        return handle, lambda: None
    assert blob_root is not None
    blob_path = _contained_path(blob_root, blob_root / "blobs" / algorithm / hexpart)
    if blob_path is None or not blob_path.is_file():
        raise InputError(f"OCI blob {digest} is missing (blobs/{algorithm}/)")
    handle = open(blob_path, "rb")
    return handle, handle.close


def _load_oci_tar(
    path: Path, opts: _LoaderOptions, prefix: str = ""
) -> ImageData:
    opts.tar_prefix = prefix
    try:
        tf = tarfile.open(path, "r:*")
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise InputError(f"cannot read {path} as a tar archive: {exc}") from exc
    with tf:
        index = None
        for candidate in dict.fromkeys(
            [prefix + "index.json", "index.json", "./" + prefix + "index.json", "./index.json"]
        ):
            index = _read_json_from_tar(tf, candidate)
            if index is not None:
                break
        if index is None:
            raise InputError("OCI tarball has no index.json at its root")
        entry = _oci_manifest_choice(index, opts.requested_image)
        manifest_handle, cleanup = _open_blob(entry["digest"], None, tf, prefix)
        try:
            manifest = _read_json_bytes(manifest_handle.read(MAX_JSON_BYTES + 1), "OCI manifest")
        finally:
            cleanup()
        return _finish_oci(path, manifest, entry, opts, blob_root=None, tar_file=tf)


def _folder_members(
    root: Path,
) -> Iterator[tuple[str, int, str, IO[bytes] | None]]:
    for dirpath, dirnames, filenames in _walk_sorted(root):
        dirnames.sort()
        for dirname in list(dirnames):
            full = Path(dirpath) / dirname
            rel_dir = full.relative_to(root).as_posix()
            if full.is_symlink():
                yield rel_dir, 0, "link", None
                dirnames.remove(dirname)
        for filename in sorted(filenames):
            full = Path(dirpath) / filename
            rel = full.relative_to(root).as_posix()
            if full.is_symlink():
                yield rel, 0, "link", None
                continue
            try:
                info = full.lstat()
            except OSError:
                continue
            # Devices, FIFOs and sockets are not regular files: opening a
            # FIFO would block forever, so they are not scanned at all.
            if not stat.S_ISREG(info.st_mode):
                continue
            yield rel, info.st_size, "file", _CappedReader(full)


def _walk_sorted(root: Path):
    yield from os.walk(root, followlinks=False)


class _CappedReader:
    """File reader that never returns more than the caller asks for."""

    def __init__(self, path: Path) -> None:
        self._path = path

    def read(self, size: int = -1) -> bytes:
        with open(self._path, "rb") as handle:
            return handle.read(size)


def _load_extracted_folder(path: Path, opts: _LoaderOptions) -> ImageData:
    # No content digest exists for a loose folder; label it as such
    # instead of presenting a hash of the path as a layer digest.
    digest = f"extracted-folder:{path.name}"
    image = ImageData(
        input_path=str(path),
        detected_format="extracted folder (final filesystem only)",
        image_name=path.name,
    )
    image.layers.append(LayerInfo(index=0, digest=digest))
    image.notes.append(
        "extracted folder has no layer history: deleted-layer secrets "
        "cannot be recovered from it"
    )
    _process_layer(
        image,
        0,
        _folder_members(path),
        max_file_size=opts.max_file_size,
        entropy_threshold=opts.entropy_threshold,
        scan_encoded=opts.scan_encoded,
    )
    return image


def _load_single_layer_tar(path: Path, opts: _LoaderOptions) -> ImageData:
    image = ImageData(
        input_path=str(path),
        detected_format="single layer tarball (no manifest)",
        image_name=path.stem,
    )
    digest = f"single-layer-tar:{path.name}"
    image.layers.append(LayerInfo(index=0, digest=digest))
    image.notes.append("no manifest.json: treated as one filesystem layer")
    try:
        with tarfile.open(path, "r:*") as tf:
            _process_layer(
                image,
                0,
                _tar_members(tf),
                max_file_size=opts.max_file_size,
                entropy_threshold=opts.entropy_threshold,
                scan_encoded=opts.scan_encoded,
            )
    except (tarfile.TarError, EOFError) as exc:
        raise InputError(f"{path} is not a readable tar archive: {exc}") from exc
    return image


def detect_and_load(
    raw_path: str,
    *,
    max_file_size: int,
    entropy_threshold: float,
    requested_image: str | None = None,
    scan_encoded: bool = False,
) -> ImageData:
    path = Path(raw_path)
    if not path.exists():
        raise InputError(f"input not found: {raw_path}")
    opts = _LoaderOptions(
        max_file_size,
        entropy_threshold,
        requested_image,
        scan_encoded=scan_encoded,
    )
    if path.is_dir():
        if (path / "index.json").is_file() or (path / "oci-layout").is_file():
            if not (path / "index.json").is_file():
                raise InputError(
                    "OCI layout folder is missing index.json; "
                    "expected index.json plus blobs/<algorithm>/<digest>"
                )
            return _load_oci_dir(path, opts)
        if (path / "manifest.json").is_file():
            return _load_legacy_dir(path, opts)
        return _load_extracted_folder(path, opts)
    if path.is_file():
        try:
            with tarfile.open(path, "r:*") as tf:
                names = tf.getnames()
        except (tarfile.TarError, OSError, EOFError) as exc:
            raise InputError(
                f"cannot read {raw_path}: not a tar archive or folder. "
                "Expected a docker save tarball, an OCI layout folder/tarball, "
                "or an extracted image folder."
            ) from exc
        normalized = {_normalize_member_name(name) or name for name in names}
        prefix = _common_tar_prefix(names)
        stripped = {
            name[len(prefix):] if prefix and name.startswith(prefix) else name
            for name in normalized
        }
        if prefix:
            # A docker manifest is a JSON list; an OCI index is an object
            # with manifests. Anything else at those names under a top
            # folder is the layer's own file, not a wrapper.
            raw_by_normalized: dict[str, str] = {}
            for raw_name in names:
                key = _normalize_member_name(raw_name) or raw_name
                raw_by_normalized.setdefault(key, raw_name)
            if "manifest.json" in stripped:
                parsed = _peek_json_member(path, raw_by_normalized.get(prefix + "manifest.json"))
                if isinstance(parsed, dict):
                    prefix = ""
                    stripped = normalized
            if prefix and "index.json" in stripped and not any(
                name.startswith("blobs/sha256/") for name in stripped
            ):
                parsed_index = _peek_json_member(
                    path, raw_by_normalized.get(prefix + "index.json")
                )
                if parsed_index is not None and not (
                    isinstance(parsed_index, dict)
                    and isinstance(parsed_index.get("manifests"), list)
                ):
                    prefix = ""
                    stripped = normalized
        opts.tar_prefix = prefix
        if "manifest.json" in stripped and "index.json" not in stripped:
            return _load_legacy_tar(path, opts, prefix)
        if "index.json" in stripped and any(
            name.startswith("blobs/sha256/") for name in stripped
        ):
            return _load_oci_tar(path, opts, prefix)
        if "manifest.json" in stripped:
            return _load_legacy_tar(path, opts, prefix)
        if "index.json" in stripped:
            return _load_oci_tar(path, opts, prefix)
        return _load_single_layer_tar(path, opts)
    raise InputError(f"input is neither a file nor a folder: {raw_path}")


__all__ = [
    "ImageData",
    "InputError",
    "LayerInfo",
    "Occurrence",
    "detect_and_load",
]
