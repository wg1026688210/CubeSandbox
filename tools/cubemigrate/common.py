"""Shared constants/helpers for cubemigrate (export side)."""
import hashlib
import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path

TOOL_VERSION = "0.1.0"
COMPONENTS = ("cube-shim", "cube-kernel-scf", "cube-image", "cube-agent")
REPLICA_COMPONENT_MAP = {
    "cube-image": "guest_image_version",
    "cube-agent": "agent_version",
    "cube-kernel-scf": "kernel_version",
    "cube-shim": "shim_version",
}
OLD_ARTIFACT_ANNOTATIONS = (
    "cube.master.rootfs.artifact.url",
    "cube.master.rootfs.artifact.token",
    "cube.master.rootfs.artifact.sha256",
    "cube.master.rootfs.artifact.size_bytes",
    "cube.master.rootfs.artifact.direct_url",
    "cube.master.rootfs.artifact.job_id",
)
ALIAS_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
SPEC_DIR_RE = re.compile(r"^\d+C\d+M$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SECRET_KEY_RE = re.compile(r"(token|password|secret|credential|authorization)", re.I)
TOKEN_QUERY_RE = re.compile(
    r"(?i)(token|X-Amz-Signature|X-Amz-Credential|X-Amz-Security-Token)=([^&\s\"'\\]+)")
DEFAULT_MAX_META_FILE_BYTES = 512 * 1024 * 1024
REQUIRED_METADATA_FILES = (
    "metadata.json",
    "snapshot/config.json",
    "snapshot/state.json",
)
ROOTFS_CAPTURES = ("", "fs_frozen", "vm_paused")


class MigrateError(RuntimeError):
    """User-facing export/validate failure (message is safe to log)."""


def utc_now_rfc3339() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def safe_id(value) -> bool:
    return (
        isinstance(value, str)
        and value not in ("", ".", "..")
        and not any(bad in value for bad in ("/", "\\", ".."))
        and "\x00" not in value
    )


def safe_relpath(value: str) -> bool:
    if not isinstance(value, str) or value == "" or value.startswith("/") or "\\" in value:
        return False
    parts = value.split("/")
    return all(p not in ("", ".", "..") for p in parts)


def is_within(path: Path, root: Path) -> bool:
    try:
        Path(os.path.abspath(str(path))).relative_to(Path(os.path.abspath(str(root))))
        return True
    except ValueError:
        return False


def sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_json(path, label="JSON"):
    try:
        return json.loads(Path(path).read_text())
    except Exception as exc:
        raise MigrateError(f"invalid {label} {path}: {exc}")


def write_json_atomic(path, obj):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix="." + path.name + ".", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(obj, f, indent=2, ensure_ascii=False, sort_keys=False)
            f.write("\n")
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def validate_name(name, kind, allow_empty=True):
    """0.9.1 rules; returns error string or None. Mirrors testkit 02a."""
    name = "" if name is None else str(name).strip()
    if name == "":
        return None if allow_empty else "name is empty"
    if kind == "template":
        if len(name) > 64:
            return f"template alias {name!r} too long (max 64)"
        if name.startswith("tpl-") or name.startswith("snap-"):
            return f"template alias {name!r} must not start with tpl-/snap-"
        if not ALIAS_RE.match(name):
            return f"template alias {name!r} does not match ^[a-z0-9][a-z0-9-]{{0,63}}$"
    else:
        if len(name) > 256:
            return f"snapshot display_name too long ({len(name)} > 256)"
        if name.startswith("tpl-") or name.startswith("snap-"):
            return f"snapshot display_name {name!r} must not start with tpl-/snap-"
    return None


def redact_text(text: str) -> str:
    return TOKEN_QUERY_RE.sub(lambda m: f"{m.group(1)}=<redacted>", str(text))


def redact_obj(obj, secrets=()):
    """Return a copy with credential-looking fields/token occurrences redacted."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if isinstance(k, str) and SECRET_KEY_RE.search(k) and k not in ("request_json",):
                out[k] = "<redacted>"
            elif isinstance(k, str) and k in ("artifact_url", "url"):
                out[k] = redact_text(v) if isinstance(v, str) else "<redacted>"
            else:
                out[k] = redact_obj(v, secrets)
        return out
    if isinstance(obj, list):
        return [redact_obj(v, secrets) for v in obj]
    if isinstance(obj, str):
        v = obj
        for s in secrets:
            if s and isinstance(s, str) and len(s) >= 4:
                v = v.replace(s, "<redacted>")
        return v
    return obj


SECRET_EMBED_RE = re.compile(
    r"(?i)(?:token|artifact\.token|X-Amz-Signature)=([A-Za-z0-9._~%:-]{4,})")


def collect_secrets(rows):
    found = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        for key in ("download_token",):
            val = row.get(key)
            if isinstance(val, str) and val.strip() and val.strip() != "<redacted>":
                found.add(val.strip())
        for key in ("artifact_url", "request_json", "generated_request_json"):
            val = row.get(key)
            if not isinstance(val, str):
                continue
            text = val.replace("\\u0026", "&")
            for m in TOKEN_QUERY_RE.finditer(text):
                if m.group(2) and m.group(2) != "<redacted>":
                    found.add(m.group(2))
            for m in SECRET_EMBED_RE.finditer(text):
                if m.group(1) and m.group(1) != "<redacted>":
                    found.add(m.group(1).rstrip("\\"))
    return found


def clean_request_json(request_json):
    """Parse request_json and strip old artifact download annotations.

    Returns (cleaned_dict, cleared_paths). Raises MigrateError if not an object.
    """
    if isinstance(request_json, str):
        try:
            request_json = json.loads(request_json)
        except Exception as exc:
            raise MigrateError(f"request_json is not valid JSON: {exc}")
    if not isinstance(request_json, dict) or not request_json:
        raise MigrateError("request_json missing or not a JSON object")
    cleaned = json.loads(json.dumps(request_json))
    cleared = []

    def strip(annotations, prefix):
        if not isinstance(annotations, dict):
            return
        for key in OLD_ARTIFACT_ANNOTATIONS:
            if key in annotations and str(annotations.get(key) or "").strip() != "":
                cleared.append(f"{prefix}.{key}" if prefix else key)
                del annotations[key]

    strip(cleaned.get("annotations"), "annotations")
    containers = cleaned.get("containers")
    if isinstance(containers, list):
        for i, c in enumerate(containers):
            if isinstance(c, dict) and isinstance(c.get("image"), dict):
                strip(c["image"].get("annotations"), f"containers[{i}].image.annotations")
    return cleaned, cleared


def find_old_artifact_annotations(request_json):
    if isinstance(request_json, str):
        try:
            request_json = json.loads(request_json)
        except Exception:
            return []
    found = []

    def scan(annotations, prefix):
        if not isinstance(annotations, dict):
            return
        for key in OLD_ARTIFACT_ANNOTATIONS:
            if key in annotations and str(annotations.get(key) or "").strip() != "":
                found.append(f"{prefix}.{key}" if prefix else key)

    if not isinstance(request_json, dict):
        return found
    scan(request_json.get("annotations"), "annotations")
    for i, c in enumerate(request_json.get("containers") or []):
        if isinstance(c, dict) and isinstance(c.get("image"), dict):
            scan(c["image"].get("annotations"), f"containers[{i}].image.annotations")
    return found
