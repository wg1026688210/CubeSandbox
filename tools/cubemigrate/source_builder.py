"""Build source.json / artifact-manifest.json from old DB rows + export data."""
import json
import re

from common import (
    COMPONENTS, OLD_ARTIFACT_ANNOTATIONS, REPLICA_COMPONENT_MAP, MigrateError,
    clean_request_json, collect_secrets, redact_obj, redact_text, safe_id,
    validate_name,
)


def _int_or_none(v):
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, str) and v.strip().lstrip("-").isdigit():
        return int(v.strip())
    return None


def _parse_json_obj(value, label):
    if value is None or value == "":
        return {}
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            val = json.loads(value)
        except Exception as exc:
            raise MigrateError(f"{label} is not valid JSON: {exc}")
        if isinstance(val, dict):
            return val
    raise MigrateError(f"{label} must be a JSON object")


def component_versions_from(catalog, replicas):
    versions = {}
    cv = catalog.get("component_versions")
    if isinstance(cv, dict):
        for k, v in cv.items():
            if isinstance(k, str) and isinstance(v, str) and v.strip():
                versions[k] = v.strip()
    reps = sorted(
        [r for r in (replicas or []) if isinstance(r, dict)],
        key=lambda r: (str(r.get("node_id") or ""), str(r.get("status") or "")),
    )
    for key, col in REPLICA_COMPONENT_MAP.items():
        if not versions.get(key):
            for r in reps:
                val = r.get(col)
                if isinstance(val, str) and val.strip():
                    versions[key] = val.strip()
                    break
    missing = [c for c in COMPONENTS if not versions.get(c)]
    if missing:
        raise MigrateError(
            f"missing component versions {missing} (need catalog.json component_versions or replica rows)")
    return {k: versions[k] for k in sorted(versions)}


def _sanitize_json_text(value, secrets=()):
    """Strip old artifact annotations and redact secrets inside an embedded JSON string."""
    if value is None:
        return ""
    s = value if isinstance(value, str) else json.dumps(value)
    if not s.strip():
        return ""
    try:
        parsed = json.loads(s)
    except Exception:
        return redact_text(redact_obj(s, secrets))

    def scrub(obj):
        if isinstance(obj, dict):
            return {k: scrub(v) for k, v in obj.items()
                    if k not in OLD_ARTIFACT_ANNOTATIONS}
        if isinstance(obj, list):
            return [scrub(v) for v in obj]
        if isinstance(obj, str):
            return redact_text(redact_obj(obj, secrets))
        return obj

    return json.dumps(scrub(parsed), ensure_ascii=False, separators=(",", ":"))


def _artifact_block(artifact_row, secrets=()):
    art_id = str(artifact_row.get("artifact_id") or "")
    if not art_id:
        raise MigrateError("artifact row has empty artifact_id")
    size = _int_or_none(artifact_row.get("ext4_size_bytes"))
    if size is None or size <= 0:
        raise MigrateError(f"artifact {art_id} has invalid ext4_size_bytes")
    sha = str(artifact_row.get("ext4_sha256") or "").strip()
    if not sha:
        raise MigrateError(f"artifact {art_id} has empty ext4_sha256")
    return {
        "artifact_id": art_id,
        "sha256": sha,
        "size_bytes": size,
        "template_spec_fingerprint": str(artifact_row.get("template_spec_fingerprint") or ""),
        "source_image_ref": str(artifact_row.get("source_image_ref") or ""),
        "source_image_digest": str(artifact_row.get("source_image_digest") or ""),
        "writable_layer_size": str(artifact_row.get("writable_layer_size") or ""),
        "image_config_json": _sanitize_json_text(artifact_row.get("image_config_json"), secrets),
        "generated_request_json": _sanitize_json_text(
            artifact_row.get("generated_request_json"), secrets),
    }


def build_source_json(*, row, source_kind, source_table, replicas, artifact_row,
                      catalog, metadata_json, export_uuids, fsck_summary,
                      rootfs_size_bytes, memory_size_bytes, rootfs_capture="",
                      source_db=None, secrets=()):
    secrets = set(secrets or ()) | collect_secrets(
        [x for x in (row, artifact_row, source_db) if isinstance(x, dict)])
    if source_kind not in ("template", "runtime_snapshot"):
        raise MigrateError(f"unsupported source_kind: {source_kind!r}")
    id_key = "template_id" if source_kind == "template" else "snapshot_id"
    source_id = row.get(id_key)
    if not safe_id(source_id):
        raise MigrateError(f"invalid {id_key}: {source_id!r}")
    prefix = "tpl-" if source_kind == "template" else "snap-"
    if not source_id.startswith(prefix):
        raise MigrateError(
            f"source_id {source_id!r} must start with {prefix!r} for kind {source_kind}")
    if str(row.get("kind") or "") == "pause_snapshot":
        raise MigrateError("pause_snapshot is not migratable")

    target_kind = "template" if source_kind == "template" else "snapshot"
    instance_type = str(row.get("instance_type") or catalog.get("instance_type") or "cubebox")

    raw_name = row.get("display_name")
    if raw_name is None:
        raw_name = row.get("alias")
    display_name = str(raw_name).strip() if raw_name is not None and str(raw_name).strip() else ""
    err = validate_name(display_name, source_kind, allow_empty=True)
    if err:
        raise MigrateError(f"invalid display_name/alias for 0.9.1: {err}")

    catalog_kind = str(catalog.get("kind") or "")
    if catalog_kind == "pause_snapshot":
        raise MigrateError("catalog kind=pause_snapshot: pause snapshots are not migratable")

    request_json, cleared_annotations = clean_request_json(row.get("request_json"))
    spec_dir = (catalog.get("spec_dir") or request_json.get("spec_dir") or "")
    spec_dir = str(spec_dir).strip()
    if not spec_dir or not re.match(r"^\d+C\d+M$", spec_dir):
        raise MigrateError(f"invalid/missing spec_dir {spec_dir!r} (want <cpu>C<mem>M)")

    cv = component_versions_from(catalog, replicas)
    envd_init_hash = str(catalog.get("envd_init_hash") or "")

    rootfs_size_bytes = _int_or_none(rootfs_size_bytes)
    memory_size_bytes = _int_or_none(memory_size_bytes)
    for label, size in (("rootfs_size_bytes", rootfs_size_bytes),
                        ("memory_size_bytes", memory_size_bytes)):
        if size is None or size <= 0 or size % 4096 != 0:
            raise MigrateError(f"{label} invalid: {size!r} (must be positive, 4096-aligned)")
    db_rootfs = _int_or_none(row.get("rootfs_size_bytes_at_snapshot"))
    if db_rootfs and db_rootfs != rootfs_size_bytes:
        raise MigrateError(
            f"rootfs.raw size {rootfs_size_bytes} != DB rootfs_size_bytes_at_snapshot {db_rootfs}")
    cat_rootfs = _int_or_none(catalog.get("rootfs_size_bytes"))
    if cat_rootfs and cat_rootfs != rootfs_size_bytes:
        raise MigrateError(
            f"rootfs.raw size {rootfs_size_bytes} != catalog rootfs_size_bytes {cat_rootfs}")

    rootfs_artifact_id = str(row.get("rootfs_artifact_id") or "").strip()
    artifact = None
    if rootfs_artifact_id:
        if artifact_row is None:
            raise MigrateError(
                f"rootfs_artifact_id={rootfs_artifact_id} has no matching t_cube_rootfs_artifact row")
        artifact = _artifact_block(artifact_row, secrets)
        if artifact["artifact_id"] != rootfs_artifact_id:
            raise MigrateError(
                f"artifact row id {artifact['artifact_id']} != rootfs_artifact_id {rootfs_artifact_id}")

    if isinstance(export_uuids, str) and export_uuids.strip():
        try:
            export_uuids = json.loads(export_uuids)
        except ValueError as exc:
            raise MigrateError(f"export_uuids is not valid JSON: {exc}")
    if not isinstance(export_uuids, dict):
        export_uuids = {}

    if not isinstance(fsck_summary, dict):
        raise MigrateError("fsck summary missing")
    fsck = {
        "rootfs": str(fsck_summary.get("rootfs") or ""),
        "before": str(fsck_summary.get("before") or ""),
        "after": str(fsck_summary.get("after") or ""),
        "lossy": bool(fsck_summary.get("lossy", False)),
        "accepted_lossy": bool(fsck_summary.get("accepted_lossy", False)),
    }
    if fsck["rootfs"] not in ("clean", "repaired", "quarantined", "failed"):
        raise MigrateError(f"invalid fsck.rootfs status: {fsck['rootfs']!r}")
    if fsck["accepted_lossy"] and not fsck["lossy"]:
        raise MigrateError("fsck accepted_lossy=true requires lossy=true")
    if fsck["lossy"]:
        fsck["lossy_reasons"] = [str(x) for x in (fsck_summary.get("lossy_reasons") or [])]

    if isinstance(source_db, str):
        try:
            source_db = json.loads(source_db)
        except ValueError:
            source_db = {"raw": source_db}
    if source_db is not None:
        source_db_redacted = redact_obj(source_db, secrets)
    else:
        source_db_redacted = redact_obj(row, secrets)

    source = {
        "schema_version": 1,
        "source_id": source_id,
        "source_kind": source_kind,
        "source_table": source_table,
        "target_kind": target_kind,
        "instance_type": instance_type,
        "display_name": display_name,
        "alias": display_name,
        "version": str(row.get("version") or "v2"),
        "status": "READY",
        "spec_dir": spec_dir,
        "mode": "full",
        "rootfs_capture": rootfs_capture,
        "rootfs_size_bytes": rootfs_size_bytes,
        "memory_size_bytes": memory_size_bytes,
        "rootfs_artifact_id": rootfs_artifact_id,
        "component_versions": cv,
        "envd_init_hash": envd_init_hash,
        "request_json": request_json,
        "request_json_artifact_annotations_cleared": cleared_annotations,
        "origin_host_facts_json": str(row.get("origin_host_facts_json") or ""),
        "origin_machine_type": str(row.get("origin_machine_type") or ""),
        "origin_sandbox_id": str(row.get("origin_sandbox_id") or ""),
        "origin_node_id": str(row.get("origin_node_id") or ""),
        "export_uuids": export_uuids,
        "fsck": fsck,
        "source_db": {"table": source_table, "row": source_db_redacted},
    }
    if artifact is not None:
        source["artifact"] = artifact
    if catalog_kind and catalog_kind != source_kind:
        source["catalog_kind_ignored"] = catalog_kind
    return source


def build_artifact_manifest(*, source_id, source_kind, artifact_row,
                            actual_sha256, actual_size_bytes, secrets=()):
    secrets = set(secrets or ()) | collect_secrets([artifact_row])
    block = _artifact_block(artifact_row, secrets)
    expected_size = block["size_bytes"]
    if actual_sha256 != block["sha256"]:
        raise MigrateError(
            f"artifact sha256 {actual_sha256} != expected {block['sha256']}")
    if actual_size_bytes != expected_size:
        raise MigrateError(
            f"artifact size {actual_size_bytes} != expected {expected_size}")
    return {
        "schema_version": 1,
        "source_id": source_id,
        "source_kind": source_kind,
        "artifact_id": block["artifact_id"],
        "file": "artifact.ext4",
        "sha256": actual_sha256,
        "size_bytes": actual_size_bytes,
        "expected_sha256": block["sha256"],
        "expected_size_bytes": expected_size,
        "verified": True,
        "template_spec_fingerprint": block["template_spec_fingerprint"],
        "source_image_ref": block["source_image_ref"],
        "source_image_digest": block["source_image_digest"],
        "writable_layer_size": block["writable_layer_size"],
        "image_config_json": block["image_config_json"],
        "generated_request_json": block["generated_request_json"],
        "source_row": _sanitize_artifact_row(artifact_row, secrets),
    }


def _sanitize_artifact_row(artifact_row, secrets=()):
    row = redact_obj(artifact_row, secrets)
    for k in ("image_config_json", "generated_request_json"):
        if k in row:
            row[k] = _sanitize_json_text(artifact_row.get(k), secrets)
    return row
