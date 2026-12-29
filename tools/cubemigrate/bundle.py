"""Exporter: inventory -> migration bundle (cases/<source_id>/... + bundle.json)."""
import json
import os
import shutil
import stat
import uuid
from pathlib import Path

from assemble import (
    ManifestError, ObjectError, assemble_to_file, load_manifest_file,
    validate_manifest,
)
from artifact import fetch_artifact
from common import (
    MigrateError, collect_secrets, is_within, redact_obj, redact_text,
    safe_id, sha256_file, utc_now_rfc3339, write_json_atomic, TOOL_VERSION,
)
from inventory import load_inventory, annotate_inventory
from metadata import copy_metadata_dir, extract_metadata_raw
from source_builder import build_artifact_manifest, build_source_json
from stores import Runner, S3lvolClient, build_object_store, read_blockdev

SOURCE_TABLES = {
    "template": "t_cube_template_definition",
    "runtime_snapshot": "t_cube_snapshot",
}
TARGET_KINDS = {"template": "template", "runtime_snapshot": "snapshot"}
VOLUME_SUFFIX = {"rootfs": "rootfs", "memory": "memory-snap", "metadata": "meta"}
VOLUME_LABEL_TO_MANIFEST = {"rootfs": "rootfs", "memory": "memory", "metadata": "meta"}
VOLUME_LABEL_TO_RAW = {"rootfs": "rootfs.raw", "memory": "memory.raw", "metadata": "meta.raw"}


def volume_name(source_id, label):
    if label == "metadata":
        return f"s3-meta-{source_id}-snap"
    return f"tpl-{source_id}-{VOLUME_SUFFIX[label]}"


def _fsck_summary(record):
    def fmt(v):
        if not isinstance(v, dict):
            return "" if v in (None, "") else str(v)
        rc = v.get("rc")
        summary = str(v.get("summary") or "").strip()
        return (f"rc={rc}: {summary}" if summary else f"rc={rc}")[:1000]
    return {"rootfs": str(record.get("status") or ""),
            "before": fmt(record.get("before")),
            "after": fmt(record.get("after")),
            "lossy": bool(record.get("lossy", False)),
            "lossy_reasons": list(record.get("lossy_reasons") or []),
            "accepted_lossy": bool(record.get("accepted_lossy", False))}


def _validate_fsck_record(module, record):
    fn = getattr(module, "validate_fsck_record", None)
    if callable(fn):
        try:
            res = fn(record)
            if isinstance(res, tuple) and len(res) == 2:
                return bool(res[0]), str(res[1])
            return bool(res), "" if res else "validate_fsck_record rejected record"
        except Exception as exc:
            return False, f"validate_fsck_record raised: {exc}"
    if not isinstance(record, dict):
        return False, "fsck record is not an object"
    if record.get("status") not in ("clean", "repaired", "quarantined", "failed"):
        return False, f"invalid fsck status {record.get('status')!r}"
    for key in ("before", "sha256_before", "sha256_after"):
        if key not in record:
            return False, f"fsck record missing {key}"
    return True, ""


def _load_fsck_module(deps):
    mod = deps.get("fsck_module")
    if mod is not None:
        return mod
    try:
        import fsck_gate  # type: ignore
    except ImportError as exc:
        raise MigrateError(
            "fsck_gate module not found (T2 provides tools/cubemigrate/fsck_gate.py): "
            f"{exc}")
    if not hasattr(fsck_gate, "check_and_repair"):
        raise MigrateError("fsck_gate.check_and_repair is missing")
    return fsck_gate


def _find_manifest(cfg, source_id, manifest_label):
    cands = []
    sr = cfg.get("source_root")
    if sr:
        cands.append(Path(sr) / "cases" / source_id / "manifests" / f"{manifest_label}.json")
    md = cfg.get("manifests_dir")
    if md:
        p = Path(md)
        cands.extend([p / source_id / f"{manifest_label}.json", p / f"{manifest_label}.json"])
    for c in cands:
        if c.is_symlink():
            raise MigrateError(f"refusing symlink manifest: {c}")
        if c.exists():
            if not c.is_file():
                raise MigrateError(f"manifest is not a regular file: {c}")
            return c
    return None


def _find_metadata_dir(cfg, source_id):
    cands = []
    sr = cfg.get("source_root")
    if sr:
        cands.append(Path(sr) / "cases" / source_id / "metadata")
    md = cfg.get("metadata_dir")
    if md:
        p = Path(md)
        if (p / source_id).exists() or (p / source_id).is_symlink():
            cands.insert(0, p / source_id)
        elif (p / "metadata.json").is_file() or (p / "metadata.json").is_symlink():
            cands.append(p)
        else:
            cands.append(p)
    for c in cands:
        if c.is_symlink():
            raise MigrateError(f"refusing symlink metadata dir: {c}")
        if c.exists():
            if not c.is_dir():
                raise MigrateError(f"metadata path is not a directory: {c}")
            return c
    return None


def _parse_export_uuids(row):
    val = row.get("export_uuids")
    if isinstance(val, str):
        if not val.strip():
            val = {}
        else:
            try:
                val = json.loads(val)
            except ValueError as exc:
                raise MigrateError(f"export_uuids is invalid JSON: {exc}")
    if not isinstance(val, dict):
        val = {}
    out = {}
    for label in ("rootfs", "memory", "metadata"):
        v = val.get(label)
        out[label] = str(v).strip() if isinstance(v, str) else ""
    return out


def _row_id(kind, row):
    return row.get("template_id") if kind == "template" else row.get("snapshot_id")


def select_cases(inv, only=None):
    """Return (selected [(kind,row)], skipped [{source_id,reason}])."""
    by_id = {}
    all_ids = {}
    for kind, key in (("template", "templates"), ("runtime_snapshot", "snapshots")):
        for row in inv.get(key, []):
            if not isinstance(row, dict):
                continue
            sid = _row_id(kind, row)
            if sid in all_ids:
                raise MigrateError(f"source_id {sid!r} exists in multiple inventory tables; ambiguous")
            all_ids[sid] = (kind, row)
            if row.get("migratable", True):
                by_id[sid] = (kind, row)
    pause_ids = {r.get("snapshot_id") for r in inv.get("pause_snapshots", []) if isinstance(r, dict)}

    if only:
        selected = []
        seen = set()
        for sid in only:
            if sid in seen:
                continue
            seen.add(sid)
            if sid in pause_ids:
                raise MigrateError(
                    f"{sid} is a pause_snapshot: pause snapshots are not migratable "
                    "(resume then create a normal snapshot)")
            if sid not in all_ids:
                raise MigrateError(f"--only {sid}: not found in templates or snapshots inventory")
            kind, row = all_ids[sid]
            if not row.get("migratable", True):
                reason = row.get("unsupported_reason") or "not migratable"
                raise MigrateError(f"--only {sid}: {reason}")
            selected.append((kind, row))
        return selected, []

    selected = []
    skipped = []
    for kind, key in (("template", "templates"), ("runtime_snapshot", "snapshots")):
        for row in inv.get(key, []):
            if not isinstance(row, dict):
                continue
            sid = _row_id(kind, row)
            if row.get("migratable", True):
                selected.append((kind, row))
            else:
                skipped.append({"source_id": sid, "reason": row.get("unsupported_reason") or "not migratable"})
    for row in inv.get("pause_snapshots", []):
        if isinstance(row, dict):
            skipped.append({"source_id": row.get("snapshot_id"),
                            "reason": row.get("unsupported_reason") or "pause_snapshot is not migratable"})
    return selected, skipped


def _guard_bundle_dir(bundle_dir, cfg):
    b = Path(os.path.abspath(str(bundle_dir)))
    if str(b) == "/":
        raise MigrateError("output dir must not be /")
    if b.is_symlink():
        raise MigrateError(f"output dir must not be a symlink: {b}")
    for key in ("source_root", "objects_dir", "manifests_dir", "metadata_dir"):
        val = cfg.get(key)
        if val and (is_within(b, Path(val)) or is_within(Path(val), b)):
            raise MigrateError(f"output dir {b} overlaps config {key}={val}; source must stay read-only")
    return b


def _acquire_manifest_raw(label, source_id, uuids, cfg, inv, deps, client, store, log, runner):
    """Assemble rootfs/memory/meta raw from manifest. Returns (raw_path, manifest_path_desc)."""
    manifest_label = VOLUME_LABEL_TO_MANIFEST[label]
    out = Path(deps["staging"]) / VOLUME_LABEL_TO_RAW[label]
    local = _find_manifest(cfg, source_id, manifest_label)
    if local is None:
        raw_source = str(cfg.get("raw_source") or "auto")
        uuid_val = uuids.get(label) or ""
        if not uuid_val:
            if client is None:
                raise MigrateError(
                    f"no export uuid for {label} ({volume_name(source_id, label)}) and no manifest available; "
                    "configure CUBEMIGRATE_S3LVOL_SOCK or manifests_dir")
            exports_cache = deps.setdefault("_exports_cache", {})
            if "list" not in exports_cache:
                try:
                    exports_cache["list"] = client.list_exports()
                except Exception as exc:
                    log.append(f"rcow_get_exports failed: {redact_text(str(exc))}")
                    exports_cache["list"] = []
            uuid_val = client.ensure_export(
                volume_name(source_id, label), existing_uuid=None,
                exports=exports_cache["list"])
            uuids[label] = uuid_val
            log.append(f"export {label}: uuid={uuid_val}")
        if store is None:
            raise MigrateError(
                f"object store not configured for assembling {label} manifest "
                "(set CUBEMIGRATE_OBJECTS_DIR or CUBEMIGRATE_S3_*)")
        log.append(f"fetch manifest exports/{uuid_val}.json via object store")
        try:
            mbytes = store.get(f"exports/{uuid_val}.json")
        except KeyError:
            raise MigrateError(f"missing export manifest object: exports/{uuid_val}.json")
        except Exception as exc:
            raise MigrateError(f"cannot read export manifest exports/{uuid_val}.json: {exc}")
        try:
            manifest = json.loads(mbytes)
        except Exception as exc:
            raise MigrateError(f"invalid manifest JSON exports/{uuid_val}.json: {exc}")
        manifest_desc = f"exports/{uuid_val}.json"
    else:
        manifest = load_manifest_file(local)
        manifest_desc = str(local)
        log.append(f"manifest {label}: {local}")
    try:
        validate_manifest(manifest)
    except ManifestError as exc:
        raise MigrateError(f"manifest validation failed for {label} ({manifest_desc}): {exc}")
    if store is None:
        raise MigrateError(
            f"object store not configured for assembling {label} from {manifest_desc} "
            "(set CUBEMIGRATE_OBJECTS_DIR or CUBEMIGRATE_S3_*)")
    log.append(f"assemble {label}: {manifest_desc} -> {out.name} "
               f"(layout={manifest.get('layout')} version={manifest.get('version')} "
               f"size_bytes={manifest.get('size_bytes')})")
    try:
        stats = assemble_to_file(manifest, store, out, sparse=True)
    except (ManifestError, ObjectError) as exc:
        raise MigrateError(f"assemble {label} failed: {exc}")
    log.append(f"assembled {label}: sha256={stats['sha256']} present={stats['present']} "
               f"holes={stats['holes']} size={stats['bytes_written']}")
    return out, manifest_desc


def _acquire_blockdev_raw(label, source_id, out_path, client, log, runner):
    if client is None:
        raise MigrateError(
            f"raw_source=blockdev requires s3lvol socket/client for {label} "
            f"({volume_name(source_id, label)})")
    vol = volume_name(source_id, label)
    log.append(f"blockdev {label}: active_bdev/get_bdev/dd/deactive_bdev on {vol} (read-only)")
    read_blockdev(vol, out_path, client, runner)
    return out_path


def _dry_run_plan(kind, row, inv, cfg, repair_mode, accept_lossy=False):
    sid = _row_id(kind, row)
    uuids = _parse_export_uuids(row)
    volumes = {}
    raw_source = str(cfg.get("raw_source") or "auto")
    for label in ("rootfs", "memory", "metadata"):
        local = _find_manifest(cfg, sid, VOLUME_LABEL_TO_MANIFEST[label])
        vol = volume_name(sid, label)
        if local is not None:
            volumes[label] = {"volume_name": vol, "source": "manifest",
                              "manifest": str(local)}
        elif raw_source == "blockdev":
            volumes[label] = {"volume_name": vol, "source": "blockdev",
                              "commands": [
                                  f"rcow_active_bdev {{\"device_name\":\"{vol}\"}}",
                                  f"rcow_get_bdev {{\"device_name\":\"{vol}\"}}",
                                  f"dd if=<device_path> of={VOLUME_LABEL_TO_RAW[label]} bs=1M iflag=fullblock",
                                  f"rcow_deactive_bdev {{\"device_name\":\"{vol}\"}}",
                              ]}
        else:
            uuid_val = uuids.get(label) or ""
            entry = {"volume_name": vol, "source": "manifest"}
            if uuid_val:
                entry["manifest"] = f"exports/{uuid_val}.json"
            else:
                entry["action"] = f"rcow_export_snapshot {{\"snapshot_name\":\"{vol}\"}} (poll DONE), then fetch exports/<uuid>.json"
            volumes[label] = entry
    meta_dir = _find_metadata_dir(cfg, sid)
    artifact = None
    if str(row.get("rootfs_artifact_id") or "").strip():
        art_id = str(row.get("rootfs_artifact_id"))
        artifact = {"artifact_id": art_id, "source": str((cfg.get("artifact") or {}).get("source") or "auto")}
    return {
        "source_id": sid,
        "source_kind": kind,
        "target_kind": TARGET_KINDS[kind],
        "display_name": row.get("display_name") or "",
        "spec_dir": None,
        "volumes": volumes,
        "metadata": f"copy {meta_dir}" if meta_dir else "extract meta.raw via debugfs (or ro loop fallback)",
        "artifact": artifact,
        "fsck": {"mode": repair_mode, "accept_lossy_repair": bool(accept_lossy)},
    }


def _hash_staging(staging, log_path):
    files = {}
    staging = Path(staging)
    for root, dirs, names in os.walk(staging, followlinks=False):
        for name in sorted(names):
            p = Path(root) / name
            rel = p.relative_to(staging).as_posix()
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise MigrateError(f"non-regular file produced in staging: {rel}")
            files[rel] = {"sha256": sha256_file(p), "size": st.st_size}
    if log_path is not None:
        p = Path(log_path)
        rel = p.relative_to(staging).as_posix()
        st = os.lstat(p)
        files[rel] = {"sha256": sha256_file(p), "size": st.st_size}
    return dict(sorted(files.items()))


def _export_case(bundle_dir, case_final, staging, kind, row, inv, cfg, deps,
                 repair_mode, source_id, log, accept_lossy=False):
    source_table = SOURCE_TABLES[kind]
    replicas = [r for r in inv.get("replicas", [])
                if isinstance(r, dict) and r.get("template_id") == source_id]
    artifacts = {str(a.get("artifact_id")): a for a in inv.get("artifacts", [])
                 if isinstance(a, dict) and a.get("artifact_id")}
    artifact_row = None
    art_id = str(row.get("rootfs_artifact_id") or "").strip()
    if art_id:
        artifact_row = artifacts.get(art_id)
        if artifact_row is None:
            raise MigrateError(
                f"rootfs_artifact_id={art_id} has no matching artifact row in inventory")
    secrets = collect_secrets([row] + ([artifact_row] if artifact_row else []))
    uuids = _parse_export_uuids(row)

    staging.mkdir(parents=True, exist_ok=False)
    deps["staging"] = staging
    runner = deps.get("runner")
    if runner is None:
        runner = Runner(log=log)
    client = deps.get("s3lvol_client")
    if client is None:
        client = S3lvolClient.from_config(cfg)
    store = deps.get("object_store")
    if store is None:
        try:
            store = build_object_store(cfg)
        except Exception as exc:
            raise MigrateError(f"cannot initialize object store: {exc}")
    raw_source = str(cfg.get("raw_source") or "auto")

    meta_dir_src = _find_metadata_dir(cfg, source_id)
    artifact_sha = artifact_size = None
    artifact_plan = None
    if art_id:
        dest = staging / "artifact.ext4"
        artifact_sha, artifact_size, artifact_plan = fetch_artifact(
            artifact_row, source_id, dest, cfg, object_store=store,
            source_root=cfg.get("source_root"), log=log)
        art_manifest = build_artifact_manifest(
            source_id=source_id, source_kind=kind, artifact_row=artifact_row,
            actual_sha256=artifact_sha, actual_size_bytes=artifact_size,
            secrets=secrets)
        write_json_atomic(staging / "artifact-manifest.json", art_manifest)
        log.append(f"artifact verified sha256={artifact_sha} size={artifact_size}")

    # rootfs/memory raw
    for label in ("rootfs", "memory"):
        out = staging / VOLUME_LABEL_TO_RAW[label]
        if raw_source == "blockdev" or (
            raw_source == "auto" and store is None
            and _find_manifest(cfg, source_id, VOLUME_LABEL_TO_MANIFEST[label]) is None
        ):
            _acquire_blockdev_raw(label, source_id, out, client, log, runner)
        elif raw_source in ("manifest", "auto"):
            _acquire_manifest_raw(label, source_id, uuids, cfg, inv, deps,
                                  client, store, log, runner)
        else:
            raise MigrateError(f"invalid raw_source: {raw_source!r}")

    # metadata
    if meta_dir_src is not None:
        log.append(f"metadata: copy safe tree {meta_dir_src} -> metadata/")
        catalog = copy_metadata_dir(meta_dir_src, staging / "metadata",
                                    int(cfg.get("max_meta_file_bytes")))
    else:
        meta_raw = staging / "meta.raw"
        if raw_source == "blockdev" or (
            raw_source == "auto" and store is None
            and _find_manifest(cfg, source_id, VOLUME_LABEL_TO_MANIFEST["metadata"]) is None
        ):
            _acquire_blockdev_raw("metadata", source_id, meta_raw, client, log, runner)
        else:
            _acquire_manifest_raw("metadata", source_id, uuids, cfg, inv, deps,
                                  client, store, log, runner)
        log.append("metadata: extract root from meta.raw (debugfs read-only)")
        catalog = extract_metadata_raw(
            meta_raw, staging / "metadata", runner=runner,
            max_file_bytes=int(cfg.get("max_meta_file_bytes")))
        try:
            meta_raw.unlink()
        except OSError:
            pass

    # sizes/alignment
    sizes = {}
    for label in ("rootfs", "memory"):
        p = staging / VOLUME_LABEL_TO_RAW[label]
        st = os.lstat(p)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise MigrateError(f"{p.name} is not a regular non-symlink file")
        if st.st_size <= 0 or st.st_size % 4096 != 0:
            raise MigrateError(
                f"{p.name} size {st.st_size} must be > 0 and 4096-aligned")
        sizes[label] = st.st_size

    # fsck gate
    fsck_module = _load_fsck_module(deps)
    fsck_log_dir = str(staging / "fsck-logs")
    os.makedirs(fsck_log_dir, exist_ok=True)
    try:
        record = fsck_module.check_and_repair(
            str(staging / "rootfs.raw"), mode=repair_mode, log_dir=fsck_log_dir)
    except Exception as exc:
        raise MigrateError(f"fsck_gate.check_and_repair failed: {exc}")
    if not isinstance(record, dict):
        raise MigrateError("fsck_gate.check_and_repair returned non-dict")
    record = dict(record)
    log_val = record.get("log")
    if isinstance(log_val, str) and log_val.startswith(str(staging)):
        record["log"] = str(case_final) + log_val[len(str(staging)):]
    lossy = bool(record.get("lossy", False))
    accepted_lossy = bool(accept_lossy and lossy)
    record["accepted_lossy"] = accepted_lossy
    ok, reason = _validate_fsck_record(fsck_module, record)
    if not ok:
        record = dict(record)
        if lossy and record.get("status") == "repaired" and not accepted_lossy:
            record["quarantine_reason"] = reason
        else:
            record["validation_error"] = reason
            if record.get("status") in ("clean", "repaired") or \
                    record.get("status") not in ("clean", "repaired", "quarantined", "failed"):
                record["status"] = "failed"
    status = record.get("status")
    if status not in ("clean", "repaired", "quarantined", "failed"):
        status = "failed"
        record = dict(record)
        record["status"] = status
        record["validation_error"] = f"invalid fsck status {record.get('status')!r}"
    case_status = "ready" if status in ("clean", "repaired") else status
    error = "" if case_status == "ready" else f"rootfs fsck status={status}"
    if status == "repaired" and lossy:
        detail = "; ".join(record.get("lossy_reasons") or []) or "e2fsck lost+found/salvage detected"
        if accepted_lossy:
            log.append("WARNING: rootfs fsck repaired with data loss (lossy: " + detail +
                       ") and accepted_lossy=true (--accept-lossy-repair); rebuild recommended")
        else:
            case_status = "quarantined"
            error = (f"rootfs fsck repaired with possible data loss (lossy: {detail}); "
                     "quarantined: rebuild from a clean source or re-export with "
                     "--accept-lossy-repair to override")
            record["quarantine_reason"] = error
    fsck_json = dict(record)
    fsck_json["mode"] = repair_mode
    write_json_atomic(staging / "fsck.json", fsck_json)
    log.append(f"fsck rootfs.raw mode={repair_mode} status={status} "
               f"sha256_before={record.get('sha256_before')} sha256_after={record.get('sha256_after')}")

    # source.json
    fsck_summary = _fsck_summary(record)
    export_uuids = {k: uuids.get(k) or "" for k in ("rootfs", "memory", "metadata")}
    rootfs_capture = str(cfg.get("rootfs_capture") or "")
    if rootfs_capture and rootfs_capture not in ("fs_frozen", "vm_paused"):
        raise MigrateError(f"invalid rootfs_capture {rootfs_capture!r}")
    if rootfs_capture and os.environ.get("CONFIRM_ROOTFS_CAPTURE") != "yes":
        raise MigrateError("non-empty rootfs_capture requires CONFIRM_ROOTFS_CAPTURE=yes")
    source = build_source_json(
        row=row, source_kind=kind, source_table=source_table, replicas=replicas,
        artifact_row=artifact_row, catalog=catalog, metadata_json={},
        export_uuids=export_uuids, fsck_summary=fsck_summary,
        rootfs_size_bytes=sizes["rootfs"], memory_size_bytes=sizes["memory"],
        rootfs_capture=rootfs_capture, source_db=None, secrets=secrets)
    write_json_atomic(staging / "source.json", source)
    log.append(f"source.json written: source_kind={kind} target_kind={source['target_kind']} "
               f"display_name={source['display_name']!r} spec_dir={source['spec_dir']} "
               f"rootfs_artifact_id={source['rootfs_artifact_id'] or '<none>'}")

    # export.log (caller adds final status line and hashes the tree once)
    (staging / "export.log").write_text("\n".join(log) + "\n")

    entry = {
        "source_id": source_id,
        "source_kind": kind,
        "target_kind": TARGET_KINDS[kind],
        "status": case_status,
        "path": f"cases/{source_id}",
        "files": {},
        "fsck": {"rootfs": status},
        "error": error,
    }
    return entry


def _write_log_file(staging, log):
    try:
        (Path(staging) / "export.log").write_text("\n".join(log) + "\n")
    except OSError:
        pass


def _case_ready_ok(bundle_dir, entry):
    if entry.get("status") != "ready":
        return False
    sid = entry.get("source_id")
    if not safe_id(sid) or entry.get("path") != f"cases/{sid}":
        return False
    case_dir = Path(bundle_dir) / "cases" / sid
    if case_dir.is_symlink() or not case_dir.is_dir():
        return False
    files = entry.get("files") or {}
    if not {"source.json", "rootfs.raw", "memory.raw", "fsck.json"} <= set(files):
        return False
    for rel, meta in files.items():
        if not isinstance(rel, str) or rel.startswith("/") or ".." in rel.split("/"):
            return False
        p = case_dir / rel
        try:
            st = os.lstat(p)
        except OSError:
            return False
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            return False
        if meta.get("size") != st.st_size:
            return False
        if meta.get("sha256") != sha256_file(p):
            return False
    return entry.get("fsck", {}).get("rootfs") in ("clean", "repaired")


def export_bundle(inventory_path, output_dir, cfg, only=None, repair="auto",
                  resume=False, dry_run=False, deps=None, accept_lossy=False):
    if repair not in ("auto", "never", "strict"):
        raise MigrateError(f"invalid --repair-rootfs {repair!r}")
    deps = dict(deps or {})
    inv = load_inventory(inventory_path)
    inv = annotate_inventory(inv)
    selected, skipped = select_cases(inv, only)

    if dry_run:
        plans = [_dry_run_plan(kind, row, inv, cfg, repair, accept_lossy)
                 for kind, row in selected]
        return {"bundle_dir": str(output_dir), "dry_run": True,
                "cases": plans, "skipped": skipped}

    bundle_dir = _guard_bundle_dir(output_dir, cfg)
    bundle_dir.mkdir(parents=True, exist_ok=True)
    cases_dir = bundle_dir / "cases"
    if cases_dir.is_symlink():
        raise MigrateError(f"cases directory must not be a symlink: {cases_dir}")
    bundle_path = bundle_dir / "bundle.json"

    existing = {}
    if resume and bundle_path.is_file():
        try:
            old = json.loads(bundle_path.read_text())
        except Exception as exc:
            raise MigrateError(f"cannot read existing bundle.json for --resume: {exc}")
        existing = {c["source_id"]: c for c in old.get("cases", []) if isinstance(c, dict) and c.get("source_id")}
    elif not resume and bundle_path.exists():
        # fresh export into an existing bundle dir: drop old cases to avoid stale mix
        if cases_dir.exists():
            shutil.rmtree(cases_dir)
        bundle_path.unlink()

    if not cases_dir.exists():
        cases_dir.mkdir(parents=True)
    cases = dict(existing)
    results = []
    fsck_module = None if dry_run else _load_fsck_module(deps)
    deps["fsck_module"] = fsck_module

    for kind, row in selected:
        sid = _row_id(kind, row)
        target_kind = TARGET_KINDS[kind]
        if resume and sid in existing and _case_ready_ok(bundle_dir, existing[sid]):
            results.append({"source_id": sid, "status": "ready", "fsck": existing[sid].get("fsck"),
                            "error": "", "resumed": True})
            continue
        if not safe_id(sid):
            raise MigrateError(f"unsafe source_id: {sid!r}")
        prefix = "tpl-" if kind == "template" else "snap-"
        if not sid.startswith(prefix):
            entry = {
                "source_id": sid, "source_kind": kind, "target_kind": target_kind,
                "status": "failed", "path": "", "files": {},
                "fsck": {"rootfs": ""},
                "error": f"source_id {sid!r} does not start with {prefix!r}",
            }
            cases[sid] = entry
            results.append({"source_id": sid, "status": "failed", "error": entry["error"]})
            continue
        staging = cases_dir / f".staging-{sid}-{uuid.uuid4().hex[:8]}"
        final = cases_dir / sid
        if final.is_symlink():
            raise MigrateError(f"case path must not be a symlink: {final}")
        log = [f"cubemigrate export {sid} source_kind={kind} target_kind={target_kind} "
               f"started_at={utc_now_rfc3339()}"]
        try:
            entry = _export_case(bundle_dir, final, staging, kind, row, inv, cfg, deps,
                                 repair, sid, log, accept_lossy=accept_lossy)
            log.append(f"case status={entry['status']} finished_at={utc_now_rfc3339()}")
            _write_log_file(staging, log)
            entry["files"] = _hash_staging(staging, staging / "export.log")
            if final.exists():
                shutil.rmtree(final)
            os.rename(staging, final)
            cases[sid] = entry
            results.append({"source_id": sid, "status": entry["status"],
                            "fsck": entry["fsck"], "error": entry["error"]})
        except BaseException as exc:
            if staging.exists():
                shutil.rmtree(staging, ignore_errors=True)
            err = redact_text(str(exc))[:1000]
            entry = {
                "source_id": sid, "source_kind": kind, "target_kind": target_kind,
                "status": "failed", "path": "", "files": {},
                "fsck": {"rootfs": ""}, "error": err,
            }
            cases[sid] = entry
            results.append({"source_id": sid, "status": "failed", "error": err})
            if isinstance(exc, KeyboardInterrupt):
                _write_bundle(bundle_dir, cfg, cases)
                raise

        _write_bundle(bundle_dir, cfg, cases)

    bundle = _write_bundle(bundle_dir, cfg, cases)
    return {"bundle_dir": str(bundle_dir), "dry_run": False,
            "cases": results, "skipped": skipped,
            "bundle_created_at": bundle["created_at"]}


def _write_bundle(bundle_dir, cfg, cases):
    bundle = {
        "schema_version": 1,
        "tool_version": TOOL_VERSION,
        "created_at": utc_now_rfc3339(),
        "source": {
            "cluster": str(cfg.get("cluster") or "v0.7.2"),
            "backend": "s3",
            "node_id": str(cfg.get("node_id") or ""),
            "exported_by": str(cfg.get("exported_by") or ""),
        },
        "cases": list(cases.values()),
    }
    write_json_atomic(Path(bundle_dir) / "bundle.json", bundle)
    return bundle
