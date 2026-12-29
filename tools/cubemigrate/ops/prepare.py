"""Prepare shared rootfs artifacts: upload blob + insert/verify target rows.

Default is dry-run; pass execute=True to copy/upload and write the DB.
Only sanitized report data is returned (no download_token, password or DSN).
"""
import json
import os
import secrets
import stat
import tempfile
import time
from pathlib import Path

from common import (
    MigrateError, OLD_ARTIFACT_ANNOTATIONS, redact_text, safe_relpath,
    sha256_file,
)
from validate import validate_bundle

from target import (
    Runner, artifact_requirement, build_db, check_artifact_file,
    load_bundle_cases,
)


def _stringify_json(value):
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def clean_generated_request_json(source, artifact_id):
    """Strip old artifact download annotations and tag img-<artifact_id>."""
    art = source.get("artifact") or {}
    raw = art.get("generated_request_json")
    if raw is None or raw == "":
        obj = {}
    elif isinstance(raw, dict):
        obj = json.loads(json.dumps(raw))
    else:
        try:
            obj = json.loads(raw)
        except Exception as exc:
            raise MigrateError(f"artifact.generated_request_json is not valid JSON: {exc}")
    if not isinstance(obj, dict):
        raise MigrateError("artifact.generated_request_json must be a JSON object")

    def strip(node):
        if isinstance(node, dict):
            for key in OLD_ARTIFACT_ANNOTATIONS:
                node.pop(key, None)
            for v in node.values():
                strip(v)
        elif isinstance(node, list):
            for v in node:
                strip(v)

    strip(obj)
    ann = obj.setdefault("annotations", {})
    if not isinstance(ann, dict):
        ann = {}
        obj["annotations"] = ann
    ann["cube.master.rootfs.artifact.id"] = artifact_id
    ann["cube.master.rootfs.image.volume"] = f"img-{artifact_id}"
    it = source.get("instance_type")
    if it and not str(obj.get("instance_type") or "").strip():
        obj["instance_type"] = it
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


def _artifact_key(prefix, artifact_id):
    key = f"{artifact_id}.ext4"
    if prefix:
        key = prefix.strip("/") + "/" + key
    if not safe_relpath(key):
        raise MigrateError(f"unsafe artifact object key: {key!r}")
    return key


def _artifact_url(ops, backend, artifact_id, key, local_path):
    tmpl = ops.get("artifact_url_template")
    if tmpl:
        url = str(tmpl).format(artifact_id=artifact_id, key=key, backend=backend,
                               path=str(local_path or ""))
    else:
        url = f"blobstore:{backend}:{key}"
    if not url.strip():
        raise MigrateError(f"cannot build artifact_url for {artifact_id}")
    return url


def _resolve_fingerprint(db, artifact_id, sha256, source_fp):
    source_fp = str(source_fp or "").strip()
    generated = f"offline:{artifact_id}:{sha256[:16]}"
    if len(generated) > 128:
        generated = "offline:" + sha256[:32]
    candidates = []
    if source_fp and len(source_fp) <= 128:
        candidates.append((source_fp, "source"))
    candidates.append((generated, "generated"))
    notes = []
    for fp, origin in candidates:
        rows = db.query(
            "SELECT artifact_id FROM t_cube_rootfs_artifact "
            f"WHERE template_spec_fingerprint = {db.literal(fp)}")
        if not rows:
            if notes:
                action = "regenerated_conflict"
            else:
                action = "source" if origin == "source" else "generated"
            return fp, action, "; ".join(notes)
        holder = rows[0].get("artifact_id")
        if holder == artifact_id:
            return fp, "reused_same_artifact", "; ".join(notes)
        notes.append(f"fingerprint {fp!r} already used by artifact {holder!r}")
    raise MigrateError(
        f"template_spec_fingerprint conflict for {artifact_id}: {', '.join(notes)}")


def _ensure_placement(db, artifact_id, instance_type, report):
    rows = db.query(
        "SELECT artifact_id FROM t_cube_artifact_node_placement "
        f"WHERE artifact_id = {db.literal(artifact_id)} "
        "AND node_id = 'cubestor:shared'")
    if rows:
        return "existing"
    inst = (instance_type or "cubebox").strip() or "cubebox"
    db.execute(
        "INSERT INTO t_cube_artifact_node_placement "
        "(artifact_id, node_id, node_ip, created_at, deferred_at, instance_type) VALUES ("
        f"{db.literal(artifact_id)}, 'cubestor:shared', '', "
        f"{db.literal(int(time.time()))}, 0, {db.literal(inst)})")
    return "inserted"


def _local_copy(src, dest, sha):
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists() or dest.is_symlink():
        st = os.lstat(dest)
        if stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode):
            if sha256_file(dest) == sha:
                return "reused"
        raise MigrateError(f"target artifact object exists with different content: {dest}")
    fd, tmp = tempfile.mkstemp(prefix="." + dest.name + ".", dir=str(dest.parent))
    os.close(fd)
    try:
        with open(src, "rb") as fin, open(tmp, "wb") as fout:
            for chunk in iter(lambda: fin.read(1 << 20), b""):
                fout.write(chunk)
        if sha256_file(tmp) != sha:
            raise MigrateError(f"copied artifact sha256 mismatch: {dest}")
        os.replace(tmp, dest)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return "copied"


def _s3_upload(src, key, ops, runner):
    cmd = ops.get("s3_upload_cmd")
    if not cmd:
        raise MigrateError(
            "artifact_store=s3 requires ops.s3_upload_cmd "
            "(e.g. [\"aws\",\"s3\",\"cp\",\"--endpoint-url\",\"{endpoint}\",\"{src}\",\"s3://{bucket}/{key}\"])")
    mapping = {
        "src": str(src), "key": key,
        "bucket": str(ops["s3"].get("bucket") or ""),
        "endpoint": str(ops["s3"].get("endpoint") or ""),
    }
    if not mapping["bucket"]:
        raise MigrateError("artifact_store=s3 requires ops.s3.bucket")
    args = [str(tok).format(**mapping) for tok in cmd]
    r = runner.run(args, timeout=1800)
    if r.get("rc") != 0:
        err = (r.get("stderr") or "").strip()[:300]
        for secret in (ops["s3"].get("secret_key"), ops["s3"].get("access_key")):
            if secret:
                err = err.replace(str(secret), "<redacted>")
        raise MigrateError(f"S3 upload failed (rc={r.get('rc')}): {redact_text(err)}")
    return "uploaded"


def _prepare_one(req, source, cfg, db, runner, execute):
    ops = cfg["ops"]
    aid = req["artifact_id"]
    sha = req["sha256"]
    source_art = req["source_artifact"]
    backend = "s3" if ops.get("artifact_store") == "s3" else "fs"
    prefix = ops["s3"].get("prefix") if backend == "s3" else ""
    key = _artifact_key(prefix or "", aid)
    src_path = req["ext4_path"]
    info = {
        "artifact_id": aid, "sha256": sha, "size_bytes": req["size_bytes"],
        "source_path": src_path, "storage_backend": backend,
        "object_key": key, "cases": [],
        "action": "dry-run" if not execute else None,
        "action_detail": "", "token_issued": False,
        "fingerprint": None, "fingerprint_action": "planned",
        "fingerprint_note": "", "placement": "planned",
        "errors": [],
    }
    if backend == "s3":
        dest_path = ""
        info["artifact_url"] = _artifact_url(ops, backend, aid, key, "")
        info["ext4_path"] = ""
    else:
        art_dir = ops.get("artifact_dir")
        if not art_dir:
            raise MigrateError("artifact_store=local requires ops.artifact_dir")
        dest_path = str(Path(art_dir) / key)
        info["artifact_url"] = _artifact_url(ops, backend, aid, key, dest_path)
        info["ext4_path"] = dest_path
    info["target_path"] = dest_path

    file_errors = check_artifact_file(req)
    if file_errors:
        info["errors"].extend(file_errors)
        info["status"] = "FAIL"
        return info

    if not execute:
        info["fingerprint"] = (str(req.get("fingerprint") or "").strip() or
                               f"offline:{aid}:{sha[:16]}")
        info["plan"] = {
            "upload": ("s3 " + key) if backend == "s3" else f"copy {src_path} -> {dest_path}",
            "artifact_url": info["artifact_url"],
            "db": "INSERT t_cube_rootfs_artifact + cubestor:shared placement",
        }
        info["status"] = "PASS"
        return info

    # Execute: reuse an existing READY row idempotently (no token rotation).
    rows = db.query(
        "SELECT artifact_id, status, ext4_sha256, ext4_size_bytes, "
        "template_spec_fingerprint, download_token, artifact_url, "
        "storage_backend, object_key, deleted_at "
        "FROM t_cube_rootfs_artifact "
        f"WHERE artifact_id = {db.literal(aid)}")
    if rows:
        row = rows[0]
        ready = str(row.get("status") or "").strip().upper() == "READY"
        not_deleted = row.get("deleted_at") in (None, "", "NULL")
        sha_ok = str(row.get("ext4_sha256") or "") == sha
        try:
            size_ok = int(row.get("ext4_size_bytes") or 0) == int(req["size_bytes"])
        except (TypeError, ValueError):
            size_ok = False
        if ready and not_deleted and sha_ok and size_ok:
            info["action"] = "skipped_existing"
            info["fingerprint"] = row.get("template_spec_fingerprint") or ""
            info["fingerprint_action"] = "reused_existing"
            info["token_issued"] = False
            info["artifact_url"] = row.get("artifact_url") or ""
            info["object_key"] = row.get("object_key") or key
            info["storage_backend"] = row.get("storage_backend") or backend
            info["placement"] = _ensure_placement(
                db, aid, source.get("instance_type"), info)
            info["status"] = "PASS"
            return info
        raise MigrateError(
            f"existing artifact row {aid} conflicts (status={row.get('status')!r}, "
            f"sha_match={sha_ok}, size_match={size_ok}, deleted_at={row.get('deleted_at')!r})")

    fp, fp_action, fp_note = _resolve_fingerprint(
        db, aid, sha, req.get("fingerprint"))
    info["fingerprint"] = fp
    info["fingerprint_action"] = fp_action
    info["fingerprint_note"] = fp_note

    if backend == "s3":
        upload_action = _s3_upload(src_path, key, ops, runner)
    else:
        upload_action = _local_copy(src_path, dest_path, sha)

    old_token = str(source_art.get("download_token") or "")
    token = secrets.token_urlsafe(32)
    while old_token and old_token not in ("<redacted>",) and token == old_token:
        token = secrets.token_urlsafe(32)
    generated = clean_generated_request_json(source, aid)
    image_config = _stringify_json(source_art.get("image_config_json"))
    ext4_path = "" if backend == "s3" else dest_path
    instance_type = (source.get("instance_type") or "").strip()

    cols = [
        ("artifact_id", aid),
        ("template_spec_fingerprint", fp),
        ("source_image_ref", str(source_art.get("source_image_ref") or "")),
        ("source_image_digest", str(source_art.get("source_image_digest") or "")),
        ("master_node_id", str(ops.get("master_node_id") or "")),
        ("master_node_ip", str(ops.get("master_node_ip") or "")),
        ("ext4_path", ext4_path),
        ("ext4_sha256", sha),
        ("ext4_size_bytes", int(req["size_bytes"])),
        ("image_config_json", image_config),
        ("generated_request_json", generated),
        ("writable_layer_size", str(source_art.get("writable_layer_size") or "")),
        ("download_token", token),
        ("artifact_url", info["artifact_url"]),
        ("storage_backend", backend),
        ("object_key", key),
        ("status", "READY"),
        ("last_error", ""),
        ("gc_deadline", 0),
        ("deleted_at", None),
    ]
    db.execute(
        "INSERT INTO t_cube_rootfs_artifact (" +
        ", ".join(c for c, _ in cols) + ") VALUES (" +
        ", ".join(db.literal(v) for _, v in cols) + ")")
    info["placement"] = _ensure_placement(
        db, aid, instance_type, info)
    info["action"] = "created"
    info["action_detail"] = f"upload={upload_action}"
    info["token_issued"] = True
    info["status"] = "PASS"
    return info


def run_prepare(bundle_dir, cfg, only=None, dry_run=False, execute=None,
                db=None, runner=None):
    if execute is None:
        execute = not dry_run
    dry_run = not execute
    bundle = Path(os.path.abspath(str(bundle_dir)))
    res = validate_bundle(bundle)
    if res.errors:
        raise MigrateError("bundle validation failed: " + "; ".join(res.errors[:10]))
    _bj, cases = load_bundle_cases(bundle)
    unique = {}
    order = []
    for c in cases:
        if c.get("status") != "ready" or not isinstance(c.get("source"), dict):
            continue
        req = artifact_requirement(c["source"], c["dir"])
        if req is None:
            continue
        aid = req["artifact_id"]
        if aid not in unique:
            unique[aid] = (req, c["source"], [c["source_id"]])
            order.append(aid)
        else:
            unique[aid][2].append(c["source_id"])
            if unique[aid][0]["sha256"] != req["sha256"] or \
                    unique[aid][0]["size_bytes"] != req["size_bytes"]:
                raise MigrateError(f"conflicting artifact sha256/size for {aid}")
    if only is not None:
        if only not in unique:
            raise MigrateError(f"artifact {only!r} not found in ready cases of bundle")
        order = [only]

    if execute:
        if db is None:
            db = build_db(cfg, runner=runner, required=True)
    runner = runner or Runner()
    ops = cfg["ops"]
    if execute or (ops.get("artifact_store") not in (None, "local", "s3")):
        if ops.get("artifact_store") not in ("local", "s3"):
            raise MigrateError(
                f"invalid ops.artifact_store: {ops.get('artifact_store')!r} (local|s3)")

    report = {
        "tool": "cubemigrate-ops", "command": "prepare-artifact",
        "bundle": str(bundle), "execute": bool(execute),
        "dry_run": not execute, "status": "PASS", "artifacts": [], "errors": [],
    }
    for aid in order:
        req, source, case_ids = unique[aid]
        try:
            info = _prepare_one(req, source, cfg, db, runner, execute)
        except MigrateError as exc:
            info = {"artifact_id": aid, "status": "FAIL",
                    "errors": [redact_text(str(exc))], "action": "failed"}
        info["cases"] = case_ids
        if info.get("artifact_url"):
            info["artifact_url"] = redact_text(str(info["artifact_url"]))
        if info.get("status") != "PASS":
            report["status"] = "FAIL"
            report["errors"].extend(f"{aid}: {e}" for e in info.get("errors", []))
        report["artifacts"].append(info)
    return report
