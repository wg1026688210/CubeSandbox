"""Read-only post-import verification for migrated templates/snapshots."""
import json
import os
import re
import stat
import urllib.parse
from pathlib import Path

from common import (
    COMPONENTS, OLD_ARTIFACT_ANNOTATIONS, MigrateError, REPLICA_COMPONENT_MAP,
    find_old_artifact_annotations, redact_text, validate_name,
)
from validate import validate_bundle

from target import (
    Runner, artifact_requirement, build_db, http_head, load_bundle_cases,
    target_id_for,
)

PACKAGE_KIND = {"template": "template", "runtime_snapshot": "runtime_snapshot"}
COMPONENT_ANN = {c: f"cube.master.components.{c}.version" for c in COMPONENTS}


def _add(checks, name, ok, detail):
    checks.append({"name": name, "status": "PASS" if ok else "FAIL",
                   "detail": redact_text(str(detail))})
    return ok


def _load_json_regular(path, label, errors):
    p = Path(path)
    try:
        st = os.lstat(p)
    except OSError:
        errors.append(f"missing {label}: {p}")
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        errors.append(f"{label} is not a regular non-symlink file: {p}")
        return None
    try:
        data = json.loads(p.read_text())
    except Exception as exc:
        errors.append(f"invalid JSON {label}: {exc}")
        return None
    if not isinstance(data, dict):
        errors.append(f"{label} must be a JSON object")
        return None
    return data


def validate_target_package(pkg_dir, case_kind, target_id, layout, source=None):
    """Validate a target metadata package directory (catalog + required files)."""
    errors = []
    pkg = Path(pkg_dir)
    try:
        st = os.lstat(pkg)
    except OSError:
        return [f"missing package directory: {pkg}"]
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return [f"package path is not a regular directory: {pkg}"]
    if pkg.name != target_id:
        errors.append(f"package home basename {pkg.name!r} != target id {target_id!r}")
    meta = pkg / "metadata"
    try:
        mst = os.lstat(meta)
    except OSError:
        return errors + [f"missing metadata/ under {pkg}"]
    if stat.S_ISLNK(mst.st_mode) or not stat.S_ISDIR(mst.st_mode):
        return errors + [f"metadata/ is not a regular directory: {meta}"]
    for root, dirs, names in os.walk(meta, followlinks=False):
        for name in sorted(dirs) + sorted(names):
            p = Path(root) / name
            try:
                st2 = os.lstat(p)
            except OSError as exc:
                errors.append(f"cannot lstat {p}: {exc}")
                continue
            rel = p.relative_to(meta).as_posix()
            if stat.S_ISLNK(st2.st_mode):
                errors.append(f"symlink inside metadata/: {rel}")
            elif stat.S_ISDIR(st2.st_mode):
                continue
            elif not stat.S_ISREG(st2.st_mode):
                errors.append(f"non-regular file inside metadata/: {rel}")
            elif st2.st_size > 512 * 1024 * 1024:
                errors.append(f"metadata file too large: {rel}")
    catalog = _load_json_regular(meta / "catalog.json", "metadata/catalog.json", errors)
    _load_json_regular(meta / "metadata.json", "metadata/metadata.json", errors)
    _load_json_regular(meta / "snapshot" / "config.json", "metadata/snapshot/config.json", errors)
    _load_json_regular(meta / "snapshot" / "state.json", "metadata/snapshot/state.json", errors)
    if catalog is None:
        return errors
    kind = catalog.get("kind")
    if not isinstance(catalog.get("backend"), str) or \
            catalog["backend"].strip().lower() != "cubestor":
        errors.append(f"catalog.backend={catalog.get('backend')!r} != cubestor")
    if catalog.get("snapshot_id") != target_id:
        errors.append(f"catalog.snapshot_id={catalog.get('snapshot_id')!r} != {target_id!r}")
    if kind != PACKAGE_KIND.get(case_kind):
        errors.append(f"catalog.kind={kind!r} != {PACKAGE_KIND.get(case_kind)!r}")
    exp_rootfs = f"tpl-{target_id}-rootfs"
    exp_mem = f"tpl-{target_id}-memory"
    if catalog.get("rootfs_vol") != exp_rootfs:
        errors.append(f"catalog.rootfs_vol={catalog.get('rootfs_vol')!r} != {exp_rootfs!r}")
    if catalog.get("memory_vol") != exp_mem:
        errors.append(f"catalog.memory_vol={catalog.get('memory_vol')!r} != {exp_mem!r}")
    if catalog.get("rootfs_kind") not in ("volume", "snapshot"):
        errors.append(f"catalog.rootfs_kind={catalog.get('rootfs_kind')!r} invalid")
    if catalog.get("memory_kind") not in ("volume", "snapshot", ""):
        errors.append(f"catalog.memory_kind={catalog.get('memory_kind')!r} invalid")
    spec_dir = catalog.get("spec_dir")
    if not isinstance(spec_dir, str) or not re.match(r"^\d+C\d+M$", spec_dir):
        errors.append(f"catalog.spec_dir={spec_dir!r} invalid")
    else:
        link = pkg / spec_dir
        if not link.exists() and not link.is_symlink():
            errors.append(f"missing specDir link: {link} -> metadata")
        elif link.is_symlink():
            target = os.readlink(link)
            abs_t = target if os.path.isabs(target) else os.path.normpath(str(pkg / target))
            if os.path.normpath(abs_t) != os.path.normpath(str(meta)):
                errors.append(f"specDir link {link} -> {target!r} does not point to metadata/")
    version = catalog.get("cubestor_metadata_version", 0)
    if not isinstance(version, int) or isinstance(version, bool) or version < 0:
        errors.append(f"catalog.cubestor_metadata_version={version!r} invalid")
        version = 0
    marker = pkg / ".metadata-published"
    if marker.is_symlink() or (marker.exists() and not marker.is_file()):
        errors.append(".metadata-published must be a regular file")
    if layout == "shared" and version > 0:
        if not marker.is_file():
            errors.append(".metadata-published missing for shared package version>0")
        elif marker.read_text() != target_id:
            errors.append(f".metadata-published content != {target_id!r}")
    elif version == 0 and marker.exists():
        if not marker.is_file() or marker.read_text() != target_id:
            errors.append(".metadata-published present but content mismatch")
    if case_kind == "template" and version != 0:
        errors.append(f"template package must use shared-direct version 0, got {version}")
    if case_kind == "runtime_snapshot" and version < 1:
        errors.append(f"snapshot package must use version >= 1, got {version}")
    cv = catalog.get("component_versions")
    src_cv = (source or {}).get("component_versions")
    if isinstance(cv, dict) and isinstance(src_cv, dict):
        for comp in COMPONENTS:
            if cv.get(comp) and src_cv.get(comp) and cv.get(comp) != src_cv.get(comp):
                errors.append(f"catalog.component_versions[{comp}]={cv.get(comp)!r} "
                              f"!= source {src_cv.get(comp)!r}")
    return errors


def _check_request_json(rj, source, target_id, artifact_id, checks):
    raw_text = rj if isinstance(rj, str) else json.dumps(rj or {})
    try:
        obj = json.loads(raw_text) if isinstance(rj, str) else rj
    except Exception as exc:
        _add(checks, "request_json_parse", False, f"invalid request_json: {exc}")
        return
    if not isinstance(obj, dict):
        _add(checks, "request_json_parse", False, "request_json is not an object")
        return
    _add(checks, "request_json_parse", True, "request_json is a JSON object")
    stale = find_old_artifact_annotations(obj)
    present_old = [k for k in OLD_ARTIFACT_ANNOTATIONS if k in raw_text]
    _add(checks, "old_artifact_annotations_cleared",
         not stale and not present_old,
         "clean" if not stale and not present_old else
         f"stale old artifact annotations: {stale + present_old}")
    ann = obj.get("annotations")
    if not isinstance(ann, dict):
        ann = {}
    _add(checks, "backend_annotation",
         str(ann.get("cube.master.storage.backend") or "") == "cubestor",
         f"cube.master.storage.backend={ann.get('cube.master.storage.backend')!r}")
    _add(checks, "template_id_annotation",
         str(ann.get("cube.master.appsnapshot.template.id") or "") == target_id,
         f"cube.master.appsnapshot.template.id={ann.get('cube.master.appsnapshot.template.id')!r}")
    src_cv = source.get("component_versions") or {}
    bad = []
    for comp in COMPONENTS:
        want = str(src_cv.get(comp) or "")
        got = str(ann.get(COMPONENT_ANN[comp]) or "")
        if not want or got != want:
            bad.append(f"{comp}: got {got!r} want {want!r}")
    _add(checks, "component_version_annotations", not bad,
         "all 4 annotations match source" if not bad else "; ".join(bad))
    if artifact_id:
        ok_id = str(ann.get("cube.master.rootfs.artifact.id") or "") == artifact_id
        ok_vol = str(ann.get("cube.master.rootfs.image.volume") or "") == f"img-{artifact_id}"
        _add(checks, "artifact_annotations", ok_id and ok_vol,
             f"artifact.id={ann.get('cube.master.rootfs.artifact.id')!r} "
             f"image.volume={ann.get('cube.master.rootfs.image.volume')!r} "
             f"expected {artifact_id!r}/img-{artifact_id}")

    labels = obj.get("labels")
    labels = labels if isinstance(labels, dict) else {}
    label_problems = []
    for key in ("cube.master.appsnapshot.template.alias",
                "cube.master.jfs.template.variant.id",
                "cube.master.jfs.template.variant.policy"):
        if str(labels.get(key) or "").strip():
            label_problems.append(f"{key}={labels.get(key)!r}")
    tid_label = str(labels.get("cube.master.appsnapshot.template.id") or "").strip()
    if tid_label and tid_label != target_id:
        label_problems.append(
            f"cube.master.appsnapshot.template.id={tid_label!r} != {target_id!r}")
    _add(checks, "labels_clean", not label_problems,
         "labels clean" if not label_problems else "stale labels: " + "; ".join(label_problems))

    container_problems = []
    for i, container in enumerate(obj.get("containers") or []):
        if not isinstance(container, dict):
            continue
        image = container.get("image")
        if not isinstance(image, dict):
            continue
        image_ann = image.get("annotations")
        image_ann = image_ann if isinstance(image_ann, dict) else {}
        for key in OLD_ARTIFACT_ANNOTATIONS:
            if str(image_ann.get(key) or "").strip():
                container_problems.append(f"containers[{i}].image.annotations.{key} stale")
        cid = str(image_ann.get("cube.master.rootfs.artifact.id") or "").strip()
        cvol = str(image_ann.get("cube.master.rootfs.image.volume") or "").strip()
        media = str(image.get("storage_media") or "").strip()
        if artifact_id and media == "ext4":
            if cid != artifact_id or cvol != f"img-{artifact_id}":
                container_problems.append(
                    f"containers[{i}] artifact.id={cid!r} image.volume={cvol!r} "
                    f"expected {artifact_id!r}/img-{artifact_id}")
        elif cid or cvol:
            container_problems.append(
                f"containers[{i}] unexpected artifact annotations "
                f"artifact.id={cid!r} image.volume={cvol!r}")
    _add(checks, "container_annotations", not container_problems,
         "container annotations clean" if not container_problems
         else "; ".join(container_problems))


def _check_replica(db, checks, target_id, source, row_artifact_id, node):
    rows = db.query(
        "SELECT template_id, node_id, status, phase, artifact_id, spec, "
        "guest_image_version, agent_version, kernel_version, shim_version, "
        "compat_status FROM t_cube_template_replica "
        f"WHERE template_id = {db.literal(target_id)}")
    if node:
        rows = [r for r in rows if str(r.get("node_id") or "") == str(node)]
    if not rows:
        _add(checks, "replica_row", False,
             f"no replica row for {target_id}" + (f" on node {node}" if node else ""))
        return None
    ready = [r for r in rows
             if str(r.get("status") or "").strip().upper() == "READY" and
             str(r.get("phase") or "").strip().upper() == "READY"]
    row = ready[0] if ready else rows[0]
    _add(checks, "replica_row", bool(ready),
         f"node={row.get('node_id')} status={row.get('status')} phase={row.get('phase')}")
    _add(checks, "replica_artifact_matches_row",
         str(row.get("artifact_id") or "") == str(row_artifact_id or ""),
         f"replica.artifact_id={row.get('artifact_id')!r} row.rootfs_artifact_id={row_artifact_id!r}")
    cv = source.get("component_versions") or {}
    bad = []
    for comp, col in REPLICA_COMPONENT_MAP.items():
        want = str(cv.get(comp) or "")
        got = str(row.get(col) or "")
        if not want or got != want:
            bad.append(f"{col}: got {got!r} want {want!r}")
    _add(checks, "replica_component_versions", not bad,
         "4 replica version columns match source" if not bad else "; ".join(bad))
    return row


def _check_artifact(db, checks, source, artifact_req):
    aid = source.get("rootfs_artifact_id") or ""
    if not aid:
        _add(checks, "artifact_row", True, "no shared artifact required")
        return
    art = artifact_req["source_artifact"] if artifact_req else (source.get("artifact") or {})
    want_sha = str(art.get("sha256") or art.get("ext4_sha256") or "")
    want_size = art.get("size_bytes", art.get("ext4_size_bytes"))
    rows = db.query(
        "SELECT artifact_id, status, ext4_sha256, ext4_size_bytes, download_token, "
        "template_spec_fingerprint, storage_backend, object_key, artifact_url, "
        "deleted_at, generated_request_json FROM t_cube_rootfs_artifact "
        f"WHERE artifact_id = {db.literal(aid)}")
    if not rows:
        _add(checks, "artifact_row", False, f"artifact row missing: {aid}")
        return
    row = rows[0]
    problems = []
    if str(row.get("status") or "").strip().upper() != "READY":
        problems.append(f"status={row.get('status')!r}")
    if row.get("deleted_at") not in (None, "", "NULL"):
        problems.append(f"deleted_at={row.get('deleted_at')!r}")
    if want_sha and str(row.get("ext4_sha256") or "") != want_sha:
        problems.append("ext4_sha256 mismatch")
    try:
        if want_size is not None and int(row.get("ext4_size_bytes") or 0) != int(want_size):
            problems.append("ext4_size_bytes mismatch")
    except (TypeError, ValueError):
        problems.append("ext4_size_bytes invalid")
    if not str(row.get("download_token") or "").strip():
        problems.append("download_token empty")
    old_token = str(art.get("download_token") or "")
    if old_token and old_token not in ("<redacted>",) and \
            str(row.get("download_token") or "") == old_token:
        problems.append("download_token reused from source")
    if not str(row.get("template_spec_fingerprint") or "").strip():
        problems.append("template_spec_fingerprint empty")
    if str(row.get("storage_backend") or "").strip().lower() not in ("s3", "fs"):
        problems.append(f"storage_backend={row.get('storage_backend')!r}")
    if not str(row.get("object_key") or "").strip():
        problems.append("object_key empty")
    url = str(row.get("artifact_url") or "").strip()
    if not url or not (url.startswith("blobstore:") or
                       url.startswith("http://") or url.startswith("https://")):
        problems.append("artifact_url missing/not downloadable")
    try:
        grj = json.loads(row.get("generated_request_json") or "{}")
        ann = grj.get("annotations") if isinstance(grj, dict) else None
        if not isinstance(ann, dict) or \
                ann.get("cube.master.rootfs.image.volume") != f"img-{aid}":
            problems.append("generated_request_json missing image.volume annotation")
    except Exception:
        problems.append("generated_request_json invalid JSON")
    _add(checks, "artifact_row", not problems,
         f"artifact {aid} READY and fields valid" if not problems else "; ".join(problems))
    placements = db.query(
        "SELECT artifact_id, node_id FROM t_cube_artifact_node_placement "
        f"WHERE artifact_id = {db.literal(aid)} AND node_id = 'cubestor:shared'")
    _add(checks, "artifact_placement_sentinel", bool(placements),
         "cubestor:shared sentinel present" if placements else "missing cubestor:shared sentinel")


def _db_checks(db, case, target_id, checks, node):
    source = case["source"]
    kind = source.get("source_kind")
    artifact_id = str(source.get("rootfs_artifact_id") or "")
    artifact_req = artifact_requirement(source, case["dir"])
    if kind == "template":
        rows = db.query(
            "SELECT template_id, status, storage_backend, kind, display_name, "
            "alias_key, rootfs_artifact_id, request_json, origin_node_id, "
            "origin_host_facts_json FROM t_cube_template_definition "
            f"WHERE template_id = {db.literal(target_id)}")
    else:
        rows = db.query(
            "SELECT snapshot_id, display_name, status, backend, remote_status, "
            "mode, expires_at, rootfs_artifact_id, request_json, origin_node_id "
            "FROM t_cube_snapshot "
            f"WHERE snapshot_id = {db.literal(target_id)}")
    if not rows:
        _add(checks, "row_exists", False,
             f"{'template' if kind == 'template' else 'snapshot'} row missing: {target_id}")
        return
    row = rows[0]
    _add(checks, "row_exists", True, f"row {target_id} found")
    _add(checks, "row_status_ready",
         str(row.get("status") or "").strip().upper() == "READY",
         f"status={row.get('status')!r}")
    if kind == "template":
        backend = row.get("storage_backend")
        _add(checks, "backend_cubestor",
             str(backend or "").strip().lower() == "cubestor",
             f"storage_backend={backend!r}")
        _add(checks, "row_kind",
             str(row.get("kind") or "") == "template",
             f"kind={row.get('kind')!r}")
        expected = (str(source.get("alias") or "").strip() or
                    str(source.get("display_name") or "").strip())
        name_err = validate_name(expected, "template", allow_empty=True)
        got_name = str(row.get("display_name") or "")
        got_alias = str(row.get("alias_key") or "")
        ok_name = (got_name == expected or got_alias == expected) if expected else (
            got_name == "" and got_alias == "")
        _add(checks, "display_name_alias",
             name_err is None and ok_name,
             f"display_name={got_name!r} alias_key={got_alias!r} expected={expected!r}"
             + (f" err={name_err}" if name_err else ""))
    else:
        backend = row.get("backend")
        _add(checks, "backend_cubestor",
             str(backend or "").strip().lower() == "cubestor",
             f"backend={backend!r}")
        _add(checks, "remote_status_ready",
             str(row.get("remote_status") or "").strip().lower() == "ready",
             f"remote_status={row.get('remote_status')!r}")
        _add(checks, "mode_full",
             str(row.get("mode") or "").strip().lower() == "full",
             f"mode={row.get('mode')!r}")
        _add(checks, "expires_at_empty",
             row.get("expires_at") in (None, "", "NULL"),
             f"expires_at={row.get('expires_at')!r}")
        expected = str(source.get("display_name") or "").strip()
        got_name = str(row.get("display_name") or "")
        name_err = validate_name(expected, "snapshot", allow_empty=True) if expected else None
        _add(checks, "display_name",
             name_err is None and got_name == expected,
             f"display_name={got_name!r} expected={expected!r}"
             + (f" err={name_err}" if name_err else ""))
    row_artifact = str(row.get("rootfs_artifact_id") or "")
    _add(checks, "row_artifact_id",
         row_artifact == artifact_id,
         f"row.rootfs_artifact_id={row_artifact!r} source={artifact_id!r}")
    _check_request_json(row.get("request_json"), source, target_id, artifact_id, checks)
    _check_replica(db, checks, target_id, source, row_artifact, node)
    _check_artifact(db, checks, source, artifact_req)


def _parse_info_size(text):
    m = re.search(r"-?\d+", str(text or "").strip())
    return int(m.group(0)) if m else None


def _check_volumes(cfg, runner, target_id, source, artifact_req, checks, dry_run):
    ops = cfg["ops"]
    base = [ops.get("cubestorcli") or "cubestorcli"] + list(ops.get("cubestorcli_args") or [])
    volumes = [
        (f"tpl-{target_id}-rootfs", source.get("rootfs_size_bytes")),
        (f"tpl-{target_id}-memory", source.get("memory_size_bytes")),
    ]
    if artifact_req:
        volumes.append((f"img-{artifact_req['artifact_id']}", artifact_req.get("size_bytes")))
    for vol, expected in volumes:
        if dry_run:
            _add(checks, f"volume:{vol}", True, "dry-run: skipped")
            continue
        r = runner.run(base + ["info", "--name", vol, "--size"], timeout=120)
        if r.get("rc") != 0:
            _add(checks, f"volume_info:{vol}", False,
                 f"cubestorcli info failed rc={r.get('rc')}: "
                 f"{(r.get('stderr') or '').strip()[:200]}")
        else:
            size = _parse_info_size(r.get("stdout"))
            ok = size is not None and (expected is None or size == int(expected))
            _add(checks, f"volume_info:{vol}", ok,
                 f"size={size} expected={expected}")
        c = runner.run(base + ["check", "--name", vol], timeout=120)
        out = (c.get("stdout") or "").lower()
        clean = ("clean" in out and re.search(r"issues\s*[=:]?\s*0\b", out) is not None)
        _add(checks, f"volume_check:{vol}",
             c.get("rc") == 0 and clean,
             f"rc={c.get('rc')} "
             f"{(c.get('stdout') or c.get('stderr') or '').strip()[:200]}")


def run_verify(bundle_dir, cfg, only=None, dry_run=False, db=None, runner=None,
               http_head_fn=None, check_download=False, node=None,
               target_tokens=None):
    bundle = Path(os.path.abspath(str(bundle_dir)))
    res = validate_bundle(bundle)
    if res.errors:
        raise MigrateError("bundle validation failed: " + "; ".join(res.errors[:10]))
    _bj, cases = load_bundle_cases(bundle)
    mode = cfg["ops"].get("target_id_mode") or "converted"
    ready = [c for c in cases if c.get("status") == "ready" and
             isinstance(c.get("source"), dict)]
    for c in ready:
        c["target_id"] = target_id_for(c["source"], mode)
    if only is not None:
        sel = [c for c in ready
               if c["source_id"] == only or c.get("target_id") == only]
        if not sel:
            raise MigrateError(f"--only {only!r} did not match any ready case "
                               "(by source_id or target_id)")
        ready = sel
    if not dry_run and db is None:
        db = build_db(cfg, runner=runner, required=True)
    runner = runner or Runner()
    http_head_fn = http_head_fn or http_head
    ops = cfg["ops"]
    if check_download and not dry_run and target_tokens is None and db is not None:
        aids = []
        for c in ready:
            req = artifact_requirement(c["source"], c["dir"])
            if req:
                aids.append(req["artifact_id"])
        target_tokens = fetch_artifact_tokens(db, aids)
    report = {
        "tool": "cubemigrate-ops", "command": "verify", "bundle": str(bundle),
        "dry_run": bool(dry_run), "status": "PASS", "cases": [],
        "summary": {"pass": 0, "fail": 0},
    }
    for c in ready:
        source = c["source"]
        target_id = c["target_id"]
        checks = []
        src_fsck = source.get("fsck") if isinstance(source.get("fsck"), dict) else {}
        if src_fsck.get("lossy"):
            accepted = src_fsck.get("accepted_lossy") is True
            reasons = "; ".join(src_fsck.get("lossy_reasons") or []) or "e2fsck data-loss markers"
            _add(checks, "fsck_lossy_accepted", accepted,
                 ("accepted lossy repaired rootfs (possible data loss: " + reasons + ")")
                 if accepted else ("lossy repaired rootfs is not accepted: " + reasons))
        if dry_run:
            artifact_req = artifact_requirement(source, c["dir"])
            plan_vols = [f"tpl-{target_id}-rootfs", f"tpl-{target_id}-memory"]
            if artifact_req:
                plan_vols.append(f"img-{artifact_req['artifact_id']}")
            _add(checks, "dry_run", True,
                 f"plan: target_id={target_id} db/package/cubestorcli checks skipped; "
                 f"volumes={','.join(plan_vols)}")
        else:
            _db_checks(db, c, target_id, checks, node)
            artifact_req = artifact_requirement(source, c["dir"])
            kind = source.get("source_kind")
            pkg_errors = []
            shared_root = ops.get("shared_root")
            local_root = ops.get("local_root")
            if node:
                shared_root = str(shared_root).replace("{node}", node)
                local_root = str(local_root).replace("{node}", node)
            if kind == "template":
                pkg = Path(shared_root) / "snapshots" / target_id
                pkg_errors += validate_target_package(pkg, kind, target_id, "shared", source)
            else:
                local_pkg = Path(local_root) / "snapshots" / target_id
                shared_pkg = Path(shared_root) / "snapshots" / target_id
                pkg_errors += [f"local: {e}" for e in
                               validate_target_package(local_pkg, kind, target_id, "local", source)]
                pkg_errors += [f"shared: {e}" for e in
                               validate_target_package(shared_pkg, kind, target_id, "shared", source)]
            _add(checks, "target_package", not pkg_errors,
                 "package/catalog valid" if not pkg_errors else "; ".join(pkg_errors))
            _check_volumes(cfg, runner, target_id, source, artifact_req, checks, False)
            if check_download and artifact_req:
                master = ops.get("master_url")
                tok = (target_tokens or {}).get(artifact_req["artifact_id"])
                if not master:
                    _add(checks, "artifact_download_head", False,
                         "check-download requires ops.master_url")
                elif not tok:
                    _add(checks, "artifact_download_head", False,
                         f"no target download_token available for {artifact_req['artifact_id']}")
                else:
                    url = (master.rstrip("/") + "/cube/template/artifact/download?" +
                           urllib.parse.urlencode({"artifact_id": artifact_req["artifact_id"],
                                                   "token": tok}))
                    try:
                        status, headers = http_head_fn(url, ops.get("http_timeout") or 10)
                        h_lower = {str(k).lower(): v for k, v in (headers or {}).items()}
                        etag = str(h_lower.get("etag") or "").strip().strip('"')
                        ok = int(status) in (200, 206)
                        if ok and etag and artifact_req.get("sha256"):
                            ok = etag.lower() == artifact_req["sha256"].lower()
                        _add(checks, "artifact_download_head", ok,
                             f"HTTP {status} etag_match="
                             f"{('n/a' if not etag else etag.lower() == artifact_req.get('sha256', '').lower())}")
                    except Exception as exc:
                        _add(checks, "artifact_download_head", False,
                             f"HEAD failed: {type(exc).__name__}: {exc}")
        failed = [ch for ch in checks if ch["status"] == "FAIL"]
        status = "PASS" if not failed else "FAIL"
        report["cases"].append({
            "source_id": c["source_id"], "target_id": target_id,
            "source_kind": source.get("source_kind"), "status": status,
            "checks": checks, "reasons": [f"{x['name']}: {x['detail']}" for x in failed],
        })
        report["summary"]["pass" if status == "PASS" else "fail"] += 1
    if report["summary"]["fail"]:
        report["status"] = "FAIL"
    return report


def fetch_artifact_tokens(db, artifact_ids):
    """Read target download tokens for optional HEAD checks (never reported)."""
    out = {}
    for aid in artifact_ids:
        rows = db.query(
            "SELECT artifact_id, download_token FROM t_cube_rootfs_artifact "
            f"WHERE artifact_id = {db.literal(aid)}")
        if rows and rows[0].get("download_token"):
            out[aid] = str(rows[0]["download_token"])
    return out
