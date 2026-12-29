"""Static validator for a cubemigrate bundle directory."""
import json
import os
import stat
from pathlib import Path

from common import (
    COMPONENTS, DEFAULT_MAX_META_FILE_BYTES, HEX64_RE, MigrateError,
    REQUIRED_METADATA_FILES, ROOTFS_CAPTURES, SPEC_DIR_RE, find_old_artifact_annotations,
    safe_id, safe_relpath, sha256_file, validate_name,
)

KINDS = {"template": "template", "runtime_snapshot": "snapshot"}
CASE_STATUSES = {"ready", "quarantined", "failed"}
FSCK_STATUSES = {"clean", "repaired", "quarantined", "failed"}
EXPECTED_TABLE = {"template": "t_cube_template_definition",
                  "runtime_snapshot": "t_cube_snapshot"}
FAST_HASH_SKIP_BYTES = 16 * 1024 * 1024


class Result:
    def __init__(self):
        self.errors = []
        self.warnings = []
        self.checks = []

    def ok(self, msg):
        self.checks.append(msg)

    def err(self, msg):
        self.errors.append(msg)

    def warn(self, msg):
        self.warnings.append(msg)

    def fail(self, msg):
        self.errors.append(msg)


def _load_json_file(path, res, label, max_bytes=DEFAULT_MAX_META_FILE_BYTES):
    try:
        st = os.lstat(path)
    except OSError:
        res.err(f"missing {label}: {path}")
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        res.err(f"{label} is not a regular non-symlink file: {path}")
        return None
    if st.st_size > max_bytes:
        res.err(f"{label} too large: {st.st_size} > {max_bytes}")
        return None
    try:
        data = json.loads(Path(path).read_text())
    except Exception as exc:
        res.err(f"invalid JSON {label}: {exc}")
        return None
    if not isinstance(data, dict):
        res.err(f"{label} must be a JSON object")
        return None
    return data


def _scan_bundle_tree(bundle, res, max_meta_bytes):
    seen_meta = []
    for root, dirs, files in os.walk(bundle, followlinks=False):
        root_p = Path(root)
        for name in sorted(dirs) + sorted(files):
            p = root_p / name
            try:
                st = os.lstat(p)
            except OSError as exc:
                res.err(f"cannot lstat {p}: {exc}")
                continue
            rel = p.relative_to(bundle).as_posix()
            mode = st.st_mode
            if stat.S_ISLNK(mode):
                res.err(f"symlink in bundle: {rel} -> {os.readlink(p)!r}")
            elif stat.S_ISDIR(mode):
                continue
            elif stat.S_ISREG(mode):
                if "/metadata/" in ("/" + rel + "/") or rel.startswith("metadata/"):
                    seen_meta.append(rel)
                    if st.st_size > max_meta_bytes:
                        res.err(f"metadata file too large: {rel} ({st.st_size} > {max_meta_bytes})")
            else:
                res.err(f"non-regular file in bundle: {rel} (mode={oct(mode)})")
    res.ok("bundle tree contains only regular files and directories")


def _validate_fsck_json(fsck, entry, case_dir, res, fsck_module, actual_rootfs_sha):
    if not isinstance(fsck, dict):
        res.err("fsck.json must be a JSON object")
        return None
    status = fsck.get("status")
    if status not in FSCK_STATUSES:
        res.err(f"fsck.json invalid status: {status!r}")
    if not isinstance(fsck.get("before"), dict) or not isinstance(fsck["before"].get("rc"), int):
        res.err("fsck.json before must be an object with integer rc")
    after = fsck.get("after")
    if after is not None and (not isinstance(after, dict) or not isinstance(after.get("rc"), int)):
        res.err("fsck.json after must be null or an object with integer rc")
    for key in ("sha256_before", "sha256_after"):
        val = fsck.get(key)
        if not isinstance(val, str) or not HEX64_RE.match(val):
            res.err(f"fsck.json {key} must be a 64-hex sha256 string")
    if isinstance(fsck.get("sha256_after"), str) and actual_rootfs_sha and \
            fsck["sha256_after"] != actual_rootfs_sha:
        res.err("fsck.json sha256_after does not match rootfs.raw sha256")
    repaired = fsck.get("repaired")
    if not isinstance(repaired, bool):
        res.err("fsck.json repaired must be a boolean")
    elif status == "repaired" and not repaired:
        res.err("fsck.json status=repaired but repaired=false")
    elif status == "clean" and repaired:
        res.err("fsck.json status=clean but repaired=true")
    if not isinstance(fsck.get("tool"), str) or not fsck["tool"].strip():
        res.err("fsck.json tool must be a non-empty string")
    lossy = fsck.get("lossy", False)
    if not isinstance(lossy, bool):
        res.err("fsck.json lossy must be a boolean")
        lossy = False
    accepted_lossy = fsck.get("accepted_lossy", False)
    if not isinstance(accepted_lossy, bool):
        res.err("fsck.json accepted_lossy must be a boolean")
        accepted_lossy = False
    reasons = fsck.get("lossy_reasons", [])
    if not isinstance(reasons, list) or any(not isinstance(x, str) for x in reasons):
        res.err("fsck.json lossy_reasons must be a list of strings")
        reasons = []
    if status == "repaired" and fsck.get("sha256_before") == fsck.get("sha256_after"):
        res.err("fsck.json status=repaired but sha256_before == sha256_after")
    if status == "clean" and (lossy or accepted_lossy):
        res.err("fsck.json status=clean must not set lossy/accepted_lossy")
    if status == "repaired":
        if accepted_lossy and not lossy:
            res.err("fsck.json accepted_lossy=true requires lossy=true")
        if lossy:
            detail = "; ".join(reasons) or "e2fsck lost+found/salvage/clear detected"
            if accepted_lossy:
                res.warn(f"{entry.get('source_id')}: fsck repaired rootfs accepted with "
                         f"possible data loss (lossy: {detail}); rebuild recommended")
            else:
                if entry.get("status") == "ready":
                    res.err(f"{entry.get('source_id')}: ready case has lossy repaired rootfs "
                            "(lossy=true, accepted_lossy=false); must quarantine or rebuild")
                elif entry.get("status") != "quarantined":
                    res.err(f"{entry.get('source_id')}: lossy repaired rootfs must be "
                            "quarantined unless accepted_lossy=true")

    entry_status = entry.get("status")
    if entry_status == "ready" and status not in ("clean", "repaired"):
        res.err(f"case status=ready requires fsck clean/repaired, got {status!r}")
    elif entry_status == "ready" and status == "repaired" and lossy and not accepted_lossy:
        res.err("ready case requires lossy repaired fsck to be quarantined or accepted")
    elif entry_status == "quarantined":
        ok_quarantine = status == "quarantined" or (
            status == "repaired" and lossy and not accepted_lossy)
        if not ok_quarantine:
            res.err(f"case status=quarantined requires fsck status=quarantined "
                    f"or lossy repaired without acceptance, got {status!r}")
    elif entry_status == "failed" and status != "failed":
        res.err(f"case status=failed requires fsck status=failed, got {status!r}")

    if fsck_module is not None:
        fn = getattr(fsck_module, "validate_fsck_record", None)
        if callable(fn):
            try:
                good, reason = fn(fsck)
            except Exception as exc:
                good, reason = False, f"validate_fsck_record raised: {exc}"
            if not good:
                if status == "repaired" and lossy and not accepted_lossy and \
                        entry_status == "quarantined":
                    pass
                elif status in ("clean", "repaired"):
                    res.err(f"fsck_gate.validate_fsck_record rejected fsck.json: {reason}")
                else:
                    res.warn(f"fsck_gate.validate_fsck_record note: {reason}")
    return status, lossy, accepted_lossy


def _validate_case(bundle, entry, res, fsck_module, strict, seen_ids, fast=False):
    sid = entry.get("source_id")
    if not isinstance(sid, str) or not safe_id(sid):
        res.err(f"invalid case source_id: {sid!r}")
        return
    if sid in seen_ids:
        res.err(f"duplicate case source_id: {sid}")
    seen_ids.add(sid)
    kind = entry.get("source_kind")
    target = entry.get("target_kind")
    status = entry.get("status")
    if kind not in KINDS:
        res.err(f"{sid}: invalid source_kind {kind!r}")
        return
    if target != KINDS[kind]:
        res.err(f"{sid}: target_kind {target!r} != {KINDS[kind]!r}")
    if status not in CASE_STATUSES:
        res.err(f"{sid}: invalid status {status!r}")
    prefix = "tpl-" if kind == "template" else "snap-"
    if not sid.startswith(prefix):
        res.err(f"{sid}: source_id must start with {prefix!r} for {kind}")
    if not isinstance(entry.get("error"), str):
        res.err(f"{sid}: error must be a string")

    path_field = entry.get("path")
    files = entry.get("files")
    if not isinstance(files, dict):
        res.err(f"{sid}: files must be an object")
        files = {}
    fsck_ref = entry.get("fsck")
    if not isinstance(fsck_ref, dict):
        res.err(f"{sid}: fsck must be an object")
        fsck_ref = {}

    if status == "failed" and path_field == "" and not files:
        if fsck_ref.get("rootfs") not in ("", None, "failed"):
            res.err(f"{sid}: failed case without files must have empty fsck.rootfs")
        res.ok(f"{sid}: failed case without partial files")
        return

    expected_path = f"cases/{sid}"
    if path_field != expected_path:
        res.err(f"{sid}: path {path_field!r} != {expected_path!r}")
    case_dir = bundle / "cases" / sid
    try:
        st = os.lstat(case_dir)
    except OSError:
        res.err(f"{sid}: case directory missing: {case_dir}")
        return
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        res.err(f"{sid}: case path is not a regular directory")
        return

    # files map: all listed files exist with sha256/size; no unlisted files.
    actual_files = set()
    for root, dirs, names in os.walk(case_dir, followlinks=False):
        for name in names:
            actual_files.add((Path(root) / name).relative_to(case_dir).as_posix())
    for rel, meta in files.items():
        if not safe_relpath(rel):
            res.err(f"{sid}: unsafe file path in bundle.json: {rel!r}")
            continue
        p = case_dir / rel
        try:
            fst = os.lstat(p)
        except OSError:
            res.err(f"{sid}: listed file missing: {rel}")
            continue
        if stat.S_ISLNK(fst.st_mode) or not stat.S_ISREG(fst.st_mode):
            res.err(f"{sid}: listed file is not regular: {rel}")
            continue
        if not isinstance(meta, dict) or meta.get("size") != fst.st_size:
            res.err(f"{sid}: size mismatch for {rel}")
            continue
        if fast and fst.st_size > FAST_HASH_SKIP_BYTES:
            continue
        actual_sha = sha256_file(p)
        if meta.get("sha256") != actual_sha:
            res.err(f"{sid}: sha256 mismatch for {rel}")
    for rel in sorted(actual_files - set(files.keys())):
        res.err(f"{sid}: unlisted file in case dir: {rel}")

    required = {"source.json", "rootfs.raw", "memory.raw", "fsck.json"}
    for rel in sorted(required - set(files.keys())):
        res.err(f"{sid}: missing required file in bundle.json: {rel}")

    rootfs_p = case_dir / "rootfs.raw"
    memory_p = case_dir / "memory.raw"
    sizes = {}
    for label, p in (("rootfs", rootfs_p), ("memory", memory_p)):
        try:
            fst = os.lstat(p)
        except OSError:
            continue
        if stat.S_ISLNK(fst.st_mode) or not stat.S_ISREG(fst.st_mode):
            res.err(f"{sid}: {p.name} must be regular non-symlink")
            continue
        if fst.st_size <= 0 or fst.st_size % 4096 != 0:
            res.err(f"{sid}: {p.name} size {fst.st_size} must be >0 and 4096-aligned")
        sizes[label] = fst.st_size
    if "rootfs" in sizes and (case_dir / "rootfs.raw").is_file() and not fast:
        actual_rootfs_sha = sha256_file(rootfs_p)
    else:
        actual_rootfs_sha = None

    # fsck.json
    fsck = _load_json_file(case_dir / "fsck.json", res, f"{sid} fsck.json") \
        if (case_dir / "fsck.json").exists() or (case_dir / "fsck.json").is_symlink() else None
    fsck_status = None
    fsck_lossy = False
    fsck_accepted_lossy = False
    if fsck is not None:
        parsed_fsck = _validate_fsck_json(fsck, entry, case_dir, res, fsck_module,
                                          actual_rootfs_sha)
        if parsed_fsck is not None:
            fsck_status, fsck_lossy, fsck_accepted_lossy = parsed_fsck
    if fsck_status is not None and fsck_ref.get("rootfs") != fsck_status:
        res.err(f"{sid}: bundle.json fsck.rootfs {fsck_ref.get('rootfs')!r} != fsck.json status {fsck_status!r}")

    # metadata required files
    meta_dir = case_dir / "metadata"
    if not meta_dir.is_dir() or meta_dir.is_symlink():
        res.err(f"{sid}: missing metadata/ directory")
    else:
        for rel in REQUIRED_METADATA_FILES:
            data = _load_json_file(meta_dir / rel, res, f"{sid} metadata/{rel}")
            if data is None:
                continue
            if rel == "metadata.json":
                for key in ("kernel_version", "image_version", "ch_version"):
                    if not isinstance(data.get(key), str) or not data[key].strip():
                        res.err(f"{sid}: metadata.json missing required field {key!r}")
                if not isinstance(data.get("vm_res"), dict):
                    res.err(f"{sid}: metadata.json missing required object vm_res")
            if rel == "snapshot/state.json" and not data:
                res.err(f"{sid}: snapshot/state.json is an empty object")
        cat_p = meta_dir / "catalog.json"
        if cat_p.exists() or cat_p.is_symlink():
            cat = _load_json_file(cat_p, res, f"{sid} metadata/catalog.json")
            if cat is not None and str(cat.get("kind") or "") == "pause_snapshot":
                res.err(f"{sid}: catalog kind=pause_snapshot is not allowed")
        elif strict:
            res.err(f"{sid}: strict mode requires metadata/catalog.json")

    # source.json
    source = _load_json_file(case_dir / "source.json", res, f"{sid} source.json")
    if source is None:
        return
    if source.get("schema_version") != 1:
        res.err(f"{sid}: source.json schema_version != 1")
    if source.get("source_id") != sid:
        res.err(f"{sid}: source.json source_id mismatch")
    if source.get("source_kind") != kind:
        res.err(f"{sid}: source.json source_kind mismatch")
    if source.get("target_kind") != KINDS[kind]:
        res.err(f"{sid}: source.json target_kind mismatch")
    table = source.get("source_table")
    if table is not None and table != EXPECTED_TABLE[kind]:
        res.err(f"{sid}: source.json source_table {table!r} != {EXPECTED_TABLE[kind]!r}")
    if not isinstance(source.get("instance_type"), str) or not source["instance_type"].strip():
        res.err(f"{sid}: source.json instance_type must be non-empty string")
    if source.get("mode") != "full":
        res.err(f"{sid}: source.json mode must be 'full'")
    if source.get("rootfs_capture") not in ROOTFS_CAPTURES:
        res.err(f"{sid}: source.json rootfs_capture {source.get('rootfs_capture')!r} invalid")
    if not isinstance(source.get("spec_dir"), str) or not SPEC_DIR_RE.match(source["spec_dir"]):
        res.err(f"{sid}: source.json spec_dir {source.get('spec_dir')!r} invalid")
    if not isinstance(source.get("status"), str) or not source["status"].strip():
        res.err(f"{sid}: source.json status must be non-empty string")
    elif status == "ready" and source["status"] != "READY":
        res.err(f"{sid}: ready case source.json status must be READY, got {source['status']!r}")

    disp = source.get("display_name")
    alias = source.get("alias")
    if not isinstance(disp, str) or not isinstance(alias, str):
        res.err(f"{sid}: source.json display_name/alias must be strings")
    else:
        for label, val in (("display_name", disp), ("alias", alias)):
            err = validate_name(val, kind, allow_empty=True)
            if err:
                res.err(f"{sid}: source.json {label} invalid: {err}")

    for label, key in (("rootfs", "rootfs_size_bytes"), ("memory", "memory_size_bytes")):
        val = source.get(key)
        if not isinstance(val, int) or isinstance(val, bool) or val <= 0 or val % 4096 != 0:
            res.err(f"{sid}: source.json {key} invalid: {val!r}")
        elif label in sizes and val != sizes[label]:
            res.err(f"{sid}: source.json {key}={val} != {label}.raw size {sizes[label]}")

    cv = source.get("component_versions")
    if not isinstance(cv, dict):
        res.err(f"{sid}: source.json component_versions must be an object")
    else:
        for comp in COMPONENTS:
            if not isinstance(cv.get(comp), str) or not cv[comp].strip():
                res.err(f"{sid}: source.json component_versions missing {comp}")
    if not isinstance(source.get("envd_init_hash", ""), str):
        res.err(f"{sid}: source.json envd_init_hash must be a string")
    rj = source.get("request_json")
    if not isinstance(rj, dict) or not rj:
        res.err(f"{sid}: source.json request_json must be a non-empty object")
    else:
        stale = find_old_artifact_annotations(rj)
        if stale:
            res.warn(f"{sid}: source.json request_json still has old artifact annotations: {stale}")
    eu = source.get("export_uuids")
    if not isinstance(eu, dict):
        res.err(f"{sid}: source.json export_uuids must be an object")
    else:
        for k, v in eu.items():
            if k not in ("rootfs", "memory", "metadata") or not isinstance(v, str):
                res.err(f"{sid}: source.json export_uuids invalid entry {k!r}")

    src_fsck = source.get("fsck")
    if not isinstance(src_fsck, dict) or src_fsck.get("rootfs") not in FSCK_STATUSES:
        res.err(f"{sid}: source.json fsck.rootfs invalid")
        src_fsck = {}
    else:
        if fsck_status is not None and src_fsck.get("rootfs") != fsck_status:
            res.err(f"{sid}: source.json fsck.rootfs != fsck.json status")
    src_lossy = src_fsck.get("lossy", False)
    src_accepted = src_fsck.get("accepted_lossy", False)
    if not isinstance(src_lossy, bool):
        res.err(f"{sid}: source.json fsck.lossy must be a boolean")
        src_lossy = False
    if not isinstance(src_accepted, bool):
        res.err(f"{sid}: source.json fsck.accepted_lossy must be a boolean")
        src_accepted = False
    if fsck is not None:
        if src_lossy != fsck_lossy:
            res.err(f"{sid}: source.json fsck.lossy != fsck.json lossy")
        if src_accepted != fsck_accepted_lossy:
            res.err(f"{sid}: source.json fsck.accepted_lossy != fsck.json accepted_lossy")
    if src_accepted and not src_lossy:
        res.err(f"{sid}: source.json fsck.accepted_lossy=true requires lossy=true")
    if status == "ready" and src_lossy and not src_accepted:
        res.err(f"{sid}: ready case source.json fsck is lossy without accepted_lossy=true")
    if src_fsck.get("lossy_reasons") is not None and (
            not isinstance(src_fsck.get("lossy_reasons"), list) or
            any(not isinstance(x, str) for x in src_fsck.get("lossy_reasons"))):
        res.err(f"{sid}: source.json fsck.lossy_reasons must be a list of strings")

    if "source_db" in source and not isinstance(source["source_db"], dict):
        res.err(f"{sid}: source.json source_db must be an object")

    # artifact
    art_id = source.get("rootfs_artifact_id")
    if not isinstance(art_id, str):
        res.err(f"{sid}: source.json rootfs_artifact_id must be a string")
        art_id = ""
    art = source.get("artifact")
    art_file = case_dir / "artifact.ext4"
    art_manifest_p = case_dir / "artifact-manifest.json"
    if not art_id:
        if art is not None:
            res.err(f"{sid}: source.json artifact present but rootfs_artifact_id empty")
        if "artifact.ext4" in files or "artifact-manifest.json" in files:
            res.err(f"{sid}: artifact files present but rootfs_artifact_id empty")
    else:
        if not isinstance(art, dict):
            res.err(f"{sid}: source.json artifact required when rootfs_artifact_id is set")
        else:
            if art.get("artifact_id") != art_id:
                res.err(f"{sid}: source.json artifact.artifact_id mismatch")
            if not isinstance(art.get("sha256"), str) or not HEX64_RE.match(art["sha256"]):
                res.err(f"{sid}: source.json artifact.sha256 invalid")
            if not isinstance(art.get("size_bytes"), int) or isinstance(art.get("size_bytes"), bool) \
                    or art["size_bytes"] <= 0:
                res.err(f"{sid}: source.json artifact.size_bytes invalid")
        for need in ("artifact.ext4", "artifact-manifest.json"):
            if need not in files:
                res.err(f"{sid}: missing {need} for case with artifact")
        if art_file.exists() or art_file.is_symlink():
            try:
                ast = os.lstat(art_file)
                if stat.S_ISLNK(ast.st_mode) or not stat.S_ISREG(ast.st_mode):
                    res.err(f"{sid}: artifact.ext4 must be regular non-symlink")
                else:
                    if not fast or ast.st_size <= FAST_HASH_SKIP_BYTES:
                        asha = sha256_file(art_file)
                        if isinstance(art, dict) and art.get("sha256") != asha:
                            res.err(f"{sid}: artifact.ext4 sha256 != source.json artifact.sha256")
                    if isinstance(art, dict) and art.get("size_bytes") != ast.st_size:
                        res.err(f"{sid}: artifact.ext4 size != source.json artifact.size_bytes")
            except OSError:
                pass
        if art_manifest_p.exists() or art_manifest_p.is_symlink():
            am = _load_json_file(art_manifest_p, res, f"{sid} artifact-manifest.json")
            if am is not None:
                if am.get("source_id") != sid or am.get("source_kind") != kind:
                    res.err(f"{sid}: artifact-manifest source_id/source_kind mismatch")
                if am.get("artifact_id") != art_id:
                    res.err(f"{sid}: artifact-manifest artifact_id mismatch")
                if am.get("file") != "artifact.ext4":
                    res.err(f"{sid}: artifact-manifest file must be 'artifact.ext4'")
                if am.get("verified") is not True:
                    res.err(f"{sid}: artifact-manifest verified must be true")
                if isinstance(art, dict):
                    if am.get("sha256") != art.get("sha256"):
                        res.err(f"{sid}: artifact-manifest sha256 != source.json")
                    if am.get("size_bytes") != art.get("size_bytes"):
                        res.err(f"{sid}: artifact-manifest size_bytes != source.json")
                if art_file.exists():
                    if not fast or art_file.stat().st_size <= FAST_HASH_SKIP_BYTES:
                        asha = sha256_file(art_file)
                        if am.get("sha256") != asha:
                            res.err(f"{sid}: artifact-manifest sha256 != artifact.ext4")
                    if am.get("size_bytes") != art_file.stat().st_size:
                        res.err(f"{sid}: artifact-manifest size_bytes != artifact.ext4")
    res.ok(f"{sid}: case structure validated")


def validate_bundle(bundle_dir, strict=False, fsck_module=None,
                    max_meta_bytes=DEFAULT_MAX_META_FILE_BYTES, fast=False):
    res = Result()
    if fast:
        res.warn(f"fast mode: sha256 verification skipped for files larger than "
                 f"{FAST_HASH_SKIP_BYTES} bytes (rootfs/memory/artifact)")
    bundle = Path(os.path.abspath(str(bundle_dir)))
    try:
        bst = os.lstat(bundle)
    except OSError:
        res.err(f"bundle directory not found: {bundle}")
        return res
    if stat.S_ISLNK(bst.st_mode) or not stat.S_ISDIR(bst.st_mode):
        res.err(f"bundle path is not a regular directory: {bundle}")
        return res

    if fsck_module is None:
        try:
            import fsck_gate  # type: ignore
            fsck_module = fsck_gate
        except ImportError:
            fsck_module = None

    _scan_bundle_tree(bundle, res, max_meta_bytes)

    top = set(os.listdir(bundle))
    for extra in sorted(top - {"bundle.json", "cases"}):
        res.err(f"unexpected entry at bundle root: {extra}")
    if "cases" not in top or not (bundle / "cases").is_dir():
        res.err("missing cases/ directory")
    if "bundle.json" not in top:
        res.err("missing bundle.json")
        return res
    bundle_json = _load_json_file(bundle / "bundle.json", res, "bundle.json")
    if bundle_json is None:
        return res
    if bundle_json.get("schema_version") != 1:
        res.err(f"bundle.json schema_version != 1: {bundle_json.get('schema_version')!r}")
    if not isinstance(bundle_json.get("tool_version"), str) or not bundle_json["tool_version"].strip():
        res.err("bundle.json tool_version missing")
    if not isinstance(bundle_json.get("created_at"), str) or not bundle_json["created_at"].strip():
        res.err("bundle.json created_at missing")
    src = bundle_json.get("source")
    if not isinstance(src, dict):
        res.err("bundle.json source must be an object")
    else:
        if src.get("backend") != "s3":
            res.err(f"bundle.json source.backend must be 's3', got {src.get('backend')!r}")
        for key in ("cluster", "node_id", "exported_by"):
            if not isinstance(src.get(key), str):
                res.err(f"bundle.json source.{key} must be a string")
    cases = bundle_json.get("cases")
    if not isinstance(cases, list):
        res.err("bundle.json cases must be a list")
        return res
    if not cases:
        if strict:
            res.err("bundle.json has no cases")
        else:
            res.warn("bundle.json has no cases")

    seen = set()
    seen_ids = set()
    entries_by_id = {}
    for entry in cases:
        if not isinstance(entry, dict):
            res.err("bundle.json case entry must be an object")
            continue
        sid = entry.get("source_id")
        if isinstance(sid, str):
            if sid in entries_by_id and entries_by_id[sid] != entry:
                res.err(f"duplicate case entry for {sid}")
            entries_by_id[sid] = entry
        _validate_case(bundle, entry, res, fsck_module, strict, seen_ids, fast=fast)
        seen |= {sid} if isinstance(sid, str) else set()

    cases_dir = bundle / "cases"
    if cases_dir.is_dir() and not cases_dir.is_symlink():
        for name in sorted(os.listdir(cases_dir)):
            if name.startswith("."):
                res.err(f"staging/hidden entry left in cases/: {name}")
                continue
            if name not in seen:
                res.err(f"case directory not listed in bundle.json: cases/{name}")

    if strict:
        for entry in cases:
            if isinstance(entry, dict) and entry.get("status") != "ready":
                res.err(f"{entry.get('source_id')}: strict mode requires status=ready, got {entry.get('status')!r}")
        # strict promotes warnings to errors
        for w in list(res.warnings):
            res.errors.append("strict: " + w)
        res.warnings = []
    return res
