"""Synthetic bundle / sqlite DB / fake runner helpers for cubemigrate-ops tests."""
import hashlib
import json
import os
import sqlite3
import sys
from pathlib import Path

TOOL_DIR = Path(__file__).resolve().parents[2]
OPS_DIR = Path(__file__).resolve().parents[1]
for p in (str(TOOL_DIR), str(OPS_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from common import COMPONENTS  # noqa: E402
import target as T  # noqa: E402

COMPONENT_VERSIONS = {
    "cube-agent": "v0.7.2",
    "cube-image": "guest-image-260820-1",
    "cube-kernel-scf": "sha256-25cd3633ca91",
    "cube-shim": "v0.7.2",
}

SCHEMA = [
    """CREATE TABLE t_cube_rootfs_artifact (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        artifact_id TEXT UNIQUE, template_spec_fingerprint TEXT UNIQUE,
        source_image_ref TEXT DEFAULT '', source_image_digest TEXT DEFAULT '',
        master_node_id TEXT DEFAULT '', master_node_ip TEXT DEFAULT '',
        ext4_path TEXT DEFAULT '', ext4_sha256 TEXT DEFAULT '',
        ext4_size_bytes INTEGER DEFAULT 0, image_config_json TEXT,
        generated_request_json TEXT, writable_layer_size TEXT DEFAULT '',
        download_token TEXT DEFAULT '', artifact_url TEXT DEFAULT '',
        storage_backend TEXT DEFAULT '', object_key TEXT DEFAULT '',
        status TEXT DEFAULT '', last_error TEXT, gc_deadline INTEGER DEFAULT 0,
        deleted_at TEXT, created_at TEXT, updated_at TEXT)""",
    """CREATE TABLE t_cube_artifact_node_placement (
        artifact_id TEXT, node_id TEXT, node_ip TEXT DEFAULT '',
        created_at INTEGER DEFAULT 0, deferred_at INTEGER DEFAULT 0,
        instance_type TEXT DEFAULT '', PRIMARY KEY (artifact_id, node_id))""",
    """CREATE TABLE t_cube_template_definition (
        template_id TEXT PRIMARY KEY, status TEXT, storage_backend TEXT,
        kind TEXT, display_name TEXT, alias_key TEXT,
        rootfs_artifact_id TEXT, request_json TEXT, origin_node_id TEXT,
        origin_host_facts_json TEXT)""",
    """CREATE TABLE t_cube_snapshot (
        snapshot_id TEXT PRIMARY KEY, display_name TEXT, status TEXT,
        backend TEXT, remote_status TEXT, mode TEXT, expires_at TEXT,
        rootfs_artifact_id TEXT, request_json TEXT, origin_node_id TEXT)""",
    """CREATE TABLE t_cube_template_replica (
        template_id TEXT, node_id TEXT, node_ip TEXT, status TEXT, phase TEXT,
        artifact_id TEXT, spec TEXT, guest_image_version TEXT,
        agent_version TEXT, kernel_version TEXT, shim_version TEXT,
        compat_status TEXT, PRIMARY KEY (template_id, node_id))""",
]


class SqliteDb:
    dialect = "sqlite"

    def __init__(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        for stmt in SCHEMA:
            self.conn.execute(stmt)
        self.conn.commit()

    def literal(self, v):
        return T._quote(v, self.dialect)

    def query(self, sql):
        cur = self.conn.execute(sql)
        cols = [d[0] for d in (cur.description or [])]
        return [dict(zip(cols, tuple(r))) for r in cur.fetchall()]

    def execute(self, sql):
        self.conn.execute(sql)
        self.conn.commit()

    def ping(self):
        self.query("SELECT 1 AS ok")
        return True


class FakeRunner:
    def __init__(self, handler=None):
        self.calls = []
        self.handler = handler

    def run(self, args, env=None, input_text=None, timeout=300):
        self.calls.append({"args": list(args), "env": dict(env or {})})
        if self.handler:
            return self.handler(args, env)
        return {"rc": 0, "stdout": "", "stderr": ""}


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def _write_json(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2) + "\n")


def _metadata_files(meta_dir, kind, snapshot_id):
    (meta_dir / "snapshot").mkdir(parents=True, exist_ok=True)
    catalog = {
        "snapshot_id": snapshot_id,
        "instance_type": "cubebox",
        "spec_dir": "2C2000M",
        "rootfs_vol": f"tpl-{snapshot_id}-rootfs",
        "rootfs_kind": "snapshot",
        "memory_vol": f"tpl-{snapshot_id}-memory",
        "kind": "template" if kind == "template" else "runtime_snapshot",
        "backend": "s3",
        "component_versions": dict(COMPONENT_VERSIONS),
    }
    metadata = {
        "kernel_version": "sha256:25cd3633ca91cd81d4799fb6c3e531f92db0109b7ddebb0988f64bfa143545f9",
        "image_version": "guest-image-260820-1",
        "ch_version": "1.0.3",
        "agent_version": "v0.7.2",
        "vm_res": {"cpu": 2, "cpu_max": 2, "memory": 2000, "disks": [], "pmems": []},
        "app_snapshot_container_id": f"{snapshot_id}_0",
    }
    config = {"machine_config": {"vcpu_count": 2, "mem_size_mib": 2000}}
    state = {"id": "test", "snapshots": [], "snapshot_data": {}, "metadata": {}}
    _write_json(meta_dir / "catalog.json", catalog)
    _write_json(meta_dir / "metadata.json", metadata)
    _write_json(meta_dir / "snapshot" / "config.json", config)
    _write_json(meta_dir / "snapshot" / "state.json", state)


def build_case(bundle_dir, source_id, kind, artifact_id=None, artifact_bytes=None,
               artifact_marker=b"", component_versions=None):
    case_dir = Path(bundle_dir) / "cases" / source_id
    case_dir.mkdir(parents=True, exist_ok=True)
    rootfs = (b"ROOTFS" + b"\x00" * (4096 - 6))
    memory = (b"MEMORY" + b"\x00" * (4096 - 6))
    (case_dir / "rootfs.raw").write_bytes(rootfs)
    (case_dir / "memory.raw").write_bytes(memory)
    _metadata_files(case_dir / "metadata", kind, source_id)
    rootfs_sha = sha256_bytes(rootfs)
    fsck = {
        "status": "clean",
        "before": {"rc": 0, "summary": "clean"},
        "after": None,
        "repaired": False,
        "sha256_before": rootfs_sha,
        "sha256_after": rootfs_sha,
        "tool": "e2fsck",
        "log": "clean",
    }
    _write_json(case_dir / "fsck.json", fsck)
    cv = dict(component_versions or COMPONENT_VERSIONS)
    source = {
        "schema_version": 1,
        "source_id": source_id,
        "source_kind": kind,
        "target_kind": "template" if kind == "template" else "snapshot",
        "source_table": "t_cube_template_definition" if kind == "template" else "t_cube_snapshot",
        "instance_type": "cubebox",
        "display_name": "e2e-alias" if kind == "template" else "e2e-snap-s1",
        "alias": "e2e-alias" if kind == "template" else "",
        "version": "v2",
        "status": "READY",
        "spec_dir": "2C2000M",
        "mode": "full",
        "rootfs_capture": "",
        "rootfs_size_bytes": len(rootfs),
        "memory_size_bytes": len(memory),
        "rootfs_artifact_id": artifact_id or "",
        "component_versions": cv,
        "envd_init_hash": "",
        "request_json": {
            "annotations": ({"cube.master.rootfs.artifact.id": artifact_id}
                            if artifact_id else {}),
            "instance_type": "cubebox",
            "backend": "s3",
        },
        "export_uuids": {},
        "fsck": {"rootfs": "clean"},
    }
    if artifact_id:
        data = artifact_bytes if artifact_bytes is not None else (
            artifact_marker or b"EXT4" + artifact_id.encode()).ljust(2 * 1024 * 1024, b"\x00")
        (case_dir / "artifact.ext4").write_bytes(data)
        art_sha = sha256_bytes(data)
        source["artifact"] = {
            "artifact_id": artifact_id,
            "sha256": art_sha,
            "size_bytes": len(data),
            "template_spec_fingerprint": f"fp-{artifact_id}",
            "source_image_ref": "registry/img:latest",
            "source_image_digest": "registry/img@" + "sha256:" + "a" * 64,
            "writable_layer_size": "1G",
            "image_config_json": "{}",
            "generated_request_json": json.dumps({
                "annotations": {
                    "cube.master.rootfs.artifact.url": "http://old/x?token=oldtok",
                    "cube.master.rootfs.artifact.token": "oldtok",
                    "cube.master.rootfs.artifact.direct_url": "http://old/direct",
                    "other": "keep",
                },
                "containers": [{"image": {"annotations": {
                    "cube.master.rootfs.artifact.url": "http://old/y"}}}],
            }),
            "download_token": "old-source-token-xyz",
        }
        _write_json(case_dir / "artifact-manifest.json", {
            "source_id": source_id, "source_kind": kind, "artifact_id": artifact_id,
            "file": "artifact.ext4", "sha256": art_sha, "size_bytes": len(data),
            "verified": True,
        })
    _write_json(case_dir / "source.json", source)
    files = {}
    for root, _dirs, names in os.walk(case_dir):
        for name in names:
            p = Path(root) / name
            rel = p.relative_to(case_dir).as_posix()
            data = p.read_bytes()
            files[rel] = {"sha256": sha256_bytes(data), "size": len(data)}
    entry = {
        "source_id": source_id, "source_kind": kind,
        "target_kind": "template" if kind == "template" else "snapshot",
        "status": "ready", "path": f"cases/{source_id}",
        "files": files, "fsck": {"rootfs": "clean"}, "error": "",
    }
    return entry


def build_bundle(root, *, template_artifact=True, snapshot_artifact=False,
                 share_artifact=False, component_versions=None):
    bundle = Path(root) / "bundle"
    bundle.mkdir(parents=True, exist_ok=True)
    cases = []
    tpl_id = "tpl-000000000000000000000001"
    snap_id = "snap-000000000000000000000002"
    aid_tpl = "rfs-0000000000000000000000-aaaaaaaa"
    aid_snap = aid_tpl if share_artifact else "rfs-0000000000000000000000-bbbbbbbb"
    cases.append(build_case(
        bundle, tpl_id, "template",
        artifact_id=aid_tpl if template_artifact else None,
        artifact_marker=b"TPLART" if template_artifact else b"",
        component_versions=component_versions))
    cases.append(build_case(
        bundle, snap_id, "runtime_snapshot",
        artifact_id=aid_snap if snapshot_artifact else None,
        artifact_marker=(b"TPLART" if share_artifact else b"SNAPART") if snapshot_artifact else b"",
        component_versions=component_versions))
    bj = {
        "schema_version": 1, "tool_version": "0.1.0",
        "created_at": "2026-12-29T00:00:00Z",
        "source": {"cluster": "v0.7.2", "backend": "s3",
                   "node_id": "old-node", "exported_by": "tester"},
        "cases": cases,
    }
    _write_json(bundle / "bundle.json", bj)
    return bundle


def base_ops_cfg(tmp, **ops_overrides):
    root = Path(tmp)
    comp_root = root / "component_versions"
    for comp in COMPONENTS:
        ver = COMPONENT_VERSIONS[comp]
        (comp_root / comp / ver).mkdir(parents=True, exist_ok=True)
    offline = root / "offline"
    offline.mkdir(exist_ok=True)
    shared = root / "shared"
    local = root / "local"
    (shared / "snapshots").mkdir(parents=True, exist_ok=True)
    (local / "snapshots").mkdir(parents=True, exist_ok=True)
    ops = {
        "offline_source_root": str(offline),
        "component_versions_root": str(comp_root),
        "shared_root": str(shared),
        "local_root": str(local),
        "artifact_store": "local",
        "artifact_dir": str(root / "artifacts_target"),
        "master_url": None,
    }
    ops.update(ops_overrides)
    cfg = T.load_ops_config(None, {}, env={})
    cfg["ops"].update(ops)
    return cfg


def write_target_package(shared_root, local_root, source_id, target_id, kind,
                         component_versions=None):
    """Create the expected target package dirs for a template/snapshot."""
    cases = []
    layout_kind = "template" if kind == "template" else "runtime_snapshot"
    if kind == "template":
        homes = [(Path(shared_root) / "snapshots" / target_id, "shared")]
    else:
        homes = [(Path(local_root) / "snapshots" / target_id, "local"),
                 (Path(shared_root) / "snapshots" / target_id, "shared")]
    for home, layout in homes:
        meta = home / "metadata"
        meta.mkdir(parents=True, exist_ok=True)
        catalog = {
            "snapshot_id": target_id, "instance_type": "cubebox",
            "spec_dir": "2C2000M",
            "rootfs_vol": f"tpl-{target_id}-rootfs", "rootfs_kind": "volume",
            "memory_vol": f"tpl-{target_id}-memory", "memory_kind": "volume",
            "kind": layout_kind, "backend": "cubestor",
            "component_versions": dict(component_versions or COMPONENT_VERSIONS),
            "cubestor_metadata_version": 0 if kind == "template" else 1,
        }
        _write_json(meta / "catalog.json", catalog)
        _write_json(meta / "metadata.json", {"kernel_version": "x", "image_version": "y",
                                             "ch_version": "1.0.3", "vm_res": {}})
        _write_json(meta / "snapshot" / "config.json", {"a": 1})
        _write_json(meta / "snapshot" / "state.json", {"id": "x"})
        link = home / "2C2000M"
        if not link.exists() and not link.is_symlink():
            os.symlink("metadata", link)
        if layout == "shared" and kind != "template":
            (home / ".metadata-published").write_text(target_id)
    return cases


def request_json_ok(target_id, artifact_id=None):
    ann = {
        "cube.master.storage.backend": "cubestor",
        "cube.master.appsnapshot.template.id": target_id,
    }
    for comp in COMPONENTS:
        ann[f"cube.master.components.{comp}.version"] = COMPONENT_VERSIONS[comp]
    if artifact_id:
        ann["cube.master.rootfs.artifact.id"] = artifact_id
        ann["cube.master.rootfs.image.volume"] = f"img-{artifact_id}"
    return json.dumps({"annotations": ann, "instance_type": "cubebox", "backend": "cubestor"})


def insert_verified_rows(db, source_id, target_id, kind, artifact_req=None,
                         node="192.168.18.7"):
    """Insert a correct set of target rows for verify positive tests."""
    aid = artifact_req["artifact_id"] if artifact_req else ""
    rj = request_json_ok(target_id, aid or None)
    db.execute(
        "INSERT INTO t_cube_template_replica (template_id, node_id, node_ip, status, phase, "
        "artifact_id, spec, guest_image_version, agent_version, kernel_version, shim_version, "
        "compat_status) VALUES (" +
        ", ".join(db.literal(v) for v in (
            target_id, node, node, "READY", "READY", aid, "cpu=2000m,mem=2000Mi",
            COMPONENT_VERSIONS["cube-image"], COMPONENT_VERSIONS["cube-agent"],
            COMPONENT_VERSIONS["cube-kernel-scf"], COMPONENT_VERSIONS["cube-shim"], "OK")) + ")")
    if kind == "template":
        db.execute(
            "INSERT INTO t_cube_template_definition (template_id, status, storage_backend, "
            "kind, display_name, alias_key, rootfs_artifact_id, request_json, origin_node_id, "
            "origin_host_facts_json) VALUES (" +
            ", ".join(db.literal(v) for v in (
                target_id, "READY", "cubestor", "template", "e2e-alias", "e2e-alias",
                aid, rj, node, '{"cpuid_hash":"sha256:x"}')) + ")")
    else:
        db.execute(
            "INSERT INTO t_cube_snapshot (snapshot_id, display_name, status, backend, "
            "remote_status, mode, expires_at, rootfs_artifact_id, request_json, origin_node_id) "
            "VALUES (" +
            ", ".join(db.literal(v) for v in (
                target_id, "e2e-snap-s1", "READY", "cubestor", "ready", "full",
                None, aid, rj, node)) + ")")
    if aid:
        sha = artifact_req["sha256"]
        size = artifact_req["size_bytes"]
        grj = json.dumps({"annotations": {
            "cube.master.rootfs.image.volume": f"img-{aid}"}, "instance_type": "cubebox"})
        db.execute(
            "INSERT INTO t_cube_rootfs_artifact (artifact_id, template_spec_fingerprint, "
            "ext4_sha256, ext4_size_bytes, download_token, storage_backend, object_key, "
            "artifact_url, status, deleted_at, gc_deadline, generated_request_json) VALUES (" +
            ", ".join(db.literal(v) for v in (
                aid, f"fp-{aid}", sha, size, "new-target-token-abc", "fs",
                f"{aid}.ext4", f"blobstore:fs:{aid}.ext4", "READY", None, 0, grj)) + ")")
        db.execute(
            "INSERT INTO t_cube_artifact_node_placement (artifact_id, node_id, node_ip, "
            "created_at, deferred_at, instance_type) VALUES (" +
            ", ".join(db.literal(v) for v in (aid, "cubestor:shared", "", 1, 0, "cubebox")) + ")")
    return {"request_json": rj, "aid": aid}
