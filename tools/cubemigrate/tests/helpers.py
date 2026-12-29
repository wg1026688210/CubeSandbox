"""Shared fixtures/helpers for cubemigrate tests."""
import base64
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import uuid
from pathlib import Path

TOOL_DIR = Path(__file__).resolve().parents[1]
STUB_DIR = Path(__file__).resolve().parent / "stubs"
for p in (str(TOOL_DIR),):
    if p not in sys.path:
        sys.path.insert(0, p)

from assemble import crc32c_raw, validate_manifest  # noqa: E402
from common import sha256_file  # noqa: E402
from config import load_config  # noqa: E402

CHUNK_1M = 1024 * 1024
CHUNK_4K = 4096


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _bitmap(nums, nbytes):
    bm = bytearray(nbytes)
    for n in nums:
        bm[n // 8] |= 1 << (n % 8)
    return bytes(bm)


def build_ref_manifest(chunks, chunk_size, *, version=2, prefix="rcow-test",
                       export_uuid="11111111-1111-1111-1111-111111111111",
                       srcs=None, src_indices=None, uuid_seed="x"):
    """chunks: list of bytes|None; bytes shorter than chunk_size => partial."""
    n = len(chunks)
    size_bytes = n * chunk_size
    nbytes = (n + 7) // 8
    present_idx = [i for i, c in enumerate(chunks) if c is not None]
    full_idx = [i for i in present_idx if len(chunks[i]) == chunk_size]
    partial_idx = [i for i in present_idx if len(chunks[i]) < chunk_size]
    refs = b""
    partials = b""
    objects = {}
    src_prefixes = [prefix] + [s["prefix"] for s in (srcs or [])]
    for ordn, i in enumerate(present_idx):
        u = uuid.uuid5(uuid.NAMESPACE_URL, f"{uuid_seed}-{export_uuid}-{i}")
        refs += u.bytes
        content = chunks[i]
        if i in partial_idx:
            if len(content) == 0:
                raise ValueError("partial chunk needs >=1 byte")
            partials += struct.pack("<I", len(content))
        sidx = 0
        if src_indices is not None:
            sidx = src_indices[ordn]
        key = f"{src_prefixes[sidx]}/data/{u}"
        objects[key] = content
    m = {
        "version": version,
        "layout": "ref",
        "export_uuid": export_uuid,
        "source": {"prefix": prefix, "bucket": "cube-s3lvol"},
        "size_bytes": size_bytes,
        "chunk_size": chunk_size,
        "block_size": 4096,
        "num_chunks": n,
        "present_chunks": len(present_idx),
        "present": _b64(_bitmap(present_idx, nbytes)),
        "full": _b64(_bitmap(full_idx, nbytes)),
        "refs": _b64(refs),
        "partials": _b64(partials),
    }
    src_idx_raw = None
    if srcs:
        src_idx_raw = bytes(src_indices or [0] * len(present_idx))
        m["srcs"] = srcs
        m["src_idx"] = _b64(src_idx_raw)
    crc = crc32c_raw(bytes(_bitmap(present_idx, nbytes)), 0)
    crc = crc32c_raw(bytes(_bitmap(full_idx, nbytes)), crc)
    for i in present_idx:
        crc = crc32c_raw(uuid.uuid5(uuid.NAMESPACE_URL, f"{uuid_seed}-{export_uuid}-{i}").bytes, crc)
    for i in partial_idx:
        crc = crc32c_raw(struct.pack("<I", len(chunks[i])), crc)
    if version >= 3 and src_idx_raw is not None:
        crc = crc32c_raw(src_idx_raw, crc)
    m["crc32c"] = crc
    return m, objects


def build_dense_manifest(chunks, chunk_size, *, prefix="rcow-test",
                         export_uuid="22222222-2222-2222-2222-222222222222"):
    n = len(chunks)
    nbytes = (n + 7) // 8
    present_idx = [i for i, c in enumerate(chunks) if c is not None]
    objects = {}
    for i in present_idx:
        if len(chunks[i]) != chunk_size:
            raise ValueError("dense chunks must be full chunk_size")
        objects[f"{prefix}/exports/{export_uuid}/{i:016x}"] = chunks[i]
    present = _bitmap(present_idx, nbytes)
    crc = crc32c_raw(present, 0)
    return {
        "version": 2,
        "layout": "dense",
        "export_uuid": export_uuid,
        "source": {"prefix": prefix, "bucket": "cube-s3lvol"},
        "size_bytes": n * chunk_size,
        "chunk_size": chunk_size,
        "block_size": 4096,
        "num_chunks": n,
        "present_chunks": len(present_idx),
        "present": _b64(present),
        "crc32c": crc,
    }, objects


def raw_expected(chunks, chunk_size):
    return b"".join(c + b"\x00" * (chunk_size - len(c)) if c is not None else b"\x00" * chunk_size
                    for c in chunks)


def manifest_from_raw(raw: bytes, chunk_size, *, prefix="rcow-test",
                      export_uuid="33333333-3333-3333-3333-333333333333",
                      version=2, uuid_seed="raw"):
    assert len(raw) % chunk_size == 0, "raw size must align to chunk_size"
    chunks = []
    for i in range(0, len(raw), chunk_size):
        piece = raw[i:i + chunk_size]
        chunks.append(None if piece == b"\x00" * chunk_size else piece)
    return build_ref_manifest(chunks, chunk_size, version=version, prefix=prefix,
                              export_uuid=export_uuid, uuid_seed=uuid_seed)


def mke2fs_bin():
    for cand in ("/usr/sbin/mke2fs", "/sbin/mke2fs", shutil.which("mke2fs")):
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    raise RuntimeError("mke2fs not found")


def make_ext4_image(src_dir, img_path, size="8M"):
    Path(img_path).unlink(missing_ok=True)
    proc = subprocess.run(
        [mke2fs_bin(), "-t", "ext4", "-d", str(src_dir), "-q", str(img_path), size],
        capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"mke2fs failed: {proc.stderr}")
    return Path(img_path).read_bytes()


def write_metadata_source(root, *, catalog_kind="template", snapshot_id="tpl-x",
                          extra=None):
    root = Path(root)
    (root / "snapshot").mkdir(parents=True, exist_ok=True)
    component_versions = {
        "cube-agent": "v0.7.2", "cube-image": "guest-image-260820-1",
        "cube-kernel-scf": "sha256-25cd3633ca91", "cube-shim": "v0.7.2",
    }
    catalog = {
        "snapshot_id": snapshot_id,
        "instance_type": "cubebox",
        "spec_dir": "2C2000M",
        "rootfs_vol": f"tpl-{snapshot_id}-rootfs",
        "rootfs_kind": "snapshot",
        "memory_vol": f"tpl-{snapshot_id}-memory-snap",
        "kind": catalog_kind,
        "backend": "s3",
        "rootfs_size_bytes": 0,  # filled by caller/tests as needed; not used if 0
        "component_versions": component_versions,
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
    (root / "catalog.json").write_text(json.dumps(catalog, indent=2))
    (root / "metadata.json").write_text(json.dumps(metadata, indent=2))
    (root / "snapshot" / "config.json").write_text(json.dumps(config, indent=2))
    (root / "snapshot" / "state.json").write_text(json.dumps(state, indent=2))
    return catalog


def make_config(overrides=None):
    return load_config(None, overrides or {}, env={})


def nested_config(overrides):
    out = {}
    for key, val in (overrides or {}).items():
        cur = out
        parts = key.split(".")
        for part in parts[:-1]:
            cur = cur.setdefault(part, {})
        cur[parts[-1]] = val
    return out


def write_json(path, obj):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(obj, indent=2) + "\n")


def write_object_store(objects_dir, objects):
    root = Path(objects_dir)
    root.mkdir(parents=True, exist_ok=True)
    for key, data in objects.items():
        p = root / key
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)


class FixtureBuilder:
    """Builds a self-contained fixture tree: objects, manifests, metadata images,
    artifact file, and DB inventory rows."""

    def __init__(self, tmp):
        self.tmp = Path(tmp)
        self.objects_dir = self.tmp / "objects"
        self.manifests_dir = self.tmp / "manifests"
        self.artifacts_dir = self.tmp / "artifacts"
        self.metadata_root = self.tmp / "metadata_src"
        self.objects_dir.mkdir(parents=True, exist_ok=True)
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)
        self.inv = {"templates": [], "snapshots": [], "pause_snapshots": [],
                    "replicas": [], "artifacts": [], "placements": []}
        self.expected = {}
        self.counter = 0

    def add_artifact(self, artifact_id, data=None):
        data = data if data is not None else (b"ARTIFACT-DATA-" + artifact_id.encode()).ljust(8192, b"\x00")
        p = self.artifacts_dir / f"{artifact_id}.ext4"
        p.write_bytes(data)
        row = {
            "id": 1, "artifact_id": artifact_id,
            "template_spec_fingerprint": "fp-" + artifact_id,
            "source_image_ref": "registry/img:latest",
            "source_image_digest": "registry/img@sha256:" + "a" * 64,
            "ext4_path": f"/old/{artifact_id}.ext4",
            "ext4_sha256": hashlib.sha256(data).hexdigest(),
            "ext4_size_bytes": len(data),
            "image_config_json": "{}", "generated_request_json": "{}",
            "writable_layer_size": "1G",
            "download_token": "tok-secret-123",
            "artifact_url": f"http://old.example/cube/template/artifact/download?artifact_id={artifact_id}&token=tok-secret-123&X-Amz-Signature=sigsecret",
            "storage_backend": "s3", "object_key": f"{artifact_id}.ext4",
            "status": "READY", "last_error": "",
        }
        self.inv["artifacts"].append(row)
        return row

    def request_json(self, source_id, artifact_id, display_name=""):
        ann = {
            "com.exposed_ports": "49983",
            "cube.master.appsnapshot.template.id": source_id,
            "cube.master.rootfs.artifact.id": artifact_id,
            "cube.master.rootfs.artifact.sha256": "deadbeef",
            "cube.master.rootfs.artifact.size_bytes": "8192",
            "cube.master.rootfs.artifact.token": "tok-secret-123",
            "cube.master.rootfs.artifact.url": f"http://old.example/cube/template/artifact/download?artifact_id={artifact_id}&token=tok-secret-123",
            "cube.master.rootfs.artifact.direct_url": "http://old.example/direct?token=tok-secret-123",
            "cube.master.storage.backend": "s3",
            "cube.master.components.cube-agent.version": "v0.7.2",
        }
        containers = [{
            "name": "cubebox-name-0",
            "image": {
                "image": artifact_id,
                "annotations": {
                    "cube.master.rootfs.artifact.url": "http://old.example/x?token=tok-secret-123",
                    "cube.master.rootfs.artifact.token": "tok-secret-123",
                },
                "storage_media": "ext4",
            },
        }]
        return json.dumps({
            "requestID": "", "containers": containers, "annotations": ann,
            "instance_type": "cubebox", "network_type": "tap", "backend": "s3",
        })

    def add_case(self, kind="template", source_id=None, display_name="e2e-alias",
                 artifact=True, rootfs_bytes=None, memory_bytes=None,
                 catalog_kind=None, meta_mutator=None, meta_extra=None,
                 manifest_version=2, corrupt_manifest=None, omit_object=None,
                 metadata_dir_mode=False, export_uuids=True, rootfs_fixture_dir=None,
                 no_artifact_row=False, db_rootfs_size=None,
                 display_name_db_override=None, **row_extra):
        self.counter += 1
        if source_id is None:
            source_id = ("tpl-" if kind == "template" else "snap-") + f"{self.counter:024x}"
        prefix = "tpl-" if kind == "template" else "snap-"
        assert source_id.startswith(prefix)
        artifact_id = ""
        art_row = None
        if artifact:
            artifact_id = "rfs-test000000000000000000-" + f"{self.counter:08x}"
            art_row = self.add_artifact(artifact_id)
        # volume chunks
        if rootfs_bytes is None:
            root_src = self.tmp / f"rootfs_src_{self.counter}"
            (root_src / "disk").mkdir(parents=True, exist_ok=True)
            (root_src / "disk" / "hello.txt").write_text("hello " * 100)
            rootfs_bytes = make_ext4_image(root_src, self.tmp / f"rootfs_{self.counter}.img")
        elif rootfs_fixture_dir is not None:
            rootfs_bytes = make_ext4_image(rootfs_fixture_dir, self.tmp / f"rootfs_{self.counter}.img")
        if memory_bytes is None:
            memory_bytes = (b"MEM" + b"\x00" * (CHUNK_4K - 3)) + b"\x00" * (CHUNK_4K * 2)
        meta_src = self.metadata_root / str(self.counter)
        if metadata_dir_mode:
            meta_src = self.tmp / "metadata_dir_src" / source_id
        write_metadata_source(meta_src, catalog_kind=catalog_kind or (
            "template" if kind == "template" else "runtime_snapshot"),
            snapshot_id=source_id, extra=meta_extra)
        if meta_mutator is not None:
            meta_mutator(meta_src)
        meta_raw = make_ext4_image(meta_src, self.tmp / f"meta_{self.counter}.img")

        uuids = {}
        volumes = {}
        for label, raw, chunk_size in (
            ("rootfs", rootfs_bytes, CHUNK_1M),
            ("memory", memory_bytes, CHUNK_4K),
            ("metadata", meta_raw, CHUNK_1M),
        ):
            export_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"{source_id}-{label}"))
            uuids[label] = export_uuid
            m, objs = manifest_from_raw(
                raw, chunk_size, export_uuid=export_uuid,
                uuid_seed=f"{source_id}-{label}", version=manifest_version)
            m["source"]["prefix"] = f"rcow-{self.counter}"
            # rebuild keys with per-case prefix
            m, objs = manifest_from_raw(
                raw, chunk_size, export_uuid=export_uuid, prefix=f"rcow-{self.counter}",
                uuid_seed=f"{source_id}-{label}", version=manifest_version)
            if corrupt_manifest == label:
                m["crc32c"] = (m["crc32c"] + 1) % (1 << 32)
            if omit_object == label and objs:
                key = sorted(objs)[0]
                objs.pop(key)
            volumes[label] = (m, objs)
            manifest_label = {"rootfs": "rootfs", "memory": "memory", "metadata": "meta"}[label]
            write_json(self.manifests_dir / source_id / f"{manifest_label}.json", m)
            write_json(self.objects_dir / "exports" / f"{export_uuid}.json", m)
            write_object_store(self.objects_dir, objs)

        # template rows have no DB export_uuids (0.7.2); snapshots do
        row = {
            "template_id" if kind == "template" else "snapshot_id": source_id,
            "instance_type": "cubebox", "version": "v2", "status": "READY",
            "kind": "template" if kind == "template" else "runtime_snapshot",
            "display_name": display_name_db_override if display_name_db_override is not None else display_name,
            "storage_backend": "s3" if kind == "template" else None,
            "backend": None if kind == "template" else "s3",
            "rootfs_size_bytes_at_snapshot": db_rootfs_size if db_rootfs_size is not None else len(rootfs_bytes),
            "rootfs_artifact_id": artifact_id,
            "origin_sandbox_id": "sbx-origin" if kind == "runtime_snapshot" else "",
            "origin_node_id": "", "origin_host_facts_json": "",
            "request_json": self.request_json(source_id, artifact_id or "none"),
            "created_at": "2026-12-29 10:57:21", "updated_at": "2026-12-29 10:57:21",
            "deleted_at": None, "alias_key": display_name,
        }
        if kind == "runtime_snapshot":
            row["remote_status"] = "ready"
            row["origin_node_ip"] = "192.168.18.7"
            row["export_uuids"] = json.dumps(uuids) if export_uuids else ""
        if kind == "runtime_snapshot":
            row.pop("storage_backend", None)
        else:
            row["storage_backend"] = "s3"
            row.pop("backend", None)
        row.update(row_extra)
        if kind == "template":
            self.inv["templates"].append(row)
        else:
            self.inv["snapshots"].append(row)
        self.inv["replicas"].append({
            "template_id": source_id, "node_id": "192.168.18.7", "node_ip": "192.168.18.7",
            "status": "READY", "phase": "READY", "spec": "cpu=2000m,mem=2000Mi",
            "artifact_id": artifact_id, "guest_image_version": "guest-image-260820-1",
            "agent_version": "v0.7.2", "kernel_version": "sha256-25cd3633ca91",
            "shim_version": "v0.7.2", "compat_status": "OK", "compat_policy": "STRICT",
        })
        self.expected[source_id] = {
            "kind": kind, "uuids": uuids, "artifact_id": artifact_id,
            "rootfs_sha": hashlib.sha256(rootfs_bytes).hexdigest(),
            "memory_sha": hashlib.sha256(memory_bytes).hexdigest(),
            "rootfs_size": len(rootfs_bytes), "memory_size": len(memory_bytes),
            "rootfs_bytes": rootfs_bytes, "memory_bytes": memory_bytes,
            "meta_raw_bytes": meta_raw, "meta_dir": meta_src,
            "objects": {lbl: vols[1] for lbl, vols in volumes.items()},
            "metadata_dir_mode": metadata_dir_mode,
        }
        return source_id

    def build(self):
        inv_path = self.tmp / "inventory.json"
        write_json(inv_path, self.inv)
        return inv_path

    def cfg_overrides(self):
        return {
            "objects_dir": str(self.objects_dir),
            "manifests_dir": str(self.manifests_dir),
            "artifact.dir": str(self.artifacts_dir),
            "artifact.source": "file",
            "node_id": "test-node",
            "cluster": "v0.7.2",
            "exported_by": "tester",
        }
