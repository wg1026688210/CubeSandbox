import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import helpers as H  # noqa: F401
from assemble import chunk_object_key, validate_manifest
from bundle import export_bundle
from common import sha256_file
from inventory import annotate_inventory, load_inventory
from source_builder import build_source_json
from validate import validate_bundle

_spec = importlib.util.spec_from_file_location("fsck_gate_stub", Path(H.STUB_DIR) / "fsck_gate.py")
stub_fsck = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(stub_fsck)

EXPORTS = Path("/home/wgcn007/migration-e2e/exports")
MIRROR_BUCKET = EXPORTS / "_s3-mirror" / "cube-s3lvol"
HAVE_SAMPLES = (EXPORTS / "T1" / "db-rows.json").is_file() and MIRROR_BUCKET.is_dir()


def _copy_sparse(src, dst):
    dst.parent.mkdir(parents=True, exist_ok=True)
    try:
        subprocess.run(["cp", "--sparse=always", str(src), str(dst)], check=True)
    except Exception:
        shutil.copyfile(src, dst)


def _copy_metadata(src, dst):
    shutil.copytree(src, dst, symlinks=True)


@unittest.skipUnless(HAVE_SAMPLES, "real export samples not present")
class TestRealSamples(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.tmp = Path(self.td.name)

    def tearDown(self):
        self.td.cleanup()

    def test_all_real_manifests_validate(self):
        count = 0
        layouts = set()
        versions = set()
        for case in ("T1", "T2", "S1", "S2", "S3", "S4", "S5"):
            mdir = EXPORTS / case / "manifests"
            for name in ("rootfs.json", "memory.json", "meta.json"):
                p = mdir / name
                if not p.is_file():
                    continue
                dst = self.tmp / case / name
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(p, dst)
                m = json.loads(dst.read_text())
                v = validate_manifest(m)
                count += 1
                layouts.add(v["layout"])
                versions.add(v["version"])
        self.assertGreaterEqual(count, 21)
        self.assertEqual(layouts, {"ref"})
        self.assertEqual(versions, {2})

    def _copy_case_small(self, case, name=None):
        dst = self.tmp / (name or case)
        dst.mkdir(parents=True, exist_ok=True)
        shutil.copy2(EXPORTS / case / "db-rows.json", dst / "db-rows.json")
        shutil.copy2(EXPORTS / case / "source.json", dst / "source.json")
        shutil.copy2(EXPORTS / case / "artifact-manifest.json", dst / "artifact-manifest.json")
        shutil.copytree(EXPORTS / case / "manifests", dst / "manifests")
        _copy_metadata(EXPORTS / case / "metadata", dst / "metadata")
        return dst

    def _copy_objects_for_manifests(self, manifests_dir, mirror_out):
        copied = set()
        for name in ("rootfs.json", "memory.json", "meta.json"):
            m = json.loads((manifests_dir / name).read_text())
            v = validate_manifest(m)
            ordn = 0
            for i in range(v["num_chunks"]):
                if (v["present"][i // 8] >> (i % 8)) & 1:
                    key, _need = chunk_object_key(v, i, ordn)
                    ordn += 1
                    if key in copied:
                        continue
                    src = MIRROR_BUCKET / key
                    if not src.is_file():
                        raise RuntimeError(f"mirror missing real sample object {key}")
                    out = mirror_out / "cube-s3lvol" / key
                    out.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src, out)
                    copied.add(key)
        return len(copied)

    def test_real_t1_template_export_end_to_end(self):
        case = "T1"
        base = self._copy_case_small(case)
        inv_raw = json.loads((base / "db-rows.json").read_text())
        tpl_row = inv_raw["templates"][0]
        sid = tpl_row["template_id"]
        self.assertEqual(sid, "tpl-4eff3c9469e74c329f121399")
        token = ""
        for a in inv_raw.get("artifacts", []):
            if a.get("download_token"):
                token = str(a["download_token"])
        # copied inventory (from real db-rows.json, read-only copy in temp)
        inv_path = base / "inventory.json"
        inv_path.write_text(json.dumps(inv_raw))
        # copy only T1 referenced objects from mirror
        mirror = self.tmp / "mirror"
        n_objs = self._copy_objects_for_manifests(base / "manifests", mirror)
        self.assertGreater(n_objs, 100)
        # sparse copy 1GiB artifact
        art_id = tpl_row["rootfs_artifact_id"]
        art_src = EXPORTS / case / "artifact" / f"{art_id}.ext4"
        art_dir = self.tmp / "artifacts"
        _copy_sparse(art_src, art_dir / f"{art_id}.ext4")

        cfg = H.make_config({
            "objects_dir": str(mirror),
            "s3.bucket": "cube-s3lvol",
            "manifests_dir": str(base / "manifests"),
            "artifact.source": "file",
            "artifact.dir": str(art_dir),
            "node_id": "real-test-node",
            "exported_by": "tester",
        })
        out = self.tmp / "bundle"
        rep = export_bundle(inv_path, out, cfg, deps={"fsck_module": stub_fsck})
        self.assertEqual(rep["cases"][0]["status"], "ready", rep["cases"])
        src = json.loads((out / "cases" / sid / "source.json").read_text())
        self.assertEqual(src["source_kind"], "template")
        self.assertEqual(src["target_kind"], "template")
        self.assertEqual(src["spec_dir"], "2C2000M")
        self.assertEqual(src["display_name"], "e2e-alias")
        self.assertEqual(src["rootfs_size_bytes"], 1073741824)
        self.assertEqual(src["memory_size_bytes"], 2147483648)
        self.assertEqual(src["rootfs_artifact_id"], art_id)
        self.assertEqual(src["artifact"]["sha256"],
                         "fd82a8f8725fe865042435aacb881fef724923837ef37147063948c97af01fda")
        self.assertEqual(src["component_versions"], {
            "cube-agent": "v0.7.2", "cube-image": "guest-image-260820-1",
            "cube-kernel-scf": "sha256-25cd3633ca91", "cube-shim": "v0.7.2"})
        self.assertEqual(src["fsck"]["rootfs"], "clean")
        self.assertEqual(src["request_json_artifact_annotations_cleared"].__len__(), 4)
        self.assertNotIn("cube.master.rootfs.artifact.url",
                         src["request_json"]["containers"][0]["image"]["annotations"])
        # metadata extracted from assembled real meta.raw matches sample metadata/
        for rel in ("catalog.json", "metadata.json", "snapshot/config.json", "snapshot/state.json"):
            self.assertEqual((out / "cases" / sid / "metadata" / rel).read_bytes(),
                             (base / "metadata" / rel).read_bytes(), rel)
        # raw sha256 matches EO2 export-index
        index = json.loads((EXPORTS / "export-index.json").read_text())
        case_idx = [c for c in index["cases"] if c["case"] == case][0]
        self.assertEqual(sha256_file(out / "cases" / sid / "rootfs.raw"),
                         case_idx["raw_files"]["rootfs.raw"]["sha256"])
        self.assertEqual(sha256_file(out / "cases" / sid / "memory.raw"),
                         case_idx["raw_files"]["memory.raw"]["sha256"])
        log_text = (out / "cases" / sid / "export.log").read_text()
        self.assertIn(case_idx["raw_files"]["meta.raw"]["sha256"], log_text)
        # no credentials leaked
        import re
        sig_re = re.compile(r"X-Amz-Signature=[0-9a-f]{16,}")
        for name in ("source.json", "artifact-manifest.json", "export.log"):
            text = (out / "cases" / sid / name).read_text()
            if token:
                self.assertNotIn(token, text, f"old download token leaked in {name}")
            self.assertIsNone(sig_re.search(text), f"presigned signature leaked in {name}")
        self.assertIsNone(sig_re.search((out / "bundle.json").read_text()))
        if token:
            self.assertNotIn(token, (out / "bundle.json").read_text())
        res = validate_bundle(out, strict=True, fsck_module=stub_fsck)
        self.assertEqual(res.errors, [], res.errors)

    def test_real_t2_source_kind_from_table_and_s2_snapshot_source(self):
        base_t2 = self._copy_case_small("T2")
        inv2 = annotate_inventory(load_inventory(base_t2 / "db-rows.json"))
        self.assertEqual(inv2["templates"][0]["source_kind"], "template")
        self.assertEqual(inv2["templates"][0]["target_kind"], "template")
        t2_row = inv2["templates"][0]
        cat_t2 = json.loads((base_t2 / "metadata" / "catalog.json").read_text())
        self.assertEqual(cat_t2["kind"], "runtime_snapshot")
        reps = [r for r in inv2["replicas"] if r.get("template_id") == t2_row["template_id"]]
        art = inv2["artifacts"][0]
        src2 = build_source_json(
            row=t2_row, source_kind="template", source_table="t_cube_template_definition",
            replicas=reps, artifact_row=art, catalog=cat_t2, metadata_json={},
            export_uuids={}, fsck_summary={"rootfs": "clean", "before": "rc=0", "after": ""},
            rootfs_size_bytes=1073741824, memory_size_bytes=2147483648)
        self.assertEqual(src2["source_kind"], "template")
        self.assertEqual(src2["catalog_kind_ignored"], "runtime_snapshot")
        self.assertEqual(src2["display_name"], "")
        self.assertEqual(src2["alias"], "")
        self.assertEqual(src2["rootfs_artifact_id"], art["artifact_id"])
        if art.get("download_token"):
            self.assertNotIn(str(art["download_token"]), json.dumps(src2))

        base_s2 = self._copy_case_small("S2")
        inv_s2 = annotate_inventory(load_inventory(base_s2 / "db-rows.json"))
        s2_row = inv_s2["snapshots"][0]
        self.assertEqual(s2_row["source_kind"], "runtime_snapshot")
        cat_s2 = json.loads((base_s2 / "metadata" / "catalog.json").read_text())
        reps2 = [r for r in inv_s2["replicas"] if r.get("template_id") == s2_row["snapshot_id"]]
        eu = json.loads(s2_row["export_uuids"]) if isinstance(s2_row.get("export_uuids"), str) else s2_row.get("export_uuids")
        src_s2 = build_source_json(
            row=s2_row, source_kind="runtime_snapshot", source_table="t_cube_snapshot",
            replicas=reps2, artifact_row=inv_s2["artifacts"][0], catalog=cat_s2,
            metadata_json={}, export_uuids=eu,
            fsck_summary={"rootfs": "clean", "before": "rc=0", "after": ""},
            rootfs_size_bytes=1073741824, memory_size_bytes=2147483648)
        self.assertEqual(src_s2["source_kind"], "runtime_snapshot")
        self.assertEqual(src_s2["target_kind"], "snapshot")
        self.assertEqual(src_s2["display_name"], "e2e-snap-s2")
        self.assertEqual(src_s2["export_uuids"], eu)

    def test_real_bad_crc_and_missing_object_negative(self):
        case = "T1"
        base = self._copy_case_small(case)
        raw = json.loads((base / "db-rows.json").read_text())
        raw["templates"][0]["rootfs_artifact_id"] = ""  # isolate manifest failure
        sid = raw["templates"][0]["template_id"]
        # bad crc
        mp = base / "manifests" / "rootfs.json"
        m = json.loads(mp.read_text())
        m["crc32c"] = (m["crc32c"] + 1) % (1 << 32)
        mp.write_text(json.dumps(m))
        inv = self.tmp / "inv_badcrc.json"
        inv.write_text(json.dumps(raw))
        mirror = self.tmp / "mirror"
        mirror.mkdir()
        cfg = H.make_config({
            "objects_dir": str(mirror), "s3.bucket": "cube-s3lvol",
            "manifests_dir": str(base / "manifests"),
            "artifact.source": "none",
        })
        rep = export_bundle(inv, self.tmp / "bundle_badcrc", cfg, deps={"fsck_module": stub_fsck})
        self.assertEqual(rep["cases"][0]["status"], "failed")
        self.assertIn("crc mismatch", rep["cases"][0]["error"])
        self.assertFalse((self.tmp / "bundle_badcrc" / "cases" / sid).exists())

        # missing object (use pristine manifests copy)
        base2 = self._copy_case_small(case, "T1-missing")
        raw2 = json.loads((base2 / "db-rows.json").read_text())
        raw2["templates"][0]["rootfs_artifact_id"] = ""
        inv2 = self.tmp / "inv_missingobj.json"
        inv2.write_text(json.dumps(raw2))
        mirror2 = self.tmp / "mirror2"
        self._copy_objects_for_manifests(base2 / "manifests", mirror2)
        # remove one referenced rootfs object from copied mirror
        mr = json.loads((base2 / "manifests" / "rootfs.json").read_text())
        v = validate_manifest(mr)
        key, _ = chunk_object_key(v, 0, 0)
        victim = mirror2 / "cube-s3lvol" / key
        if not victim.exists():
            for i in range(v["num_chunks"]):
                if (v["present"][i // 8] >> (i % 8)) & 1:
                    key, _ = chunk_object_key(v, i, 0)
                    victim = mirror2 / "cube-s3lvol" / key
                    if victim.exists():
                        break
        victim.unlink()
        cfg2 = H.make_config({
            "objects_dir": str(mirror2), "s3.bucket": "cube-s3lvol",
            "manifests_dir": str(base2 / "manifests"),
            "artifact.source": "none",
        })
        rep2 = export_bundle(inv2, self.tmp / "bundle_missing", cfg2, deps={"fsck_module": stub_fsck})
        self.assertEqual(rep2["cases"][0]["status"], "failed")
        self.assertIn("missing chunk object", rep2["cases"][0]["error"])


if __name__ == "__main__":
    unittest.main()
