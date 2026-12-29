import hashlib
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import helpers as H  # noqa: F401
from bundle import export_bundle
from common import MigrateError, sha256_file
from validate import validate_bundle

_spec = importlib.util.spec_from_file_location("fsck_gate_stub", Path(H.STUB_DIR) / "fsck_gate.py")
stub_fsck = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(stub_fsck)


def _deps():
    return {"fsck_module": stub_fsck}


def _read(path):
    return json.loads(Path(path).read_text())


def _tree_hashes(root):
    out = {}
    for r, _d, names in os.walk(root):
        for n in names:
            p = Path(r) / n
            out[p.relative_to(root).as_posix()] = sha256_file(p)
    return out


def _update_file_entry(bundle_dir, sid, rel):
    bj = _read(Path(bundle_dir) / "bundle.json")
    entry = [c for c in bj["cases"] if c["source_id"] == sid][0]
    p = Path(bundle_dir) / "cases" / sid / rel
    entry["files"][rel] = {"sha256": sha256_file(p), "size": p.stat().st_size}
    (Path(bundle_dir) / "bundle.json").write_text(json.dumps(bj, indent=2) + "\n")


def _clone_bundle(src, dst):
    shutil.copytree(src, dst)
    return Path(dst)


class FakeFsck:
    def __init__(self, status="repaired", modify=True, bad_record=False, lossy=False):
        self.status = status
        self.modify = modify
        self.bad_record = bad_record
        self.lossy = lossy

    def _sha(self, p):
        return hashlib.sha256(Path(p).read_bytes()).hexdigest()

    def check_and_repair(self, raw_path, *, mode="auto", log_dir=None, max_log_bytes=1 << 20):
        before = self._sha(raw_path)
        if self.status == "repaired" and self.modify:
            data = bytearray(Path(raw_path).read_bytes())
            data[0] ^= 0xFF
            Path(raw_path).write_bytes(bytes(data))
        after = self._sha(raw_path)
        log_path = ""
        if log_dir:
            Path(log_dir).mkdir(parents=True, exist_ok=True)
            log_path = str(Path(log_dir) / "fsck.log")
            Path(log_path).write_text("fake fsck\n")
        rec = {
            "status": self.status,
            "before": {"rc": 4 if self.status != "clean" else 0, "summary": "fake before"},
            "after": {"rc": 0 if self.status == "repaired" else 4, "summary": "fake after"},
            "repaired": self.status == "repaired",
            "sha256_before": before,
            "sha256_after": after,
            "tool": "fake-e2fsck",
            "log": log_path,
            "lossy": bool(self.lossy and self.status == "repaired"),
            "lossy_reasons": (["unconnected directory moved to lost+found"]
                              if self.lossy and self.status == "repaired" else []),
        }
        if self.bad_record:
            rec["status"] = "repaired"
            rec["sha256_after"] = "not-a-sha"
        return rec

    def validate_fsck_record(self, record):
        if not isinstance(record, dict):
            return False, "not obj"
        if record.get("status") not in ("clean", "repaired", "quarantined", "failed"):
            return False, "bad status"
        for k in ("before", "sha256_before", "sha256_after"):
            if k not in record:
                return False, f"missing {k}"
        if self.bad_record:
            return False, "forced bad record"
        return True, "ok"


class TestExportReady(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.tmp = Path(self.td.name)

    def tearDown(self):
        self.td.cleanup()

    def _fixture(self):
        fb = H.FixtureBuilder(self.tmp / "src")
        tpl = fb.add_case("template", display_name="good-name",
                          catalog_kind="runtime_snapshot")
        snap = fb.add_case("runtime_snapshot", display_name="e2e-snap",
                           artifact=False)
        pause_id = "snap-pause00000000000000000001"
        fb.inv["pause_snapshots"].append({
            "snapshot_id": pause_id, "backend": "s3", "status": "READY",
            "sandbox_id": "sbx-1",
        })
        notready = fb.add_case("runtime_snapshot", display_name="later",
                               artifact=False, status="CREATING")
        return fb, tpl, snap, pause_id, notready

    def test_export_template_and_snapshot_ready(self):
        fb, tpl, snap, pause_id, notready = self._fixture()
        inv_path = fb.build()
        out = self.tmp / "bundle"
        before = {
            "objects": _tree_hashes(fb.objects_dir),
            "manifests": _tree_hashes(fb.manifests_dir),
            "artifacts": _tree_hashes(fb.artifacts_dir),
        }
        cfg = H.make_config(fb.cfg_overrides())
        rep = export_bundle(inv_path, out, cfg, deps=_deps())
        statuses = {c["source_id"]: c["status"] for c in rep["cases"]}
        self.assertEqual(statuses, {tpl: "ready", snap: "ready"})
        skipped_ids = {s["source_id"] for s in rep["skipped"]}
        self.assertIn(pause_id, skipped_ids)
        self.assertIn(notready, skipped_ids)

        # source tree stayed read-only
        self.assertEqual(_tree_hashes(fb.objects_dir), before["objects"])
        self.assertEqual(_tree_hashes(fb.manifests_dir), before["manifests"])
        self.assertEqual(_tree_hashes(fb.artifacts_dir), before["artifacts"])

        bj = _read(out / "bundle.json")
        self.assertEqual(bj["schema_version"], 1)
        self.assertEqual(len(bj["cases"]), 2)
        exp_t = fb.expected[tpl]
        tdir = out / "cases" / tpl
        src = _read(tdir / "source.json")
        self.assertEqual(src["source_kind"], "template")
        self.assertEqual(src["target_kind"], "template")
        self.assertEqual(src["catalog_kind_ignored"], "runtime_snapshot")
        self.assertEqual(src["display_name"], "good-name")
        self.assertEqual(src["alias"], "good-name")
        self.assertEqual(src["mode"], "full")
        self.assertEqual(src["rootfs_capture"], "")
        self.assertEqual(src["fsck"]["rootfs"], "clean")
        self.assertEqual(src["rootfs_size_bytes"], exp_t["rootfs_size"])
        self.assertEqual(src["memory_size_bytes"], exp_t["memory_size"])
        self.assertEqual(src["rootfs_artifact_id"], exp_t["artifact_id"])
        self.assertEqual(src["artifact"]["artifact_id"], exp_t["artifact_id"])
        self.assertEqual(set(src["component_versions"]),
                         {"cube-agent", "cube-image", "cube-kernel-scf", "cube-shim"})
        cleared = src["request_json_artifact_annotations_cleared"]
        self.assertEqual(len(cleared), 7)
        self.assertIn("annotations.cube.master.rootfs.artifact.url", cleared)
        self.assertIn("containers[0].image.annotations.cube.master.rootfs.artifact.token", cleared)
        self.assertNotIn("cube.master.rootfs.artifact.url",
                         src["request_json"]["annotations"])
        self.assertNotIn("cube.master.rootfs.artifact.token",
                         src["request_json"]["containers"][0]["image"]["annotations"])
        for rel in ("source.json", "artifact-manifest.json", "export.log",
                    "bundle.json"):
            text = (tdir / rel).read_text() if rel != "bundle.json" else (out / rel).read_text()
            self.assertNotIn("tok-secret-123", text)
            self.assertNotIn("sigsecret", text)
        self.assertEqual(sha256_file(tdir / "rootfs.raw"), exp_t["rootfs_sha"])
        self.assertEqual(sha256_file(tdir / "memory.raw"), exp_t["memory_sha"])
        self.assertEqual((tdir / "artifact.ext4").read_bytes(),
                         (fb.artifacts_dir / f"{exp_t['artifact_id']}.ext4").read_bytes())
        for rel in ("catalog.json", "metadata.json", "snapshot/config.json", "snapshot/state.json"):
            self.assertEqual((tdir / "metadata" / rel).read_bytes(),
                             (exp_t["meta_dir"] / rel).read_bytes())
        fsck = _read(tdir / "fsck.json")
        self.assertEqual(fsck["status"], "clean")
        self.assertTrue(fsck["sha256_after"])
        am = _read(tdir / "artifact-manifest.json")
        self.assertTrue(am["verified"])
        self.assertEqual(am["sha256"], src["artifact"]["sha256"])

        # snapshot: no artifact
        sdir = out / "cases" / snap
        ssrc = _read(sdir / "source.json")
        self.assertEqual(ssrc["source_kind"], "runtime_snapshot")
        self.assertEqual(ssrc["target_kind"], "snapshot")
        self.assertEqual(ssrc["display_name"], "e2e-snap")
        self.assertEqual(ssrc["rootfs_artifact_id"], "")
        self.assertNotIn("artifact", ssrc)
        self.assertFalse((sdir / "artifact.ext4").exists())
        self.assertFalse((sdir / "artifact-manifest.json").exists())
        self.assertEqual(ssrc["export_uuids"],
                         {k: fb.expected[snap]["uuids"][k] for k in ("rootfs", "memory", "metadata")})

        res = validate_bundle(out, strict=True, fsck_module=stub_fsck)
        self.assertEqual(res.errors, [], res.errors)
        self.assertEqual(res.warnings, [])

    def test_metadata_dir_copy_mode(self):
        fb = H.FixtureBuilder(self.tmp / "src")
        sid = fb.add_case("template", metadata_dir_mode=True, display_name="mcopy")
        inv = fb.build()
        overrides = fb.cfg_overrides()
        overrides["metadata_dir"] = str(fb.tmp / "metadata_dir_src")
        cfg = H.make_config(overrides)
        rep = export_bundle(inv, self.tmp / "bundle", cfg, deps=_deps())
        self.assertEqual(rep["cases"][0]["status"], "ready")
        res = validate_bundle(self.tmp / "bundle", strict=True, fsck_module=stub_fsck)
        self.assertEqual(res.errors, [], res.errors)

    def test_resume_and_failed_retry(self):
        fb = H.FixtureBuilder(self.tmp / "src")
        sid = fb.add_case("runtime_snapshot", display_name="resume-snap", artifact=False)
        inv = fb.build()
        cfg = H.make_config(fb.cfg_overrides())
        # remove one memory object to force failure
        objs = fb.expected[sid]["objects"]["memory"]
        key = sorted(objs)[0]
        obj_path = fb.objects_dir / key
        saved = obj_path.read_bytes()
        obj_path.unlink()
        out = self.tmp / "bundle"
        rep = export_bundle(inv, out, cfg, deps=_deps(), only=[sid])
        self.assertEqual(rep["cases"][0]["status"], "failed")
        self.assertFalse((out / "cases" / sid).exists())
        self.assertEqual(list((out / "cases").iterdir()), [])
        res = validate_bundle(out, fsck_module=stub_fsck)
        self.assertEqual(res.errors, [], res.errors)
        # retry with --resume after restoring object
        obj_path.write_bytes(saved)
        rep2 = export_bundle(inv, out, cfg, deps=_deps(), resume=True, only=[sid])
        self.assertEqual(rep2["cases"][0]["status"], "ready")
        self.assertFalse(rep2["cases"][0].get("resumed", False))
        rootfs_mtime = (out / "cases" / sid / "rootfs.raw").stat().st_mtime_ns
        rep3 = export_bundle(inv, out, cfg, deps=_deps(), resume=True, only=[sid])
        self.assertTrue(rep3["cases"][0]["resumed"])
        self.assertEqual((out / "cases" / sid / "rootfs.raw").stat().st_mtime_ns, rootfs_mtime)
        res = validate_bundle(out, strict=True, fsck_module=stub_fsck)
        self.assertEqual(res.errors, [], res.errors)

    def test_only_and_dry_run(self):
        fb = H.FixtureBuilder(self.tmp / "src")
        a = fb.add_case("template", display_name="a")
        b = fb.add_case("runtime_snapshot", display_name="b", artifact=False)
        inv = fb.build()
        cfg = H.make_config(fb.cfg_overrides())
        out = self.tmp / "bundle"
        rep = export_bundle(inv, out, cfg, deps=_deps(), only=[b])
        self.assertEqual([c["source_id"] for c in rep["cases"]], [b])
        self.assertTrue((out / "cases" / b).is_dir())
        self.assertFalse((out / "cases" / a).exists())
        res = validate_bundle(out, strict=True, fsck_module=stub_fsck)
        self.assertEqual(res.errors, [], res.errors)

        # dry-run writes nothing and needs no fsck module
        out2 = self.tmp / "dry"
        overrides = fb.cfg_overrides()
        overrides["manifests_dir"] = None
        cfg2 = H.make_config(overrides)
        rep_dry = export_bundle(inv, out2, cfg2, only=[a], dry_run=True, repair="never")
        self.assertTrue(rep_dry["dry_run"])
        self.assertFalse(out2.exists())
        vol = rep_dry["cases"][0]["volumes"]["rootfs"]
        self.assertTrue(vol["action"].startswith("rcow_export_snapshot"))
        self.assertEqual(rep_dry["cases"][0]["fsck"]["mode"], "never")

    def test_only_pause_and_unknown_errors(self):
        fb, tpl, snap, pause_id, notready = self._fixture()
        inv = fb.build()
        cfg = H.make_config(fb.cfg_overrides())
        with self.assertRaisesRegex(MigrateError, "pause_snapshot"):
            export_bundle(inv, self.tmp / "b1", cfg, only=[pause_id], deps=_deps())
        with self.assertRaisesRegex(MigrateError, "not found"):
            export_bundle(inv, self.tmp / "b2", cfg, only=["tpl-nope"], deps=_deps())
        with self.assertRaisesRegex(MigrateError, "CREATING"):
            export_bundle(inv, self.tmp / "b3", cfg, only=[notready], deps=_deps())

    def test_path_safety(self):
        fb = H.FixtureBuilder(self.tmp / "src")
        fb.add_case("template", display_name="safe")
        inv = fb.build()
        cfg = H.make_config(fb.cfg_overrides())
        real = self.tmp / "real-bundle"
        real.mkdir()
        link = self.tmp / "link-bundle"
        link.symlink_to(real)
        with self.assertRaisesRegex(MigrateError, "symlink"):
            export_bundle(inv, link, cfg, deps=_deps())
        with self.assertRaisesRegex(MigrateError, "overlaps"):
            export_bundle(inv, fb.objects_dir / "out", cfg, deps=_deps())
        # malicious source_id in inventory
        bad_inv = self.tmp / "bad_inv.json"
        bad = {
            "templates": [{"template_id": "../evil", "status": "READY", "kind": "template",
                           "display_name": "x", "request_json": "{}"}],
            "snapshots": [], "pause_snapshots": [], "replicas": [], "artifacts": [],
            "placements": [],
        }
        bad_inv.write_text(json.dumps(bad))
        with self.assertRaisesRegex(MigrateError, "invalid template_id|unsafe source_id"):
            export_bundle(bad_inv, self.tmp / "evil-bundle", cfg, deps=_deps(),
                          only=["../evil"])
        self.assertFalse((self.tmp / "evil").exists())
        rep_bad = export_bundle(bad_inv, self.tmp / "evil-bundle2", cfg, deps=_deps())
        self.assertEqual(rep_bad["cases"], [])
        self.assertEqual(rep_bad["skipped"][0]["source_id"], "../evil")


class TestExportFsckAndNegatives(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.tmp = Path(self.td.name)

    def tearDown(self):
        self.td.cleanup()

    def test_repaired_status_ready(self):
        fb = H.FixtureBuilder(self.tmp / "src")
        sid = fb.add_case("template", display_name="repair-me")
        inv = fb.build()
        cfg = H.make_config(fb.cfg_overrides())
        out = self.tmp / "bundle"
        fake = FakeFsck("repaired")
        rep = export_bundle(inv, out, cfg, deps={"fsck_module": fake})
        self.assertEqual(rep["cases"][0]["status"], "ready")
        src = _read(out / "cases" / sid / "source.json")
        self.assertEqual(src["fsck"]["rootfs"], "repaired")
        fsck = _read(out / "cases" / sid / "fsck.json")
        self.assertTrue(fsck["repaired"])
        self.assertNotEqual(fsck["sha256_before"], fsck["sha256_after"])
        res = validate_bundle(out, strict=True, fsck_module=fake)
        self.assertEqual(res.errors, [], res.errors)

    def test_lossy_repaired_quarantined_by_default(self):
        fb = H.FixtureBuilder(self.tmp / "src")
        sid = fb.add_case("template", display_name="lossy-me")
        inv = fb.build()
        cfg = H.make_config(fb.cfg_overrides())
        out = self.tmp / "bundle-lossy"
        fake = FakeFsck("repaired", lossy=True)
        rep = export_bundle(inv, out, cfg, deps={"fsck_module": fake})
        entry = rep["cases"][0]
        self.assertEqual(entry["status"], "quarantined", entry)
        self.assertIn("data loss", entry["error"])
        self.assertIn("lost+found", entry["error"])
        self.assertIn("--accept-lossy-repair", entry["error"])
        fsck = _read(out / "cases" / sid / "fsck.json")
        self.assertEqual(fsck["status"], "repaired")
        self.assertTrue(fsck["lossy"])
        self.assertFalse(fsck["accepted_lossy"])
        self.assertIn("quarantine_reason", fsck)
        src = _read(out / "cases" / sid / "source.json")
        self.assertEqual(src["fsck"]["rootfs"], "repaired")
        self.assertTrue(src["fsck"]["lossy"])
        self.assertFalse(src["fsck"]["accepted_lossy"])
        bj = _read(out / "bundle.json")
        case = [c for c in bj["cases"] if c["source_id"] == sid][0]
        self.assertEqual(case["status"], "quarantined")
        self.assertEqual(case["fsck"]["rootfs"], "repaired")
        res = validate_bundle(out, fsck_module=fake)
        self.assertEqual(res.errors, [], res.errors)
        res_strict = validate_bundle(out, strict=True, fsck_module=fake)
        self.assertTrue(any("status=ready" in e for e in res_strict.errors))

    def test_lossy_repaired_accepted_with_flag(self):
        fb = H.FixtureBuilder(self.tmp / "src")
        sid = fb.add_case("template", display_name="lossy-ok")
        inv = fb.build()
        cfg = H.make_config(fb.cfg_overrides())
        out = self.tmp / "bundle-lossy-ok"
        fake = FakeFsck("repaired", lossy=True)
        rep = export_bundle(inv, out, cfg, deps={"fsck_module": fake},
                            accept_lossy=True)
        self.assertEqual(rep["cases"][0]["status"], "ready", rep["cases"])
        fsck = _read(out / "cases" / sid / "fsck.json")
        self.assertTrue(fsck["lossy"])
        self.assertTrue(fsck["accepted_lossy"])
        src = _read(out / "cases" / sid / "source.json")
        self.assertTrue(src["fsck"]["lossy"])
        self.assertTrue(src["fsck"]["accepted_lossy"])
        self.assertTrue(src["fsck"]["lossy_reasons"])
        res = validate_bundle(out, fsck_module=fake)
        self.assertEqual(res.errors, [], res.errors)
        self.assertTrue(any("possible data loss" in w or "lossy" in w
                            for w in res.warnings), res.warnings)
        res_strict = validate_bundle(out, strict=True, fsck_module=fake)
        self.assertTrue(any("lossy" in e for e in res_strict.errors), res_strict.errors)

    def test_lossy_ready_without_acceptance_rejected_by_validate(self):
        fb = H.FixtureBuilder(self.tmp / "src")
        sid = fb.add_case("template", display_name="tampered")
        inv = fb.build()
        cfg = H.make_config(fb.cfg_overrides())
        out = self.tmp / "bundle-tamper"
        fake = FakeFsck("repaired", lossy=True)
        export_bundle(inv, out, cfg, deps={"fsck_module": fake})
        bj = _read(out / "bundle.json")
        case = [c for c in bj["cases"] if c["source_id"] == sid][0]
        case["status"] = "ready"
        case["error"] = ""
        (out / "bundle.json").write_text(json.dumps(bj, indent=2) + "\n")
        res = validate_bundle(out, fsck_module=fake)
        self.assertTrue(any("lossy" in e for e in res.errors), res.errors)

    def test_fast_validate_skips_large_sha_only(self):
        fb = H.FixtureBuilder(self.tmp / "src")
        sid = fb.add_case("template", display_name="fast-check")
        inv = fb.build()
        cfg = H.make_config(fb.cfg_overrides())
        out = self.tmp / "bundle-fast"
        export_bundle(inv, out, cfg, deps=_deps())
        # rootfs is tiny in this fixture; corrupt bundle.json sha and confirm
        # default catches it, then force a tiny fast threshold via monkeypatch.
        bj_path = out / "bundle.json"
        bj = _read(bj_path)
        case = [c for c in bj["cases"] if c["source_id"] == sid][0]
        case["files"]["rootfs.raw"]["sha256"] = "0" * 64
        bj_path.write_text(json.dumps(bj, indent=2) + "\n")
        res_default = validate_bundle(out, fsck_module=stub_fsck)
        self.assertTrue(any("sha256 mismatch for rootfs.raw" in e for e in res_default.errors))
        import validate as V
        old = V.FAST_HASH_SKIP_BYTES
        V.FAST_HASH_SKIP_BYTES = 1
        try:
            res_fast = validate_bundle(out, fsck_module=stub_fsck, fast=True)
        finally:
            V.FAST_HASH_SKIP_BYTES = old
        self.assertEqual(res_fast.errors, [], res_fast.errors)
        self.assertTrue(any("fast mode" in w for w in res_fast.warnings), res_fast.warnings)
        res_strict = validate_bundle(out, strict=True, fsck_module=stub_fsck, fast=True)
        self.assertTrue(any("fast mode" in e for e in res_strict.errors))

    def test_bad_fsck_record_rejected(self):
        fb = H.FixtureBuilder(self.tmp / "src")
        sid = fb.add_case("template", display_name="badrec")
        inv = fb.build()
        cfg = H.make_config(fb.cfg_overrides())
        fake = FakeFsck("repaired", bad_record=True)
        rep = export_bundle(inv, self.tmp / "bundle", cfg, deps={"fsck_module": fake})
        self.assertEqual(rep["cases"][0]["status"], "failed")

    def test_broken_rootfs_modes(self):
        garbage = b"NOT-EXT4" * (1024 * 1024 // 8)
        for mode, expected in (("auto", "quarantined"), ("never", "quarantined"),
                               ("strict", "failed")):
            with self.subTest(mode=mode):
                base = self.tmp / f"src-{mode}"
                fb = H.FixtureBuilder(base)
                sid = fb.add_case("template", display_name="broken", rootfs_bytes=garbage)
                inv = fb.build()
                cfg = H.make_config(fb.cfg_overrides())
                out = base / "bundle"
                rep = export_bundle(inv, out, cfg, repair=mode, deps=_deps())
                self.assertEqual(rep["cases"][0]["status"], expected)
                self.assertTrue((out / "cases" / sid).is_dir())
                fsck = _read(out / "cases" / sid / "fsck.json")
                self.assertEqual(fsck["status"], expected)
                src = _read(out / "cases" / sid / "source.json")
                self.assertEqual(src["fsck"]["rootfs"], expected)
                res = validate_bundle(out, fsck_module=stub_fsck)
                self.assertEqual(res.errors, [], res.errors)
                res_strict = validate_bundle(out, strict=True, fsck_module=stub_fsck)
                self.assertTrue(any("status=ready" in e for e in res_strict.errors))

    def test_bad_crc_missing_object_missing_memory_case(self):
        fb = H.FixtureBuilder(self.tmp / "src")
        badcrc = fb.add_case("template", display_name="badcrc", corrupt_manifest="rootfs")
        missing_obj = fb.add_case("runtime_snapshot", display_name="missingobj",
                                  artifact=False, omit_object="memory")
        inv = fb.build()
        cfg = H.make_config(fb.cfg_overrides())
        out = self.tmp / "bundle"
        rep = export_bundle(inv, out, cfg, deps=_deps())
        by = {c["source_id"]: c for c in rep["cases"]}
        self.assertEqual(by[badcrc]["status"], "failed")
        self.assertIn("crc mismatch", by[badcrc]["error"])
        self.assertEqual(by[missing_obj]["status"], "failed")
        self.assertIn("missing chunk object", by[missing_obj]["error"])
        for sid in (badcrc, missing_obj):
            self.assertFalse((out / "cases" / sid).exists())
            self.assertEqual(list((out / "cases").glob(".staging*")), [])
        res = validate_bundle(out, fsck_module=stub_fsck)
        self.assertEqual(res.errors, [], res.errors)

    def test_metadata_symlink_fifo_missing_state(self):
        # directory copy mode for symlink/FIFO + debugfs image mode for symlink
        cases = [
            ("symlink-dir", lambda d: (d / "leak").symlink_to("/etc/hostname"), "symlink"),
            ("fifo-dir", lambda d: os.mkfifo(d / "pipe"), "non-regular"),
            ("missing-state", lambda d: (d / "snapshot" / "state.json").unlink(),
             "snapshot/state.json"),
        ]
        for name, mut, expect in cases:
            with self.subTest(name=name):
                base = self.tmp / name
                fb = H.FixtureBuilder(base)
                sid = fb.add_case("template", display_name="meta", metadata_dir_mode=True,
                                  meta_mutator=mut)
                inv = fb.build()
                overrides = fb.cfg_overrides()
                overrides["metadata_dir"] = str(fb.tmp / "metadata_dir_src")
                cfg = H.make_config(overrides)
                out = base / "bundle"
                rep = export_bundle(inv, out, cfg, deps=_deps())
                self.assertEqual(rep["cases"][0]["status"], "failed")
                self.assertRegex(rep["cases"][0]["error"], expect)
                self.assertFalse((out / "cases" / sid).exists())
        # debugfs image mode symlink
        base = self.tmp / "symlink-img"
        fb = H.FixtureBuilder(base)
        fb.add_case("template", display_name="meta",
                    meta_mutator=lambda d: (d / "leak").symlink_to("/etc/hostname"))
        inv = fb.build()
        cfg = H.make_config(fb.cfg_overrides())
        rep = export_bundle(inv, base / "bundle", cfg, deps=_deps())
        self.assertEqual(rep["cases"][0]["status"], "failed")
        self.assertIn("symlink", rep["cases"][0]["error"])

    def test_illegal_display_name_and_artifact_errors(self):
        fb = H.FixtureBuilder(self.tmp / "src")
        bad1 = fb.add_case("template", display_name="Bad_Name")
        bad2 = fb.add_case("runtime_snapshot", display_name="snap-bad", artifact=False)
        sid_art = fb.add_case("template", display_name="arta")
        # corrupt artifact file bytes
        art_id = fb.expected[sid_art]["artifact_id"]
        (fb.artifacts_dir / f"{art_id}.ext4").write_bytes(b"tampered")
        inv = fb.build()
        cfg = H.make_config(fb.cfg_overrides())
        out = self.tmp / "bundle"
        rep = export_bundle(inv, out, cfg, deps=_deps())
        by = {c["source_id"]: c for c in rep["cases"]}
        self.assertEqual(by[bad1]["status"], "failed")
        self.assertIn("invalid display_name", by[bad1]["error"])
        self.assertEqual(by[bad2]["status"], "failed")
        self.assertIn("invalid display_name", by[bad2]["error"])
        self.assertEqual(by[sid_art]["status"], "failed")
        self.assertIn("sha256 mismatch", by[sid_art]["error"])
        self.assertFalse((out / "cases" / sid_art).exists())
        # missing artifact row
        fb2 = H.FixtureBuilder(self.tmp / "src2")
        sid2 = fb2.add_case("template", display_name="artmissing")
        fb2.inv["artifacts"] = []
        inv2 = fb2.build()
        rep2 = export_bundle(inv2, self.tmp / "bundle2",
                             H.make_config(fb2.cfg_overrides()), deps=_deps())
        self.assertEqual(rep2["cases"][0]["status"], "failed")
        self.assertIn("no matching artifact row", rep2["cases"][0]["error"])
        # aligned manifest rejected via size_bytes not multiple of chunk_size
        fb3 = H.FixtureBuilder(self.tmp / "src3")
        sid3 = fb3.add_case("template", display_name="align", artifact=False)
        inv3 = fb3.build()
        mp = fb3.manifests_dir / sid3 / "memory.json"
        m = _read(mp)
        m["size_bytes"] = m["size_bytes"] + 1
        mp.write_text(json.dumps(m))
        rep3 = export_bundle(inv3, self.tmp / "bundle3",
                             H.make_config(fb3.cfg_overrides()), deps=_deps())
        self.assertEqual(rep3["cases"][0]["status"], "failed")
        self.assertIn("whole number", rep3["cases"][0]["error"])

    def test_export_template_triggers_s3lvol_export(self):
        fb = H.FixtureBuilder(self.tmp / "src")
        sid = fb.add_case("template", display_name="rpc-tpl")
        inv = fb.build()
        uuids = fb.expected[sid]["uuids"]
        calls = []

        def rpc_fn(method, params):
            calls.append((method, params))
            if method == "rcow_get_exports":
                return []
            if method == "rcow_export_snapshot":
                name = params["snapshot_name"]
                for label, vol in (("rootfs", f"tpl-{sid}-rootfs"),
                                   ("memory", f"tpl-{sid}-memory-snap"),
                                   ("metadata", f"s3-meta-{sid}-snap")):
                    if name == vol:
                        return {"export_uuid": uuids[label]}
                raise AssertionError(name)
            if method == "rcow_get_snapshot_status":
                return {"export_status": "DONE"}
            raise AssertionError(method)

        from stores import S3lvolClient
        client = S3lvolClient(rpc_fn=rpc_fn)
        overrides = fb.cfg_overrides()
        overrides["manifests_dir"] = None
        cfg = H.make_config(overrides)
        out = self.tmp / "bundle-rpc"
        rep = export_bundle(inv, out, cfg, deps={"fsck_module": stub_fsck,
                                                "s3lvol_client": client})
        self.assertEqual(rep["cases"][0]["status"], "ready", rep["cases"])
        exported = [p["snapshot_name"] for m, p in calls if m == "rcow_export_snapshot"]
        self.assertEqual(sorted(exported), sorted([
            f"tpl-{sid}-rootfs", f"tpl-{sid}-memory-snap", f"s3-meta-{sid}-snap"]))
        src = _read(out / "cases" / sid / "source.json")
        for label in ("rootfs", "memory", "metadata"):
            self.assertEqual(src["export_uuids"][label], uuids[label])
        res = validate_bundle(out, strict=True, fsck_module=stub_fsck)
        self.assertEqual(res.errors, [], res.errors)

    def test_export_template_reuses_existing_export_from_json_string(self):
        fb = H.FixtureBuilder(self.tmp / "src")
        sid = fb.add_case("template", display_name="rpc-existing")
        inv = fb.build()
        uuids = fb.expected[sid]["uuids"]
        calls = []

        def rpc_fn(method, params):
            calls.append((method, params))
            if method == "rcow_get_exports":
                return json.dumps([
                    {"snapshot": f"tpl-{sid}-rootfs", "export_uuid": uuids["rootfs"]},
                    {"snapshot": f"tpl-{sid}-memory-snap", "export_uuid": uuids["memory"]},
                    {"snapshot": f"s3-meta-{sid}-snap", "export_uuid": uuids["metadata"]},
                ])
            raise AssertionError(f"unexpected rpc {method}")

        from stores import S3lvolClient
        client = S3lvolClient(rpc_fn=rpc_fn)
        overrides = fb.cfg_overrides()
        overrides["manifests_dir"] = None
        cfg = H.make_config(overrides)
        out = self.tmp / "bundle-rpc-existing"
        rep = export_bundle(inv, out, cfg, deps={"fsck_module": stub_fsck,
                                                "s3lvol_client": client})
        self.assertEqual(rep["cases"][0]["status"], "ready", rep["cases"])
        exported = [p for m, p in calls if m == "rcow_export_snapshot"]
        self.assertEqual(exported, [])
        src = _read(out / "cases" / sid / "source.json")
        for label in ("rootfs", "memory", "metadata"):
            self.assertEqual(src["export_uuids"][label], uuids[label])

    def test_export_blockdev_fallback_command_layer(self):
        fb = H.FixtureBuilder(self.tmp / "src")
        sid = fb.add_case("template", display_name="blk-tpl", metadata_dir_mode=True)
        inv = fb.build()
        exp = fb.expected[sid]
        calls = []

        class FakeRun:
            def run(self, args, check=True, timeout=None, input_text=None):
                calls.append(list(args))
                if args[0] == "dd":
                    of = [a[3:] for a in args if str(a).startswith("of=")][0]
                    if of.endswith("rootfs.raw"):
                        Path(of).write_bytes(exp["rootfs_bytes"])
                    elif of.endswith("memory.raw"):
                        Path(of).write_bytes(exp["memory_bytes"])
                    else:
                        raise AssertionError(args)
                return type("P", (), {"returncode": 0, "stdout": "", "stderr": ""})()

        def rpc_fn(method, params):
            calls.append([method, params.get("device_name") if params else None])
            if method == "rcow_active_bdev":
                return {"device_name": params["device_name"], "nsid": 1}
            if method == "rcow_get_bdev":
                return {"device_name": params["device_name"], "device_path": "/dev/nvme9n1"}
            if method == "rcow_deactive_bdev":
                return "OK"
            raise AssertionError(method)

        from stores import S3lvolClient
        client = S3lvolClient(rpc_fn=rpc_fn)
        overrides = fb.cfg_overrides()
        overrides["manifests_dir"] = None
        overrides["raw_source"] = "blockdev"
        overrides["metadata_dir"] = str(fb.tmp / "metadata_dir_src")
        cfg = H.make_config(overrides)
        out = self.tmp / "bundle-blk"
        rep = export_bundle(inv, out, cfg, deps={"fsck_module": stub_fsck,
                                                "s3lvol_client": client,
                                                "runner": FakeRun()})
        self.assertEqual(rep["cases"][0]["status"], "ready", rep["cases"])
        dd_calls = [c for c in calls if c and c[0] == "dd"]
        self.assertEqual(len(dd_calls), 2)
        for c in dd_calls:
            self.assertIn("if=/dev/nvme9n1", c)
            self.assertIn("iflag=fullblock", c)
        deact = [c for c in calls if c and c[0] == "rcow_deactive_bdev"]
        self.assertEqual(len(deact), 2)
        self.assertEqual(sha256_file(out / "cases" / sid / "rootfs.raw"), exp["rootfs_sha"])
        res = validate_bundle(out, strict=True, fsck_module=stub_fsck)
        self.assertEqual(res.errors, [], res.errors)

    def test_symlink_manifest_rejected(self):
        fb = H.FixtureBuilder(self.tmp / "src")
        sid = fb.add_case("template", display_name="linkman", export_uuids=False)
        inv = fb.build()
        mp = fb.manifests_dir / sid / "rootfs.json"
        real = fb.tmp / "real-rootfs.json"
        real.write_bytes(mp.read_bytes())
        mp.unlink()
        mp.symlink_to(real)
        rep = export_bundle(inv, self.tmp / "bundle", H.make_config(fb.cfg_overrides()),
                            deps=_deps())
        self.assertEqual(rep["cases"][0]["status"], "failed")
        self.assertIn("symlink manifest", rep["cases"][0]["error"])


class TestValidateNegatives(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.tmp = Path(self.td.name)
        fb = H.FixtureBuilder(self.tmp / "src")
        self.tid = fb.add_case("template", display_name="good-name")
        self.sid = fb.add_case("runtime_snapshot", display_name="e2e-snap", artifact=False)
        inv = fb.build()
        self.bundle = self.tmp / "bundle"
        rep = export_bundle(inv, self.bundle, H.make_config(fb.cfg_overrides()), deps=_deps())
        self.assertEqual({c["status"] for c in rep["cases"]}, {"ready"})

    def tearDown(self):
        self.td.cleanup()

    def _clone(self, name):
        return _clone_bundle(self.bundle, self.tmp / name)

    def test_baseline_passes(self):
        res = validate_bundle(self.bundle, strict=True, fsck_module=stub_fsck)
        self.assertEqual(res.errors, [], res.errors)

    def test_bad_sha_and_missing_memory(self):
        b = self._clone("b1")
        p = b / "cases" / self.tid / "rootfs.raw"
        data = bytearray(p.read_bytes()); data[0] ^= 0xFF; p.write_bytes(data)
        res = validate_bundle(b, fsck_module=stub_fsck)
        self.assertTrue(any("sha256 mismatch" in e for e in res.errors))
        b2 = self._clone("b2")
        mp = b2 / "cases" / self.sid / "memory.raw"
        mp.unlink()
        res2 = validate_bundle(b2, fsck_module=stub_fsck)
        self.assertTrue(any("memory.raw" in e for e in res2.errors), res2.errors)

    def test_non_aligned_memory(self):
        b = self._clone("b3")
        p = b / "cases" / self.sid / "memory.raw"
        p.write_bytes(p.read_bytes()[:100])
        _update_file_entry(b, self.sid, "memory.raw")
        src_p = b / "cases" / self.sid / "source.json"
        src = _read(src_p); src["memory_size_bytes"] = 100
        src_p.write_text(json.dumps(src))
        _update_file_entry(b, self.sid, "source.json")
        res = validate_bundle(b, fsck_module=stub_fsck)
        self.assertTrue(any("4096-aligned" in e for e in res.errors), res.errors)

    def test_metadata_symlink_fifo_missing_state(self):
        b = self._clone("b4")
        d = b / "cases" / self.tid / "metadata"
        (d / "leak").symlink_to("/etc/hostname")
        res = validate_bundle(b, fsck_module=stub_fsck)
        self.assertTrue(any("symlink" in e for e in res.errors), res.errors)
        os.unlink(d / "leak")
        os.mkfifo(d / "pipe")
        res2 = validate_bundle(b, fsck_module=stub_fsck)
        self.assertTrue(any("non-regular" in e for e in res2.errors), res2.errors)
        os.unlink(d / "pipe")
        (d / "snapshot" / "state.json").unlink()
        res3 = validate_bundle(b, fsck_module=stub_fsck)
        self.assertTrue(any("state.json" in e for e in res3.errors), res3.errors)

    def test_fsck_status_mismatch_and_bad_status(self):
        b = self._clone("b5")
        f = b / "cases" / self.tid / "fsck.json"
        fj = _read(f); fj["status"] = "quarantined"
        f.write_text(json.dumps(fj))
        _update_file_entry(b, self.tid, "fsck.json")
        res = validate_bundle(b, fsck_module=stub_fsck)
        self.assertTrue(any("requires fsck clean/repaired" in e for e in res.errors), res.errors)
        self.assertTrue(any("fsck.json status" in e for e in res.errors), res.errors)

    def test_bad_prefix_kind_pause_display_name(self):
        b = self._clone("b6")
        sp = b / "cases" / self.tid / "source.json"
        s = _read(sp)
        s["source_kind"] = "runtime_snapshot"; s["target_kind"] = "snapshot"
        s["display_name"] = "Bad Name"; s["alias"] = "Bad Name"
        sp.write_text(json.dumps(s))
        _update_file_entry(b, self.tid, "source.json")
        res = validate_bundle(b, fsck_module=stub_fsck)
        self.assertTrue(any("source_kind mismatch" in e for e in res.errors), res.errors)
        self.assertTrue(any("display_name invalid" in e for e in res.errors), res.errors)
        # catalog pause
        b2 = self._clone("b7")
        cat = b2 / "cases" / self.tid / "metadata" / "catalog.json"
        c = _read(cat); c["kind"] = "pause_snapshot"; cat.write_text(json.dumps(c))
        _update_file_entry(b2, self.tid, "metadata/catalog.json")
        res2 = validate_bundle(b2, fsck_module=stub_fsck)
        self.assertTrue(any("pause_snapshot" in e for e in res2.errors), res2.errors)

    def test_wrong_prefix_and_artifact_mismatch(self):
        b = self._clone("b8")
        bj = _read(b / "bundle.json")
        entry = [c for c in bj["cases"] if c["source_id"] == self.sid][0]
        entry["source_id"] = "tpl-wrongprefix"
        (b / "bundle.json").write_text(json.dumps(bj))
        res = validate_bundle(b, fsck_module=stub_fsck)
        self.assertTrue(any("must start with" in e for e in res.errors), res.errors)
        b2 = self._clone("b9")
        ap = b2 / "cases" / self.tid / "artifact.ext4"
        data = bytearray(ap.read_bytes()); data[0] ^= 0xFF; ap.write_bytes(data)
        _update_file_entry(b2, self.tid, "artifact.ext4")
        res2 = validate_bundle(b2, fsck_module=stub_fsck)
        self.assertTrue(any("artifact" in e and "sha256" in e for e in res2.errors), res2.errors)

    def test_strict_warnings_and_catalog(self):
        b = self._clone("b10")
        sp = b / "cases" / self.tid / "source.json"
        s = _read(sp)
        s["request_json"]["annotations"]["cube.master.rootfs.artifact.url"] = "http://old/x?token=leak"
        sp.write_text(json.dumps(s))
        _update_file_entry(b, self.tid, "source.json")
        res = validate_bundle(b, fsck_module=stub_fsck)
        self.assertEqual(res.errors, [], res.errors)
        self.assertTrue(any("old artifact annotations" in w for w in res.warnings))
        res_strict = validate_bundle(b, strict=True, fsck_module=stub_fsck)
        self.assertTrue(any("strict:" in e for e in res_strict.errors), res_strict.errors)
        b2 = self._clone("b11")
        (b2 / "cases" / self.tid / "metadata" / "catalog.json").unlink()
        # remove from files map too
        bj = _read(b2 / "bundle.json")
        entry = [c for c in bj["cases"] if c["source_id"] == self.tid][0]
        entry["files"].pop("metadata/catalog.json", None)
        (b2 / "bundle.json").write_text(json.dumps(bj))
        res2 = validate_bundle(b2, fsck_module=stub_fsck)
        self.assertEqual(res2.errors, [], res2.errors)
        res2s = validate_bundle(b2, strict=True, fsck_module=stub_fsck)
        self.assertTrue(any("catalog.json" in e for e in res2s.errors), res2s.errors)

    def test_hidden_staging_dir_rejected(self):
        b = self._clone("b12")
        (b / "cases" / ".staging-leftover").mkdir()
        res = validate_bundle(b, fsck_module=stub_fsck)
        self.assertTrue(any("hidden" in e for e in res.errors), res.errors)


class TestCli(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.tmp = Path(self.td.name)

    def tearDown(self):
        self.td.cleanup()

    def _env(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith("CUBEMIGRATE_")}
        env["PYTHONPATH"] = str(H.STUB_DIR)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        return env

    def _run(self, args, env=None):
        return subprocess.run(
            [sys.executable, str(H.TOOL_DIR / "cubemigrate.py")] + args,
            capture_output=True, text=True, env=env or self._env())

    def test_cli_inventory_export_validate(self):
        fb = H.FixtureBuilder(self.tmp / "src")
        sid = fb.add_case("runtime_snapshot", display_name="cli-snap", artifact=False)
        inv = fb.build()
        cfg_file = self.tmp / "cfg.json"
        cfg_file.write_text(json.dumps(H.nested_config(fb.cfg_overrides())))
        out_inv = self.tmp / "inv-out.json"
        p = self._run(["inventory", "--inventory-json", str(inv), "--output", str(out_inv)])
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(_read(out_inv)["_summary"]["snapshots"], 1)
        out = self.tmp / "bundle"
        p = self._run(["export", "--inventory", str(inv), "--output-dir", str(out),
                       "--config", str(cfg_file), "--only", sid])
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        rep = json.loads(p.stdout)
        self.assertEqual(rep["cases"][0]["status"], "ready")
        p = self._run(["validate", "--bundle", str(out), "--strict"])
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("RESULT: PASS", p.stdout)
        # dry-run exit 0 and no bundle
        out_dry = self.tmp / "dry"
        p = self._run(["export", "--inventory", str(inv), "--output-dir", str(out_dry),
                       "--config", str(cfg_file), "--dry-run"])
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertFalse(out_dry.exists())

    def test_cli_quarantined_exit_codes(self):
        fb = H.FixtureBuilder(self.tmp / "src")
        sid = fb.add_case("template", display_name="broken",
                          rootfs_bytes=b"NOT-EXT4" * (1024 * 1024 // 8))
        inv = fb.build()
        cfg_file = self.tmp / "cfg.json"
        cfg_file.write_text(json.dumps(H.nested_config(fb.cfg_overrides())))
        out = self.tmp / "bundle"
        p = self._run(["export", "--inventory", str(inv), "--output-dir", str(out),
                       "--config", str(cfg_file)])
        # Non-ext4 rootfs is rejected by fsck preflight as `failed` (exit 1);
        # unrepairable-ext4 `quarantined` (exit 2) is covered by T2 fsck tests
        # and with a stubbed fsck module in TestExportValidate.
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        p2 = self._run(["validate", "--bundle", str(out)])
        self.assertEqual(p2.returncode, 0, p2.stdout + p2.stderr)
        p3 = self._run(["validate", "--bundle", str(out), "--strict"])
        self.assertEqual(p3.returncode, 1, p3.stdout + p3.stderr)


if __name__ == "__main__":
    unittest.main()
