"""T7a integration: T1 export wired to the real T2 fsck_gate module.

Also pins the source.json fields Master (T4 convert_offline.go) and Cubelet
(T5 convert_package.go) consume, so an export-side schema drift fails here.
"""
import hashlib
import importlib.util
import json
import os
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

import helpers as H
from bundle import export_bundle
from validate import validate_bundle

_SPEC = importlib.util.spec_from_file_location(
    "fsck_gate_t2_real", H.TOOL_DIR / "fsck_gate.py")
real_fsck = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(real_fsck)

REQUIRED_COMPONENTS = ("cube-agent", "cube-image", "cube-kernel-scf", "cube-shim")


def _find_tool(*names):
    candidates = list(names) + [f"/usr/sbin/{n}" for n in names] + [f"/sbin/{n}" for n in names]
    for cand in candidates:
        found = shutil.which(cand) if "/" not in cand else cand
        if found and os.path.isfile(found) and os.access(found, os.X_OK):
            return found
    return None


def _repairable_rootfs(tmp):
    """16MiB ext4 with a wrong inode link count and unclean superblock state.

    e2fsck -n reports rc=4; e2fsck -fy repairs it; the re-check is clean.
    """
    mkfs = _find_tool("mkfs.ext4", "mke2fs")
    debugfs = _find_tool("debugfs")
    e2fsck = _find_tool("e2fsck", "fsck.ext4")
    if not (mkfs and debugfs and e2fsck):
        raise unittest.SkipTest("e2fsck/mkfs.ext4/debugfs not available")
    src = Path(tmp) / "rootfs_src"
    (src / "disk").mkdir(parents=True, exist_ok=True)
    (src / "disk" / "hello.txt").write_text("hello t7a\n")
    img = Path(tmp) / "repairable.raw"
    with open(img, "wb") as f:
        f.truncate(16 * 1024 * 1024)
    subprocess.run([mkfs, "-q", "-F", "-O", "^metadata_csum", "-d", str(src), str(img)],
                   check=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    subprocess.run([debugfs, "-w", "-R", "set_inode_field /disk/hello.txt links_count 5", str(img)],
                   check=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    with open(img, "r+b") as f:
        f.seek(1024 + 0x3A)
        f.write(struct.pack("<H", 0))  # s_state: not cleanly unmounted -> force check
    env = dict(os.environ, LC_ALL="C", LANG="C")
    probe = subprocess.run([e2fsck, "-n", str(img)], stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
    if probe.returncode == 0:
        raise unittest.SkipTest("synthetic ext4 corruption was not detected by e2fsck -n")
    return img.read_bytes()


def _sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class T1T2ContractTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.tmp = Path(self.td.name)

    def tearDown(self):
        self.td.cleanup()

    def test_export_with_real_fsck_gate_repairs_and_validates(self):
        fb = H.FixtureBuilder(self.tmp / "src")
        repaired_id = fb.add_case(
            "template", display_name="t7a-repaired",
            rootfs_bytes=_repairable_rootfs(self.tmp / "repairable"))
        clean_id = fb.add_case("runtime_snapshot", display_name="t7a-clean", artifact=False)
        inv = fb.build()
        cfg = H.make_config(fb.cfg_overrides())
        out = self.tmp / "bundle"

        # deps={} exercises bundle.py's default `import fsck_gate`, i.e. the
        # real T2 module in tools/cubemigrate/.
        rep = export_bundle(inv, out, cfg, deps={})
        by_id = {c["source_id"]: c for c in rep["cases"]}
        self.assertEqual(by_id[repaired_id]["status"], "ready", by_id[repaired_id])
        self.assertEqual(by_id[repaired_id]["fsck"]["rootfs"], "repaired")
        self.assertEqual(by_id[clean_id]["status"], "ready", by_id[clean_id])
        self.assertEqual(by_id[clean_id]["fsck"]["rootfs"], "clean")

        res = validate_bundle(out, strict=True, fsck_module=real_fsck)
        self.assertEqual(res.errors, [], res.errors)

        case_dir = out / "cases" / repaired_id
        fsck = json.loads((case_dir / "fsck.json").read_text())
        self.assertEqual(fsck["status"], "repaired")
        self.assertTrue(fsck["repaired"])
        self.assertEqual(fsck["tool"], "e2fsck")
        self.assertNotEqual(fsck["before"]["rc"], 0)
        self.assertEqual(fsck["after"]["rc"], 0)
        self.assertEqual(fsck["mode"], "auto")
        self.assertEqual(fsck["sha256_after"], _sha256_file(case_dir / "rootfs.raw"))
        self.assertNotEqual(fsck["sha256_before"], fsck["sha256_after"])
        self.assertTrue(os.path.isfile(fsck["log"]), fsck["log"])

        # Fields consumed by T4 convert_offline.go / T5 convert_package.go.
        for sid, kind, target_kind, want_fsck in (
                (repaired_id, "template", "template", "repaired"),
                (clean_id, "runtime_snapshot", "snapshot", "clean")):
            src = json.loads((out / "cases" / sid / "source.json").read_text())
            self.assertEqual(src["schema_version"], 1)
            self.assertEqual(src["source_id"], sid)
            self.assertEqual(src["source_kind"], kind)
            self.assertEqual(src["target_kind"], target_kind)
            self.assertEqual(src["mode"], "full")
            self.assertEqual(src["rootfs_capture"], "")
            self.assertEqual(src["status"], "READY")
            self.assertEqual(src["fsck"]["rootfs"], want_fsck)
            self.assertTrue(src["instance_type"])
            self.assertRegex(src["spec_dir"], r"^\d+C\d+M$")
            self.assertEqual(src["rootfs_size_bytes"],
                             (out / "cases" / sid / "rootfs.raw").stat().st_size)
            self.assertEqual(src["memory_size_bytes"],
                             (out / "cases" / sid / "memory.raw").stat().st_size)
            self.assertEqual(src["rootfs_size_bytes"] % 4096, 0)
            self.assertEqual(src["memory_size_bytes"] % 4096, 0)
            self.assertIsInstance(src["request_json"], dict)
            self.assertEqual(set(src["component_versions"]), set(REQUIRED_COMPONENTS))
            for comp in REQUIRED_COMPONENTS:
                self.assertTrue(src["component_versions"][comp].strip())
            if src["rootfs_artifact_id"]:
                self.assertIn("artifact", src)
                self.assertEqual(src["artifact"]["artifact_id"], src["rootfs_artifact_id"])
                self.assertEqual(len(src["artifact"]["sha256"]), 64)
                self.assertGreater(src["artifact"]["size_bytes"], 0)
            else:
                self.assertNotIn("artifact", src)

    def test_quarantined_case_stays_out_of_ready(self):
        garbage = b"NOT-EXT4" * (1024 * 1024 // 8)
        fb = H.FixtureBuilder(self.tmp / "src")
        sid = fb.add_case("template", display_name="t7a-broken", rootfs_bytes=garbage)
        inv = fb.build()
        cfg = H.make_config(fb.cfg_overrides())
        out = self.tmp / "bundle"
        rep = export_bundle(inv, out, cfg, deps={})
        # Non-ext4 preflight is `failed`; T2 real module never classifies it clean.
        self.assertEqual(rep["cases"][0]["status"], "failed")
        src = json.loads((out / "cases" / sid / "source.json").read_text())
        self.assertEqual(src["fsck"]["rootfs"], "failed")
        res_strict = validate_bundle(out, strict=True, fsck_module=real_fsck)
        self.assertTrue(any("status=ready" in e for e in res_strict.errors))


if __name__ == "__main__":
    unittest.main()
