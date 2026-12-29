#!/usr/bin/env python3
"""Tests for tools/cubemigrate/fsck_gate.py (stdlib unittest only).

Real samples under /home/wgcn007/migration-e2e/exports are copied to temp
directories before fsck; the exports tree itself is only read.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

MODULE_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(MODULE_DIR))
import fsck_gate  # noqa: E402

EXPORTS = Path(os.environ.get("CUBEMIGRATE_EXPORTS_DIR", "/home/wgcn007/migration-e2e/exports"))
RESULTS_DIR = os.environ.get("FSCK_GATE_RESULTS_DIR", "")
REAL_CASES = ("T2", "S1", "S2", "S3", "S4", "S5")
RESULTS = []


def _log_dir(temp_root):
    if RESULTS_DIR:
        return str(Path(RESULTS_DIR) / "logs")
    return str(Path(temp_root) / "logs")


def _record(case, mode, rec, source=None):
    RESULTS.append({"case": case, "mode": mode, "source": source, "record": rec})
    return rec


def _source_stat(path):
    st = path.stat()
    return (st.st_size, st.st_mtime_ns)


def _find_mkfs():
    candidates = [shutil.which("mkfs.ext4"), "/usr/sbin/mkfs.ext4", "/sbin/mkfs.ext4"]
    for cand in candidates:
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def _make_ext4(path, size_bytes=32 * 1024 * 1024):
    mkfs = _find_mkfs()
    if not mkfs:
        raise unittest.SkipTest("mkfs.ext4 not available")
    src_dir = Path(str(path) + ".src")
    src_dir.mkdir(parents=True, exist_ok=True)
    (src_dir / "hello.txt").write_text("hello fsck gate\n", encoding="utf-8")
    with open(path, "wb") as f:
        f.truncate(size_bytes)
    subprocess.run(
        [mkfs, "-q", "-F", "-d", str(src_dir), str(path)],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )


def _break_superblock(path):
    """Keep only the ext magic; rest of primary superblock is zeroed (unrepairable by -fy)."""
    with open(path, "r+b") as f:
        f.seek(1024)
        sb = f.read(1024)
        magic = sb[56:58]
        f.seek(1024)
        f.write(b"\x00" * 1024)
        f.seek(1024 + 56)
        f.write(magic)


def _independent_e2fsck_n(path):
    tool = fsck_gate.find_e2fsck()
    assert tool, "e2fsck not found for independent re-check"
    env = dict(os.environ, LC_ALL="C", LANG="C")
    proc = subprocess.run(
        [tool, "-n", str(path)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        env=env,
    )
    return proc.returncode


class RealSampleTests(unittest.TestCase):
    """Real EO-2 export samples: T2 (corrupt) and S1-S5 (warnings)."""

    def _copy_case(self, case, dest):
        src = EXPORTS / case / "rootfs.raw"
        shutil.copyfile(src, dest)
        return src

    def test_t2_modes(self):
        src = EXPORTS / "T2" / "rootfs.raw"
        if not src.is_file():
            self.skipTest(f"missing real sample {src}")
        before_stat = _source_stat(src)
        with tempfile.TemporaryDirectory(prefix="fsck-t2-") as td:
            td = Path(td)
            log_dir = _log_dir(td)
            # auto: corrupt -> -fy -> re-check clean => repaired
            copy = td / "t2-auto.raw"
            shutil.copyfile(src, copy)
            rec = _record("T2", "auto", fsck_gate.check_and_repair(str(copy), mode="auto", log_dir=log_dir))
            self.assertEqual(rec["status"], "repaired")
            self.assertNotEqual(rec["before"]["rc"], 0)
            self.assertEqual(rec["after"]["rc"], 0)
            self.assertTrue(rec["repaired"])
            self.assertEqual(rec["tool"], "e2fsck")
            self.assertEqual(len(rec["sha256_before"]), 64)
            self.assertEqual(len(rec["sha256_after"]), 64)
            self.assertNotEqual(rec["sha256_before"], rec["sha256_after"])
            self.assertTrue(os.path.isfile(rec["log"]))
            # Real T2 loses directory entries into lost+found; default validation
            # must reject the record until the lossy flag is explicitly accepted.
            self.assertTrue(rec["lossy"])
            self.assertTrue(any("lost+found" in r for r in rec["lossy_reasons"]),
                            rec["lossy_reasons"])
            ok, reason = fsck_gate.validate_fsck_record(rec)
            self.assertFalse(ok)
            self.assertIn("lossy", reason)
            accepted = dict(rec, accepted_lossy=True)
            ok, reason = fsck_gate.validate_fsck_record(accepted)
            self.assertTrue(ok, reason)
            self.assertIn("lossy accepted", reason)
            self.assertEqual(_independent_e2fsck_n(copy), 0, "post-repair e2fsck -n must be clean")
            copy.unlink()

            # never: corrupt stays corrupt and quarantined, bytes untouched
            copy = td / "t2-never.raw"
            shutil.copyfile(src, copy)
            rec = _record("T2", "never", fsck_gate.check_and_repair(str(copy), mode="never", log_dir=log_dir))
            self.assertEqual(rec["status"], "quarantined")
            self.assertIsNone(rec["after"])
            self.assertFalse(rec["repaired"])
            self.assertEqual(rec["sha256_before"], rec["sha256_after"])
            ok, reason = fsck_gate.validate_fsck_record(rec)
            self.assertFalse(ok)
            self.assertIn("quarantined", reason)
            copy.unlink()

            # strict: corrupt is failed, no repair
            copy = td / "t2-strict.raw"
            shutil.copyfile(src, copy)
            rec = _record("T2", "strict", fsck_gate.check_and_repair(str(copy), mode="strict", log_dir=log_dir))
            self.assertEqual(rec["status"], "failed")
            self.assertIsNone(rec["after"])
            self.assertFalse(rec["repaired"])
            self.assertEqual(rec["sha256_before"], rec["sha256_after"])
            ok, reason = fsck_gate.validate_fsck_record(rec)
            self.assertFalse(ok)
            self.assertIn("failed", reason)
            copy.unlink()
        self.assertEqual(_source_stat(src), before_stat, "exports source must stay untouched")

    def test_s1_s5_auto(self):
        expected = {"S1": "clean", "S2": "clean", "S3": "repaired", "S4": "clean", "S5": "clean"}
        for case in ("S1", "S2", "S3", "S4", "S5"):
            src = EXPORTS / case / "rootfs.raw"
            if not src.is_file():
                self.skipTest(f"missing real sample {src}")
            before_stat = _source_stat(src)
            with tempfile.TemporaryDirectory(prefix=f"fsck-{case}-") as td:
                td = Path(td)
                copy = td / "rootfs.raw"
                shutil.copyfile(src, copy)
                rec = _record(case, "auto", fsck_gate.check_and_repair(str(copy), mode="auto", log_dir=_log_dir(td)))
                self.assertEqual(rec["status"], expected[case], f"{case}: {rec}")
                self.assertTrue(os.path.isfile(rec["log"]))
                if expected[case] == "clean":
                    self.assertEqual(rec["before"]["rc"], 0)
                    self.assertIsNone(rec["after"])
                    self.assertFalse(rec["repaired"])
                    self.assertEqual(rec["sha256_before"], rec["sha256_after"])
                    self.assertIn("warnings", rec["before"]["summary"])
                    self.assertEqual(fsck_gate.validate_fsck_record(rec), (True, "clean"))
                else:
                    self.assertEqual(rec["before"]["rc"], 4)
                    self.assertEqual(rec["after"]["rc"], 0)
                    self.assertTrue(rec["repaired"])
                    self.assertNotEqual(rec["sha256_before"], rec["sha256_after"])
                    self.assertFalse(rec["lossy"], f"{case}: {rec['lossy_reasons']}")
                    self.assertEqual(fsck_gate.validate_fsck_record(rec), (True, "repaired"))
                    self.assertEqual(_independent_e2fsck_n(copy), 0)
            self.assertEqual(_source_stat(src), before_stat, f"exports source {case} must stay untouched")


class FixtureTests(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory(prefix="fsck-fixture-")
        self.td = Path(self._td.name)
        self.healthy = self.td / "healthy.raw"
        _make_ext4(self.healthy)

    def tearDown(self):
        self._td.cleanup()

    def test_healthy_ext4_all_modes(self):
        before_hash = fsck_gate.sha256_file(self.healthy)
        for mode in ("auto", "never", "strict"):
            rec = _record("healthy", mode, fsck_gate.check_and_repair(
                str(self.healthy), mode=mode, log_dir=str(self.td / "logs")))
            self.assertEqual(rec["status"], "clean")
            self.assertEqual(rec["before"]["rc"], 0)
            self.assertIsNone(rec["after"])
            self.assertFalse(rec["repaired"])
            self.assertEqual(rec["sha256_before"], before_hash)
            self.assertEqual(rec["sha256_after"], before_hash)
            self.assertTrue(os.path.isfile(rec["log"]))
            self.assertEqual(fsck_gate.validate_fsck_record(rec), (True, "clean"))
        self.assertEqual(fsck_gate.sha256_file(self.healthy), before_hash)

    def test_log_truncation_and_inline_log(self):
        rec = _record("healthy", "auto", fsck_gate.check_and_repair(
            str(self.healthy), mode="auto", log_dir=str(self.td / "logs"), max_log_bytes=64))
        self.assertTrue(os.path.isfile(rec["log"]))
        self.assertLessEqual(os.path.getsize(rec["log"]), 64)
        with open(rec["log"], "rb") as f:
            self.assertIn(b"truncated", f.read())

        rec = _record("healthy", "auto", fsck_gate.check_and_repair(str(self.healthy), mode="auto"))
        self.assertIsInstance(rec["log"], str)
        self.assertIn("e2fsck", rec["log"])
        self.assertTrue(fsck_gate.validate_fsck_record(rec)[0])

    def test_empty_file(self):
        empty = self.td / "empty.raw"
        empty.write_bytes(b"")
        rec = _record("empty", "auto", fsck_gate.check_and_repair(str(empty), mode="auto", log_dir=str(self.td / "logs")))
        self.assertEqual(rec["status"], "failed")
        self.assertEqual(rec["before"]["rc"], -1)
        self.assertIn("empty", rec["before"]["summary"])
        self.assertEqual(rec["sha256_before"], fsck_gate.sha256_file(empty))
        self.assertFalse(fsck_gate.validate_fsck_record(rec)[0])

    def test_random_non_ext4(self):
        junk = self.td / "junk.raw"
        junk.write_bytes(os.urandom(4096) * 64)
        for mode in ("auto", "never", "strict"):
            rec = _record("non-ext4", mode, fsck_gate.check_and_repair(
                str(junk), mode=mode, log_dir=str(self.td / "logs")))
            self.assertEqual(rec["status"], "failed")
            self.assertIn("not an ext", rec["before"]["summary"])
            self.assertFalse(fsck_gate.validate_fsck_record(rec)[0])

    def test_truncated_ext4(self):
        trunc = self.td / "trunc.raw"
        shutil.copyfile(self.healthy, trunc)
        with open(trunc, "r+b") as f:
            f.truncate(trunc.stat().st_size // 2)
        rec = _record("truncated", "auto", fsck_gate.check_and_repair(
            str(trunc), mode="auto", log_dir=str(self.td / "logs")))
        # e2fsck -n alone answers "Abort? no" and returns 0 for this; the
        # superblock-size preflight catches it instead of reporting clean.
        self.assertEqual(rec["status"], "failed")
        self.assertIn("truncated", rec["before"]["summary"])
        self.assertEqual(rec["sha256_before"], rec["sha256_after"])
        self.assertFalse(fsck_gate.validate_fsck_record(rec)[0])

    def test_unrepairable_bad_superblock_modes(self):
        bad = self.td / "badsb.raw"
        shutil.copyfile(self.healthy, bad)
        _break_superblock(bad)
        bad_hash = fsck_gate.sha256_file(bad)

        rec = _record("unrepairable", "auto", fsck_gate.check_and_repair(
            str(bad), mode="auto", log_dir=str(self.td / "logs")))
        self.assertEqual(rec["status"], "quarantined")
        self.assertNotEqual(rec["before"]["rc"], 0)
        self.assertIsNotNone(rec["after"])
        self.assertNotEqual(rec["after"]["rc"], 0)
        self.assertFalse(rec["repaired"])
        ok, reason = fsck_gate.validate_fsck_record(rec)
        self.assertFalse(ok)
        self.assertIn("quarantined", reason)

        for mode, status in (("never", "quarantined"), ("strict", "failed")):
            copy = self.td / f"badsb-{mode}.raw"
            shutil.copyfile(bad, copy)
            rec = _record("unrepairable", mode, fsck_gate.check_and_repair(
                str(copy), mode=mode, log_dir=str(self.td / "logs")))
            self.assertEqual(rec["status"], status)
            self.assertIsNone(rec["after"])
            self.assertFalse(rec["repaired"])
            self.assertEqual(rec["sha256_before"], rec["sha256_after"])
            self.assertFalse(fsck_gate.validate_fsck_record(rec)[0])
        # auto repair failed; original bad fixture still matches its hash
        self.assertEqual(fsck_gate.sha256_file(bad), bad_hash)

    def test_lossy_marker_detection(self):
        t2_like = (
            "Pass 2: Checking directory structure\n"
            "Directory inode 54, block #0, offset 0: directory corrupted\n"
            "Salvage? yes\n"
            "Pass 3: Checking directory connectivity\n"
            "Unconnected directory inode 54 (was in /)\n"
            "Connect to /lost+found? yes\n"
            "Relocating block #123\n"
        )
        reasons = fsck_gate.detect_lossy_reasons(t2_like)
        self.assertTrue(any("lost+found" in r for r in reasons), reasons)
        self.assertTrue(any("salvaged" in r for r in reasons), reasons)
        self.assertTrue(any("relocated" in r for r in reasons), reasons)
        s3_like = (
            "Pass 5: Checking group summary information\n"
            "Free blocks count wrong (257379, counted=257328).\nFix? yes\n"
            "Inode bitmap differences:  +56\nFix? yes\n"
        )
        self.assertEqual(fsck_gate.detect_lossy_reasons(s3_like), [])

    def test_preflight_errors_and_missing_tool(self):
        rec = _record("missing", "auto", fsck_gate.check_and_repair(
            str(self.td / "nope.raw"), mode="auto", log_dir=str(self.td / "logs")))
        self.assertEqual(rec["status"], "failed")
        self.assertIn("cannot stat", rec["before"]["summary"])

        link = self.td / "link.raw"
        link.symlink_to(self.healthy)
        rec = _record("symlink", "auto", fsck_gate.check_and_repair(
            str(link), mode="auto", log_dir=str(self.td / "logs")))
        self.assertEqual(rec["status"], "failed")
        self.assertIn("not a regular file", rec["before"]["summary"])
        self.assertFalse(fsck_gate.validate_fsck_record(rec)[0])

        rec = _record("healthy", "bogus", fsck_gate.check_and_repair(
            str(self.healthy), mode="bogus", log_dir=str(self.td / "logs")))
        self.assertEqual(rec["status"], "failed")
        self.assertIn("invalid mode", rec["before"]["summary"])

        with mock.patch.dict(os.environ, {"CUBEMIGRATE_E2FSCK": "/nonexistent/e2fsck"}):
            rec = _record("healthy", "auto", fsck_gate.check_and_repair(
                str(self.healthy), mode="auto", log_dir=str(self.td / "logs")))
        self.assertEqual(rec["status"], "failed")
        self.assertIn("not found", rec["before"]["summary"])
        self.assertFalse(fsck_gate.validate_fsck_record(rec)[0])


class ValidateRecordTests(unittest.TestCase):
    SHA_A = "a" * 64
    SHA_B = "b" * 64

    def _clean(self, **over):
        rec = {
            "status": "clean",
            "before": {"rc": 0, "summary": "clean"},
            "after": None,
            "repaired": False,
            "sha256_before": self.SHA_A,
            "sha256_after": self.SHA_A,
            "tool": "e2fsck",
            "log": "inline",
        }
        rec.update(over)
        return rec

    def _repaired(self, **over):
        rec = {
            "status": "repaired",
            "before": {"rc": 4, "summary": "errors"},
            "after": {"rc": 0, "summary": "clean"},
            "repaired": True,
            "sha256_before": self.SHA_A,
            "sha256_after": self.SHA_B,
            "tool": "e2fsck",
            "log": "inline",
        }
        rec.update(over)
        return rec

    def test_positive(self):
        self.assertEqual(fsck_gate.validate_fsck_record(self._clean()), (True, "clean"))
        self.assertEqual(fsck_gate.validate_fsck_record(self._repaired()), (True, "repaired"))
        # Old records without lossy fields stay compatible.
        self.assertEqual(fsck_gate.validate_fsck_record(self._repaired(lossy=False)), (True, "repaired"))
        lossy = self._repaired(lossy=True, lossy_reasons=["lost+found referenced"])
        ok, reason = fsck_gate.validate_fsck_record(lossy)
        self.assertFalse(ok)
        self.assertIn("lossy", reason)
        ok, reason = fsck_gate.validate_fsck_record(dict(lossy, accepted_lossy=True))
        self.assertTrue(ok, reason)
        self.assertIn("lost+found", reason)

    def test_negative_statuses(self):
        quarantined = self._clean(status="quarantined", before={"rc": 4, "summary": "bad"})
        ok, reason = fsck_gate.validate_fsck_record(quarantined)
        self.assertFalse(ok)
        self.assertIn("quarantined", reason)
        failed = self._clean(status="failed", before={"rc": 8, "summary": "boom"})
        ok, reason = fsck_gate.validate_fsck_record(failed)
        self.assertFalse(ok)
        self.assertIn("failed", reason)

    def test_negative_malformed_and_inconsistent(self):
        cases = [
            None,
            "clean",
            {},
            {"status": "bogus"},
            self._clean(tool="fsck"),
            self._clean(before="x"),
            self._clean(before={"rc": True, "summary": "x"}),
            self._clean(before={"rc": 0}),
            self._clean(after={"rc": 0, "summary": "clean"}),
            self._clean(repaired=True),
            self._clean(before={"rc": 4, "summary": "bad"}),
            self._clean(sha256_before="xyz"),
            self._clean(sha256_before=self.SHA_A, sha256_after=self.SHA_B),
            self._repaired(before={"rc": 0, "summary": "clean"}),
            self._repaired(repaired=False),
            self._repaired(after=None),
            self._repaired(after={"rc": 4, "summary": "still bad"}),
            self._repaired(sha256_after=""),
            self._repaired(log=None),
            self._repaired(sha256_after=self.SHA_A),
            self._repaired(lossy="yes"),
            self._repaired(lossy=[], accepted_lossy=False),
            self._repaired(lossy=True, accepted_lossy=False),
            self._repaired(accepted_lossy=True),
            self._clean(lossy=True),
            self._clean(accepted_lossy=True),
        ]
        for rec in cases:
            ok, reason = fsck_gate.validate_fsck_record(rec)
            self.assertFalse(ok, f"expected invalid: {rec!r}")
            self.assertTrue(reason)


def tearDownModule():
    if RESULTS_DIR:
        os.makedirs(RESULTS_DIR, exist_ok=True)
        with open(os.path.join(RESULTS_DIR, "results.json"), "w", encoding="utf-8") as f:
            json.dump(RESULTS, f, ensure_ascii=False, indent=2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
