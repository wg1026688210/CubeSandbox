import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

import helpers as H  # noqa: F401
import metadata as M
from common import MigrateError


class TestMetadata(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.tmp = Path(self.td.name)

    def tearDown(self):
        self.td.cleanup()

    def test_copy_metadata_dir_ok(self):
        src = self.tmp / "src"
        H.write_metadata_source(src, snapshot_id="tpl-x")
        dst = self.tmp / "dst"
        cat = M.copy_metadata_dir(src, dst)
        self.assertEqual(cat["kind"], "template")
        for rel in ("metadata.json", "snapshot/config.json", "snapshot/state.json", "catalog.json"):
            self.assertTrue((dst / rel).is_file())
            self.assertEqual((src / rel).read_bytes(), (dst / rel).read_bytes())

    def test_scan_rejects_symlink_fifo_oversize(self):
        src = self.tmp / "src"
        H.write_metadata_source(src)
        os_link = src / "leak"
        os_link.symlink_to("/etc/hostname")
        with self.assertRaisesRegex(MigrateError, "symlink"):
            M.scan_metadata_tree(src)
        os_link.unlink()
        fifo = src / "pipe"
        os.mkfifo(fifo)
        with self.assertRaisesRegex(MigrateError, "non-regular"):
            M.scan_metadata_tree(src)
        fifo.unlink()
        with self.assertRaisesRegex(MigrateError, "very large"):
            M.scan_metadata_tree(src, max_file_bytes=10)

    def test_copy_rejects_missing_required_and_pause(self):
        src = self.tmp / "missing"
        H.write_metadata_source(src)
        (src / "snapshot" / "state.json").unlink()
        with self.assertRaisesRegex(MigrateError, "snapshot/state.json"):
            M.copy_metadata_dir(src, self.tmp / "dst1")
        src2 = self.tmp / "pause"
        H.write_metadata_source(src2, catalog_kind="pause_snapshot")
        with self.assertRaisesRegex(MigrateError, "pause_snapshot"):
            M.copy_metadata_dir(src2, self.tmp / "dst2")

    def test_debugfs_extract(self):
        src = self.tmp / "src"
        H.write_metadata_source(src, snapshot_id="snap-test")
        img = self.tmp / "meta.img"
        H.make_ext4_image(src, img)
        dst = self.tmp / "out"
        cat = M.extract_metadata_raw(img, dst)
        self.assertEqual(cat["snapshot_id"], "snap-test")
        for rel in ("catalog.json", "metadata.json", "snapshot/config.json", "snapshot/state.json"):
            self.assertEqual((src / rel).read_bytes(), (dst / rel).read_bytes())

    def test_debugfs_rejects_symlink_in_image(self):
        src = self.tmp / "src"
        H.write_metadata_source(src)
        (src / "leak").symlink_to("/etc/hostname")
        img = self.tmp / "meta.img"
        H.make_ext4_image(src, img)
        dst = self.tmp / "out"
        with self.assertRaisesRegex(MigrateError, "symlink"):
            M.extract_metadata_raw(img, dst)
        self.assertFalse(dst.exists())

    def test_debugfs_rejects_fifo_in_image(self):
        src = self.tmp / "src"
        H.write_metadata_source(src)
        try:
            os_fifo = src / "pipe"
            import os
            os.mkfifo(os_fifo)
        except (OSError, AttributeError):
            self.skipTest("mkfifo unavailable")
        img = self.tmp / "meta.img"
        H.make_ext4_image(src, img)
        with self.assertRaisesRegex(MigrateError, "FIFO|non-regular|special"):
            M.extract_metadata_raw(img, self.tmp / "out")

    def test_debugfs_missing_state_rejected(self):
        src = self.tmp / "src"
        H.write_metadata_source(src)
        (src / "snapshot" / "state.json").unlink()
        img = self.tmp / "meta.img"
        H.make_ext4_image(src, img)
        with self.assertRaisesRegex(MigrateError, "missing required metadata file"):
            M.extract_metadata_raw(img, self.tmp / "out")

    def test_loop_fallback_injected(self):
        src = self.tmp / "src"
        H.write_metadata_source(src)
        img = self.tmp / "meta.img"
        H.make_ext4_image(src, img)
        calls = []

        class FakeMountRunner:
            def run(self, args, check=True, timeout=None, input_text=None):
                calls.append(list(args))
                if args[0] == "mount":
                    mnt = Path(args[-1])
                    if mnt.exists():
                        shutil.rmtree(mnt)
                    shutil.copytree(src, mnt)
                    return SimpleNamespace(returncode=0, stdout="", stderr="")
                if args[0] == "umount":
                    return SimpleNamespace(returncode=0, stdout="", stderr="")
                raise AssertionError(args)

        old = M._debugfs_bin
        M._debugfs_bin = lambda: None
        try:
            dst = self.tmp / "out"
            cat = M.extract_metadata_raw(img, dst, runner=FakeMountRunner())
        finally:
            M._debugfs_bin = old
        self.assertEqual(cat["snapshot_id"], "tpl-x")
        self.assertEqual(calls[0][:3], ["mount", "-o", "ro,loop,noload"])
        self.assertEqual(calls[-1][0], "umount")
        self.assertTrue((dst / "snapshot" / "state.json").is_file())


if __name__ == "__main__":
    unittest.main()
