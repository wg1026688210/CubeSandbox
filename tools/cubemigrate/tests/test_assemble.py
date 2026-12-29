import hashlib
import io
import os
import tempfile
import unittest
from pathlib import Path

import helpers as H  # noqa: F401
from assemble import (
    DictStore, DirStore, ManifestError, ObjectError, assemble, assemble_to_file,
    crc32c_raw, validate_manifest,
)


class TestCrcAndValidate(unittest.TestCase):
    def test_crc32c_raw_vector(self):
        # RFC 3720 standard needs init/final xor; SPDK returns raw register
        self.assertEqual(crc32c_raw(b"123456789", 0xFFFFFFFF) ^ 0xFFFFFFFF, 0xE3069283)
        import base64
        self.assertEqual(crc32c_raw(base64.b64decode("DAA=")), 3550388836)

    def test_ref_v2_partial_and_holes(self):
        chunks = [b"A" * 4096, None, b"B" * 1500, None, b"C" * 1]
        m, objs = H.build_ref_manifest(chunks, 4096)
        v = validate_manifest(m)
        self.assertEqual(v["layout"], "ref")
        self.assertEqual(v["num_chunks"], 5)
        out = io.BytesIO()
        stats = assemble(m, DictStore(objs), out)
        expected = H.raw_expected(chunks, 4096)
        self.assertEqual(out.getvalue(), expected)
        self.assertEqual(stats["sha256"], hashlib.sha256(expected).hexdigest())
        self.assertEqual(stats["present"], 3)
        self.assertEqual(stats["holes"], 2)

    def test_sparse_matches_dense_output(self):
        chunks = [b"A" * 4096, None, b"B" * 4096, None]
        m, objs = H.build_ref_manifest(chunks, 4096)
        expected = H.raw_expected(chunks, 4096)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "out.raw"
            with open(p, "wb") as f:
                stats = assemble(m, DictStore(objs), f, sparse=True)
            self.assertEqual(p.read_bytes(), expected)
            self.assertEqual(p.stat().st_size, len(expected))
            self.assertEqual(stats["sha256"], hashlib.sha256(expected).hexdigest())

    def test_ref_v3_srcs(self):
        chunks = [b"A" * 4096, None, b"B" * 2048, b"C" * 4096]
        m, objs = H.build_ref_manifest(
            chunks, 4096, version=3,
            prefix="base", srcs=[{"prefix": "derived-1"}],
            src_indices=[0, 1, 1], uuid_seed="v3")
        v = validate_manifest(m)
        self.assertEqual(v["version"], 3)
        self.assertIn("base/data/", " ".join(objs.keys()) + " ")
        self.assertTrue(any(k.startswith("derived-1/data/") for k in objs))
        out = io.BytesIO()
        assemble(m, DictStore(objs), out)
        self.assertEqual(out.getvalue(), H.raw_expected(chunks, 4096))

    def test_dense_v2(self):
        chunks = [b"A" * 4096, None, b"B" * 4096, None]
        m, objs = H.build_dense_manifest(chunks, 4096)
        v = validate_manifest(m)
        self.assertEqual(v["layout"], "dense")
        out = io.BytesIO()
        assemble(m, DictStore(objs), out)
        self.assertEqual(out.getvalue(), H.raw_expected(chunks, 4096))

    def test_bad_crc_rejected(self):
        m, _ = H.build_ref_manifest([b"A" * 4096], 4096)
        m["crc32c"] ^= 1
        with self.assertRaisesRegex(ManifestError, "crc mismatch"):
            validate_manifest(m)

    def test_bad_present_bitmap_rejected(self):
        m, _ = H.build_ref_manifest([b"A" * 4096, None], 4096)
        m["present_chunks"] = 2
        with self.assertRaisesRegex(ManifestError, "popcount"):
            validate_manifest(m)

    def test_bad_version_and_layout(self):
        m, _ = H.build_ref_manifest([b"A" * 4096], 4096)
        m["version"] = 1
        with self.assertRaisesRegex(ManifestError, "version 1"):
            validate_manifest(m)
        m, _ = H.build_ref_manifest([b"A" * 4096], 4096)
        m["layout"] = "weird"
        with self.assertRaisesRegex(ManifestError, "layout"):
            validate_manifest(m)

    def test_dense_with_refs_rejected(self):
        m, _ = H.build_dense_manifest([b"A" * 4096], 4096)
        m["refs"] = "AAAA"
        with self.assertRaisesRegex(ManifestError, "dense manifest carries a ref"):
            validate_manifest(m)

    def test_partial_zero_rejected(self):
        m, _ = H.build_ref_manifest([b"A" * 100], 4096)
        # valid_bytes 0 in partials while present full bit cleared
        import base64, struct
        m["partials"] = base64.b64encode(struct.pack("<I", 0)).decode()
        # fix crc for the new partials to hit the partial range validation first
        present = H._bitmap([0], 1)
        full = H._bitmap([], 1)
        refs = base64.b64decode(m["refs"])
        crc = crc32c_raw(present, 0)
        crc = crc32c_raw(full, crc)
        crc = crc32c_raw(refs, crc)
        crc = crc32c_raw(struct.pack("<I", 0), crc)
        m["crc32c"] = crc
        with self.assertRaisesRegex(ManifestError, "valid_bytes 0"):
            validate_manifest(m)

    def test_missing_object(self):
        chunks = [b"A" * 4096, None, b"B" * 4096]
        m, objs = H.build_ref_manifest(chunks, 4096)
        objs.pop(sorted(objs)[0])
        with self.assertRaisesRegex(ObjectError, "missing chunk object"):
            assemble(m, DictStore(objs), io.BytesIO())

    def test_short_object(self):
        chunks = [b"A" * 4096, b"B" * 4096]
        m, objs = H.build_ref_manifest(chunks, 4096)
        k = sorted(objs)[0]
        objs[k] = objs[k][:10]
        with self.assertRaisesRegex(ObjectError, "need 4096"):
            assemble(m, DictStore(objs), io.BytesIO())

    def test_dense_wrong_len(self):
        chunks = [b"A" * 4096]
        m, objs = H.build_dense_manifest(chunks, 4096)
        k = next(iter(objs))
        objs[k] = objs[k][:100]
        with self.assertRaisesRegex(ObjectError, "want 4096"):
            assemble(m, DictStore(objs), io.BytesIO())

    def test_dir_store_layouts(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "cube-s3lvol" / "p" / "data").mkdir(parents=True)
            (root / "cube-s3lvol" / "p" / "data" / "u").write_bytes(b"bucket-layout")
            (root / "flat" / "key").parent.mkdir(parents=True)
            (root / "flat" / "key").write_bytes(b"flat-layout")
            ds = DirStore(root, bucket="cube-s3lvol")
            self.assertEqual(ds.get("p/data/u"), b"bucket-layout")
            self.assertEqual(ds.get("flat/key"), b"flat-layout")
            with self.assertRaises(ObjectError):
                ds.get("../escape")
            target = root / "outside"
            target.write_bytes(b"secret")
            try:
                os.symlink(target, root / "link")
            except OSError:
                pass
            else:
                with self.assertRaises(KeyError):
                    ds.get("link")
            with self.assertRaises(KeyError):
                ds.get("nope")


if __name__ == "__main__":
    unittest.main()
