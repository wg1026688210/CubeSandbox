import hashlib
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import helpers as H  # noqa: F401
from artifact import fetch_artifact
from common import MigrateError
from stores import S3Store


class _Handler(BaseHTTPRequestHandler):
    routes = {}

    def do_GET(self):
        body = self.routes.get(self.path.split("?")[0])
        if body is None:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class TestArtifact(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.tmp = Path(self.td.name)
        self.data = b"artifact-bytes" * 512
        self.row = {
            "artifact_id": "rfs-1", "ext4_sha256": hashlib.sha256(self.data).hexdigest(),
            "ext4_size_bytes": len(self.data), "download_token": "secret-tok",
            "object_key": "rfs-1.ext4",
        }
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self.server.server_address[1]
        _Handler.routes = {
            "/artifact/rfs-1": self.data,
            "/testbucket/rfs-1.ext4": self.data,
        }
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.td.cleanup()

    def test_file_source_ok_and_symlink_rejected(self):
        src_dir = self.tmp / "art"
        src_dir.mkdir()
        f = src_dir / "rfs-1.ext4"
        f.write_bytes(self.data)
        cfg = H.make_config({"artifact": {"source": "file", "dir": str(src_dir)}})
        dest = self.tmp / "out" / "artifact.ext4"
        sha, size, plan = fetch_artifact(self.row, "tpl-1", dest, cfg)
        self.assertEqual(sha, self.row["ext4_sha256"])
        self.assertEqual(size, len(self.data))
        self.assertEqual(plan["mode"], "file")
        self.assertEqual(dest.read_bytes(), self.data)
        link = src_dir / "link.ext4"
        link.symlink_to(f)
        row2 = dict(self.row, artifact_id="link")
        with self.assertRaisesRegex(MigrateError, "regular non-symlink"):
            fetch_artifact(row2, "tpl-1", self.tmp / "out2.ext4", cfg)

    def test_http_url_source(self):
        cfg = H.make_config({"artifact": {
            "source": "url",
            "url_template": f"http://127.0.0.1:{self.port}/artifact/{{artifact_id}}?token={{token}}",
        }})
        dest = self.tmp / "artifact.ext4"
        sha, size, plan = fetch_artifact(self.row, "tpl-1", dest, cfg)
        self.assertEqual(sha, self.row["ext4_sha256"])
        self.assertIn("<redacted>", plan["url_masked"])
        self.assertNotIn("secret-tok", str(plan))
        self.assertEqual(dest.read_bytes(), self.data)

    def test_s3_source_with_sigv4(self):
        store = S3Store(f"http://127.0.0.1:{self.port}", "testbucket",
                        access_key="AK", secret_key="SK")
        seen = []
        orig = store._signed_request

        def spy(key):
            req = orig(key)
            seen.append(req)
            return req

        store._signed_request = spy
        cfg = H.make_config({"artifact": {"source": "s3"}})
        dest = self.tmp / "artifact.ext4"
        sha, size, plan = fetch_artifact(self.row, "tpl-1", dest, cfg, object_store=store)
        self.assertEqual(plan["mode"], "s3")
        self.assertEqual(sha, self.row["ext4_sha256"])
        self.assertEqual(dest.read_bytes(), self.data)
        self.assertTrue(seen[0].full_url.endswith("/testbucket/rfs-1.ext4"))
        self.assertTrue(seen[0].headers["Authorization"].startswith("AWS4-HMAC-SHA256 Credential=AK/"))
        self.assertIn("x-amz-content-sha256", {k.lower() for k in seen[0].headers})

    def test_mismatch_and_missing(self):
        src_dir = self.tmp / "art"
        src_dir.mkdir()
        (src_dir / "rfs-1.ext4").write_bytes(self.data + b"x")
        cfg = H.make_config({"artifact": {"source": "file", "dir": str(src_dir)}})
        dest = self.tmp / "out" / "artifact.ext4"
        with self.assertRaisesRegex(MigrateError, "sha256 mismatch"):
            fetch_artifact(self.row, "tpl-1", dest, cfg)
        self.assertFalse(dest.exists())
        self.assertFalse(dest.with_name(dest.name + ".partial").exists())
        (src_dir / "rfs-1.ext4").unlink()
        with self.assertRaisesRegex(MigrateError, "not found"):
            fetch_artifact(self.row, "tpl-1", dest, cfg)

    def test_http_error_no_secret_leak(self):
        cfg = H.make_config({"artifact": {
            "source": "url",
            "url_template": f"http://127.0.0.1:{self.port}/missing/{{artifact_id}}?token={{token}}",
        }})
        with self.assertRaises(MigrateError) as ctx:
            fetch_artifact(self.row, "tpl-1", self.tmp / "x.ext4", cfg)
        self.assertNotIn("secret-tok", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
