import json
import tempfile
import unittest
from pathlib import Path

import helpers as H  # noqa: F401
from common import MigrateError, collect_secrets, sha256_file
from inventory import annotate_inventory, run_inventory
from source_builder import (
    build_artifact_manifest, build_source_json, component_versions_from,
)
from stores import S3lvolClient, read_blockdev


class FakeRunner:
    def __init__(self, write_bytes=b"dd-bytes"):
        self.calls = []
        self.write_bytes = write_bytes

    def run(self, args, check=True, timeout=None, input_text=None):
        self.calls.append(list(args))
        if args[0] == "dd":
            out = [a[3:] for a in args if str(a).startswith("of=")][0]
            Path(out).write_bytes(self.write_bytes)
        return type("P", (), {"returncode": 0, "stdout": "", "stderr": ""})()


class TestInventory(unittest.TestCase):
    def test_annotate_source_kind_from_table_not_catalog(self):
        inv = {
            "templates": [{"template_id": "tpl-a", "kind": "template", "status": "READY",
                           "display_name": "x"}],
            "snapshots": [
                {"snapshot_id": "snap-a", "status": "READY"},
                {"snapshot_id": "snap-b", "status": "CREATING"},
            ],
            "pause_snapshots": [{"snapshot_id": "snap-pause", "backend": "s3"}],
            "replicas": [], "artifacts": [], "placements": [],
        }
        out = annotate_inventory(inv)
        self.assertEqual(out["templates"][0]["source_kind"], "template")
        self.assertEqual(out["templates"][0]["target_kind"], "template")
        self.assertTrue(out["templates"][0]["migratable"])
        self.assertEqual(out["snapshots"][0]["source_kind"], "runtime_snapshot")
        self.assertEqual(out["snapshots"][0]["target_kind"], "snapshot")
        self.assertTrue(out["snapshots"][0]["migratable"])
        self.assertFalse(out["snapshots"][1]["migratable"])
        self.assertIn("CREATING", out["snapshots"][1]["unsupported_reason"])
        pause = out["pause_snapshots"][0]
        self.assertEqual(pause["source_kind"], "pause_snapshot")
        self.assertFalse(pause["migratable"])
        self.assertEqual(pause["target_kind"], "")
        self.assertEqual(len(out["unsupported"]), 2)

    def test_inventory_from_fixture_json(self):
        raw = {
            "templates": [{"template_id": "tpl-x", "status": "READY", "kind": "template"}],
            "t_cube_snapshot": {"rows": [{"snapshot_id": "snap-x", "status": "READY"}]},
            "pause_snapshots": [], "replicas": [], "artifacts": [], "placements": [],
        }
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "inv.json"
            p.write_text(json.dumps(raw))
            cfg = H.make_config({"inventory_json": str(p)})
            out = run_inventory(cfg)
        self.assertEqual(out["_summary"]["templates"], 1)
        self.assertEqual(out["_summary"]["snapshots"], 1)
        self.assertFalse(out["s3lvol"]["available"])

    def test_inventory_mysql_and_s3lvol_mock(self):
        calls = []

        def query_fn(sql):
            calls.append(sql)
            if "t_cube_template_definition" in sql and "SELECT *" in sql and "replica" not in sql and "artifact" not in sql:
                return [{"template_id": "tpl-a", "status": "READY", "kind": "template"}]
            if "FROM t_cube_snapshot" in sql and "SELECT * FROM t_cube_snapshot " in sql:
                return [{"snapshot_id": "snap-a", "status": "READY"}]
            return []

        class Rpc:
            def list_lvstores(self):
                return [{"lvs_name": "rcow-1", "lvols": []}]
            def list_exports(self):
                return [{"snapshot": "tpl-tpl-a-rootfs", "export_uuid": "u1"}]

        cfg = H.make_config({"mysql": {"dsn": "u:p@127.0.0.1:3306/db"}})
        out = run_inventory(cfg, query_fn=query_fn, s3lvol_client=Rpc())
        self.assertEqual(len(calls), 6)
        self.assertEqual(out["templates"][0]["source_kind"], "template")
        self.assertTrue(out["s3lvol"]["available"])
        self.assertEqual(out["s3lvol"]["exports"][0]["export_uuid"], "u1")

    def test_inventory_requires_source(self):
        cfg = H.make_config({})
        with self.assertRaisesRegex(MigrateError, "no inventory source"):
            run_inventory(cfg)

    def test_inventory_redacts_secrets_by_default(self):
        raw = {
            "templates": [{
                "template_id": "tpl-a", "status": "READY", "kind": "template",
                "request_json": json.dumps({
                    "annotations": {
                        "cube.master.rootfs.artifact.token": "old-tok-12345",
                        "cube.master.rootfs.artifact.url":
                            "http://old/cube/template/artifact/download?artifact_id=rfs-a&token=old-tok-12345",
                    },
                    "containers": [{"image": {"annotations": {
                        "cube.master.rootfs.artifact.token": "old-tok-12345"}}}],
                }),
            }],
            "snapshots": [], "pause_snapshots": [], "replicas": [],
            "artifacts": [{
                "artifact_id": "rfs-a", "download_token": "old-tok-12345",
                "artifact_url":
                    "http://minio/cube-volumes/rfs-a.ext4?X-Amz-Signature=sig-abc-123456&X-Amz-Credential=cred-xyz&X-Amz-Security-Token=sec-abc",
            }],
            "placements": [],
        }
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "inv.json"
            p.write_text(json.dumps(raw))
            cfg = H.make_config({"inventory_json": str(p)})
            out = run_inventory(cfg)
            self.assertTrue(out["redaction"]["applied"])
            # redaction must keep embedded request_json parseable
            self.assertTrue(json.loads(out["templates"][0]["request_json"]))
            text = json.dumps(out)
            for secret in ("old-tok-12345", "sig-abc-123456", "cred-xyz", "sec-abc"):
                self.assertNotIn(secret, text)
            raw_out = run_inventory(cfg, redact=False)
            self.assertFalse(raw_out["redaction"]["applied"])
            raw_text = json.dumps(raw_out)
            self.assertIn("old-tok-12345", raw_text)
            self.assertIn("sig-abc-123456", raw_text)
            # unredacted output still parses/export-usable shape
            self.assertEqual(raw_out["templates"][0]["source_kind"], "template")


class TestS3lvolClient(unittest.TestCase):
    def test_list_exports_parses_json_string(self):
        reply = json.dumps([
            {"lvs_name": "rcow-1", "snapshot": "tpl-tpl-a-rootfs",
             "export_uuid": "u1", "layout": "ref"},
            {"lvs_name": "rcow-1", "snapshot": "s3-meta-tpl-a-snap",
             "export_uuid": "u2", "layout": "dense"},
        ])
        methods = []

        def rpc_fn(method, params):
            methods.append(method)
            if method == "rcow_get_exports":
                return reply
            raise AssertionError(method)

        client = S3lvolClient(rpc_fn=rpc_fn)
        exports = client.list_exports()
        self.assertIsInstance(exports, list)
        self.assertEqual(len(exports), 2)
        self.assertEqual(client.find_export_uuid("tpl-tpl-a-rootfs", exports=exports), "u1")
        self.assertEqual(client.ensure_export("tpl-tpl-a-rootfs", exports=exports), "u1")
        self.assertNotIn("rcow_export_snapshot", methods)

    def test_list_exports_parses_dict_envelope_string(self):
        reply = json.dumps({"exports": [{"snapshot": "vol-a", "export_uuid": "u-a"}]})
        client = S3lvolClient(rpc_fn=lambda m, p: reply)
        self.assertEqual(client.find_export_uuid("vol-a"), "u-a")
        client2 = S3lvolClient(rpc_fn=lambda m, p: {"exports": [
            {"snapshot": "vol-b", "export_uuid": "u-b"}]})
        self.assertEqual(client2.find_export_uuid("vol-b"), "u-b")

    def test_ensure_export_existing_and_poll(self):
        methods = []

        def rpc_fn(method, params):
            methods.append((method, params))
            if method == "rcow_get_exports":
                return [{"snapshot": "vol-existing", "export_uuid": "u-existing"}]
            if method == "rcow_export_snapshot":
                return "u-new"
            if method == "rcow_get_snapshot_status":
                return {"export_status": "DONE"}
            raise AssertionError(method)

        client = S3lvolClient(rpc_fn=rpc_fn)
        self.assertEqual(client.ensure_export("vol-existing"), "u-existing")
        self.assertEqual(client.ensure_export("vol-new", exports=client.list_exports()), "u-new")
        self.assertIn(("rcow_export_snapshot", {"snapshot_name": "vol-new"}), methods)
        self.assertIn(("rcow_get_snapshot_status", {"export_uuid": "u-new"}), methods)

    def test_ensure_export_poll_timeout(self):
        sleeps = []

        def rpc_fn(method, params):
            if method == "rcow_export_snapshot":
                return {"export_uuid": "u"}
            if method == "rcow_get_snapshot_status":
                return {"export_status": "INPROGRESS"}
            return []

        client = S3lvolClient(rpc_fn=rpc_fn, poll_timeout=0.01, poll_interval=0.01,
                              sleep=lambda s: sleeps.append(s))
        with self.assertRaisesRegex(MigrateError, "not DONE"):
            client.ensure_export("vol", exports=[])

    def test_blockdev_read_and_deactivate(self):
        events = []

        def rpc_fn(method, params):
            events.append(method)
            if method == "rcow_active_bdev":
                return {"device_name": params["device_name"], "nsid": 1}
            if method == "rcow_get_bdev":
                return {"device_name": params["device_name"], "device_path": "/dev/nvme0n1"}
            if method == "rcow_deactive_bdev":
                return "OK"
            raise AssertionError(method)

        client = S3lvolClient(rpc_fn=rpc_fn)
        runner = FakeRunner(b"readonly-image")
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "x.raw"
            read_blockdev("tpl-snap-a-rootfs", out, client, runner)
            self.assertEqual(out.read_bytes(), b"readonly-image")
        self.assertEqual(events, ["rcow_active_bdev", "rcow_get_bdev", "rcow_deactive_bdev"])
        dd = [c for c in runner.calls if c[0] == "dd"][0]
        self.assertIn("if=/dev/nvme0n1", dd)
        self.assertIn("iflag=fullblock", dd)
        self.assertFalse(any("conv=" in a or a.startswith("oflag") for a in dd))

    def test_blockdev_invalid_device_path_and_always_deactivates(self):
        events = []

        def rpc_fn(method, params):
            events.append(method)
            if method == "rcow_get_bdev":
                return {"device_path": "/tmp/not-a-device"}
            return {}

        client = S3lvolClient(rpc_fn=rpc_fn)
        with self.assertRaisesRegex(MigrateError, "invalid/empty device_path"):
            read_blockdev("vol", "/tmp/x.raw", client, FakeRunner())
        self.assertEqual(events[-1], "rcow_deactive_bdev")


class TestSourceBuilder(unittest.TestCase):
    def base_rows(self):
        artifact = {
            "artifact_id": "rfs-1", "ext4_sha256": "a" * 64, "ext4_size_bytes": 4096,
            "template_spec_fingerprint": "fp", "source_image_ref": "ref",
            "source_image_digest": "dig", "writable_layer_size": "1G",
            "image_config_json": "{}", "generated_request_json": "{}",
            "download_token": "tok-secret-123",
            "artifact_url": "http://old/x?token=tok-secret-123&X-Amz-Signature=sigsecret",
        }
        req = {
            "requestID": "", "containers": [{"image": {"annotations": {
                "cube.master.rootfs.artifact.url": "http://old/x?token=tok-secret-123",
                "cube.master.rootfs.artifact.token": "tok-secret-123",
                "keep": "yes",
            }}}],
            "annotations": {
                "cube.master.rootfs.artifact.sha256": "a" * 64,
                "cube.master.rootfs.artifact.size_bytes": "4096",
                "cube.master.rootfs.artifact.direct_url": "http://old/direct?token=tok-secret-123",
                "cube.master.rootfs.artifact.id": "rfs-1",
            },
            "backend": "s3",
        }
        catalog = {
            "spec_dir": "2C2000M", "kind": "runtime_snapshot",
            "component_versions": {k: "v0.7.2" for k in
                                   ("cube-agent", "cube-image", "cube-kernel-scf", "cube-shim")},
            "envd_init_hash": "hash1",
        }
        row = {
            "template_id": "tpl-1", "instance_type": "cubebox", "version": "v2",
            "status": "READY", "kind": "template", "display_name": "good-name",
            "rootfs_size_bytes_at_snapshot": 8192, "rootfs_artifact_id": "rfs-1",
            "request_json": json.dumps(req),
        }
        replicas = [{"template_id": "tpl-1", "node_id": "n1",
                     "guest_image_version": "img", "agent_version": "ag",
                     "kernel_version": "ke", "shim_version": "sh"}]
        return row, replicas, artifact, catalog

    def test_build_source_json_template_cleans_and_redacts(self):
        row, replicas, artifact, catalog = self.base_rows()
        secrets = collect_secrets([row, artifact])
        src = build_source_json(
            row=row, source_kind="template", source_table="t_cube_template_definition",
            replicas=replicas, artifact_row=artifact, catalog=catalog, metadata_json={},
            export_uuids={"rootfs": "u1"}, fsck_summary={"rootfs": "clean", "before": "rc=0", "after": ""},
            rootfs_size_bytes=8192, memory_size_bytes=4096, secrets=secrets)
        self.assertEqual(src["source_kind"], "template")
        self.assertEqual(src["target_kind"], "template")
        self.assertEqual(src["display_name"], "good-name")
        self.assertEqual(src["alias"], "good-name")
        self.assertEqual(src["mode"], "full")
        self.assertEqual(src["rootfs_capture"], "")
        self.assertEqual(src["catalog_kind_ignored"], "runtime_snapshot")
        ann = src["request_json"]["annotations"]
        self.assertNotIn("cube.master.rootfs.artifact.sha256", ann)
        self.assertNotIn("cube.master.rootfs.artifact.size_bytes", ann)
        self.assertNotIn("cube.master.rootfs.artifact.direct_url", ann)
        self.assertEqual(ann["cube.master.rootfs.artifact.id"], "rfs-1")
        self.assertEqual(src["request_json"]["containers"][0]["image"]["annotations"], {"keep": "yes"})
        self.assertEqual(len(src["request_json_artifact_annotations_cleared"]), 5)
        # secrets must not appear anywhere in source.json
        blob = json.dumps(src)
        self.assertNotIn("tok-secret-123", blob)
        self.assertNotIn("sigsecret", blob)
        self.assertEqual(src["artifact"]["artifact_id"], "rfs-1")
        self.assertEqual(src["artifact"]["sha256"], "a" * 64)
        self.assertEqual(src["fsck"]["rootfs"], "clean")

    def test_build_source_json_no_artifact(self):
        row, replicas, _, catalog = self.base_rows()
        row["rootfs_artifact_id"] = ""
        row["request_json"] = json.dumps({"requestID": "", "annotations": {}})
        src = build_source_json(
            row=row, source_kind="template", source_table="t_cube_template_definition",
            replicas=replicas, artifact_row=None, catalog=catalog, metadata_json={},
            export_uuids={}, fsck_summary={"rootfs": "clean", "before": "", "after": ""},
            rootfs_size_bytes=8192, memory_size_bytes=4096)
        self.assertNotIn("artifact", src)
        self.assertEqual(src["rootfs_artifact_id"], "")

    def test_display_name_rules(self):
        row, replicas, artifact, catalog = self.base_rows()
        kwargs = dict(row=row, source_kind="template", source_table="t_cube_template_definition",
                      replicas=replicas, artifact_row=artifact, catalog=catalog, metadata_json={},
                      export_uuids={}, fsck_summary={"rootfs": "clean"},
                      rootfs_size_bytes=8192, memory_size_bytes=4096)
        for bad in ("Bad_Name", "tpl-x", "snap-y", "-abc", "a" * 65):
            row["display_name"] = bad
            with self.assertRaisesRegex(MigrateError, "invalid display_name"):
                build_source_json(**kwargs)
        # snapshot rules
        row["display_name"] = "snap-bad"
        snap_row = dict(row); snap_row["snapshot_id"] = "snap-1"; snap_row["template_id"] = None
        with self.assertRaisesRegex(MigrateError, "invalid display_name"):
            build_source_json(**{**kwargs, "row": snap_row, "source_kind": "runtime_snapshot",
                                 "source_table": "t_cube_snapshot"})

    def test_bad_kind_prefix_and_pause(self):
        row, replicas, artifact, catalog = self.base_rows()
        base = dict(row=row, source_kind="template", source_table="t_cube_template_definition",
                    replicas=replicas, artifact_row=artifact, catalog=catalog, metadata_json={},
                    export_uuids={}, fsck_summary={"rootfs": "clean"},
                    rootfs_size_bytes=8192, memory_size_bytes=4096)
        with self.assertRaisesRegex(MigrateError, "must start with"):
            build_source_json(**{**base, "row": {**row, "template_id": "snap-1"}})
        with self.assertRaisesRegex(MigrateError, "not migratable"):
            build_source_json(**{**base, "row": {**row, "kind": "pause_snapshot"}})
        with self.assertRaisesRegex(MigrateError, "pause_snapshot"):
            build_source_json(**{**base, "catalog": {**catalog, "kind": "pause_snapshot"}})

    def test_component_versions_and_size_mismatch(self):
        with self.assertRaisesRegex(MigrateError, "missing component versions"):
            component_versions_from({"component_versions": {"cube-agent": "v"}}, [])
        row, replicas, artifact, catalog = self.base_rows()
        with self.assertRaisesRegex(MigrateError, "rootfs_size_bytes_at_snapshot"):
            build_source_json(
                row=row, source_kind="template", source_table="t_cube_template_definition",
                replicas=replicas, artifact_row=artifact, catalog=catalog, metadata_json={},
                export_uuids={}, fsck_summary={"rootfs": "clean"},
                rootfs_size_bytes=4096, memory_size_bytes=4096)
        row2, replicas, artifact, catalog = self.base_rows()
        with self.assertRaisesRegex(MigrateError, "catalog rootfs_size_bytes"):
            build_source_json(
                row=row2, source_kind="template", source_table="t_cube_template_definition",
                replicas=replicas, artifact_row=artifact,
                catalog={**catalog, "rootfs_size_bytes": 4096}, metadata_json={},
                export_uuids={}, fsck_summary={"rootfs": "clean"},
                rootfs_size_bytes=8192, memory_size_bytes=4096)

    def test_artifact_manifest_verify_mismatch(self):
        _, _, artifact, _ = self.base_rows()
        am = build_artifact_manifest(source_id="tpl-1", source_kind="template",
                                     artifact_row=artifact, actual_sha256="a" * 64,
                                     actual_size_bytes=4096, secrets=collect_secrets([artifact]))
        self.assertTrue(am["verified"])
        self.assertNotIn("tok-secret-123", json.dumps(am))
        with self.assertRaisesRegex(MigrateError, "sha256"):
            build_artifact_manifest(source_id="tpl-1", source_kind="template",
                                    artifact_row=artifact, actual_sha256="b" * 64,
                                    actual_size_bytes=4096)
        with self.assertRaisesRegex(MigrateError, "size"):
            build_artifact_manifest(source_id="tpl-1", source_kind="template",
                                    artifact_row=artifact, actual_sha256="a" * 64,
                                    actual_size_bytes=8192)


if __name__ == "__main__":
    unittest.main()
