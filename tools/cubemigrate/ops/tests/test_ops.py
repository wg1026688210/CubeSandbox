import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import ops_helpers as H
import target as T
from common import MigrateError
from preflight import run_preflight
from prepare import run_prepare
from verify import run_verify

OPS_PY = str(Path(__file__).resolve().parents[1] / "ops.py")
TOOL_DIR = str(Path(__file__).resolve().parents[2])


def _clone_cfg(tmp, **ops):
    return H.base_ops_cfg(tmp, **ops)


def _cycle_runner(sizes, check_out="summary status clean issues 0", info_override=None):
    def handler(args, env):
        if "info" in args and "--name" in args:
            vol = args[args.index("--name") + 1]
            if info_override is not None:
                return info_override(vol, args, env)
            if vol not in sizes:
                return {"rc": 1, "stdout": "", "stderr": f"not found: {vol}"}
            return {"rc": 0, "stdout": f"{sizes[vol]}\n", "stderr": ""}
        if "check" in args and "--name" in args:
            out = check_out(vol_name(args)) if callable(check_out) else check_out
            return {"rc": 0, "stdout": out + "\n", "stderr": ""}
        return {"rc": 0, "stdout": "", "stderr": ""}
    return handler


def vol_name(args):
    return args[args.index("--name") + 1]


class PreflightTests(unittest.TestCase):
    def make_env(self, **bundle_kw):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        tmp = Path(td.name)
        bundle = H.build_bundle(tmp, **bundle_kw)
        cfg = _clone_cfg(tmp)
        for sid in ("tpl-000000000000000000000001", "snap-000000000000000000000002"):
            (Path(cfg["ops"]["offline_source_root"]) / "cases" / sid).mkdir(parents=True, exist_ok=True)
        return tmp, bundle, cfg

    def test_preflight_pass_and_dedup_artifact(self):
        tmp, bundle, cfg = self.make_env(template_artifact=True,
                                         snapshot_artifact=True, share_artifact=True)
        report = run_preflight(bundle, cfg, dry_run=False, db=H.SqliteDb())
        self.assertEqual(report["status"], "PASS", report["checks"])
        self.assertEqual(len(report["artifacts"]), 1)
        self.assertEqual(sorted(report["artifacts"][0]["cases"]),
                         ["snap-000000000000000000000002", "tpl-000000000000000000000001"])
        self.assertTrue(report["artifacts"][0]["aligned_2mib"])
        self.assertEqual(report["components_missing"], [])
        names = {c["name"]: c["status"] for c in report["checks"]}
        self.assertEqual(names["bundle_validate"], "PASS")
        self.assertEqual(names["cubestor_service"], "PASS")
        self.assertEqual(names["offline_source_root"], "PASS")
        self.assertEqual(names["target_db"], "PASS")
        self.assertEqual(names["target_api"], "SKIP")

    def test_preflight_dry_run_skips_db_api(self):
        _tmp, bundle, cfg = self.make_env()
        cfg["ops"]["master_url"] = "http://127.0.0.1:8089"
        report = run_preflight(bundle, cfg, dry_run=True)
        self.assertEqual(report["status"], "PASS")
        names = {c["name"]: c["status"] for c in report["checks"]}
        self.assertEqual(names["target_db"], "SKIP")
        self.assertEqual(names["target_api"], "SKIP")

    def test_preflight_missing_component(self):
        tmp, bundle, cfg = self.make_env()
        shim = Path(cfg["ops"]["component_versions_root"]) / "cube-shim" / "v0.7.2"
        shim.rmdir()
        report = run_preflight(bundle, cfg, dry_run=True)
        self.assertEqual(report["status"], "FAIL")
        miss = {(m["component"], m["version"]) for m in report["components_missing"]}
        self.assertIn(("cube-shim", "v0.7.2"), miss)
        cv = [c for c in report["checks"] if c["name"] == "component_versions"][0]
        self.assertEqual(cv["status"], "FAIL")

    def test_preflight_missing_artifact_file(self):
        _tmp, bundle, cfg = self.make_env()
        (bundle / "cases" / "tpl-000000000000000000000001" / "artifact.ext4").unlink()
        report = run_preflight(bundle, cfg, dry_run=True)
        self.assertEqual(report["status"], "FAIL")
        art = {c["name"]: c for c in report["checks"]}["shared_artifacts"]
        self.assertEqual(art["status"], "FAIL")
        self.assertIn("artifact.ext4", art["detail"])

    def test_preflight_bad_bundle(self):
        _tmp, bundle, cfg = self.make_env()
        (bundle / "bundle.json").write_text("{not json")
        report = run_preflight(bundle, cfg, dry_run=True)
        self.assertEqual(report["status"], "FAIL")
        bv = {c["name"]: c for c in report["checks"]}["bundle_validate"]
        self.assertEqual(bv["status"], "FAIL")

    def test_preflight_api_health(self):
        _tmp, bundle, cfg = self.make_env()
        cfg["ops"]["master_url"] = "http://127.0.0.1:8089"
        cfg["ops"]["api_health_url"] = "http://127.0.0.1:8089/health"
        report = run_preflight(bundle, cfg, dry_run=False, db=H.SqliteDb(),
                               http_getter=lambda url, timeout: 200)
        self.assertEqual(report["status"], "PASS")
        names = {c["name"]: c["status"] for c in report["checks"]}
        self.assertEqual(names["target_api"], "PASS")
        report2 = run_preflight(bundle, cfg, dry_run=False, db=H.SqliteDb(),
                                http_getter=lambda url, timeout: 503)
        self.assertEqual(report2["status"], "FAIL")


class PrepareArtifactTests(unittest.TestCase):
    def make_env(self, **bundle_kw):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        tmp = Path(td.name)
        bundle = H.build_bundle(tmp, **bundle_kw)
        cfg = _clone_cfg(tmp)
        return tmp, bundle, cfg

    def _tpl_aid(self):
        return "rfs-0000000000000000000000-aaaaaaaa"

    def _snap_aid(self):
        return "rfs-0000000000000000000000-bbbbbbbb"

    def test_dry_run_plan_no_writes(self):
        _tmp, bundle, cfg = self.make_env()
        db = H.SqliteDb()
        report = run_prepare(bundle, cfg, execute=False)
        self.assertEqual(report["status"], "PASS")
        self.assertTrue(report["dry_run"])
        art = report["artifacts"][0]
        self.assertEqual(art["action"], "dry-run")
        self.assertIn("plan", art)
        self.assertFalse(Path(cfg["ops"]["artifact_dir"]).exists())
        self.assertEqual(db.query("SELECT * FROM t_cube_rootfs_artifact"), [])
        self.assertNotIn("old-source-token-xyz", json.dumps(report))
        self.assertNotIn("oldtok", json.dumps(report))

    def test_execute_fields_and_no_credential_leak(self):
        _tmp, bundle, cfg = self.make_env()
        db = H.SqliteDb()
        cfg["ops"]["master_node_id"] = "node-1"
        cfg["ops"]["master_node_ip"] = "192.168.18.7"
        report = run_prepare(bundle, cfg, execute=True, db=db)
        self.assertEqual(report["status"], "PASS", report)
        art = report["artifacts"][0]
        aid = self._tpl_aid()
        self.assertEqual(art["action"], "created")
        self.assertTrue(art["token_issued"])
        self.assertNotIn("download_token", art)
        dest = Path(art["target_path"])
        self.assertTrue(dest.is_file())
        self.assertEqual(art["artifact_url"], f"blobstore:fs:{aid}.ext4")
        self.assertEqual(art["fingerprint"], f"fp-{aid}")
        rows = db.query("SELECT * FROM t_cube_rootfs_artifact")
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["artifact_id"], aid)
        self.assertEqual(row["status"], "READY")
        self.assertIsNone(row["deleted_at"])
        self.assertEqual(row["gc_deadline"], 0)
        self.assertEqual(row["storage_backend"], "fs")
        self.assertEqual(row["object_key"], f"{aid}.ext4")
        self.assertEqual(row["artifact_url"], f"blobstore:fs:{aid}.ext4")
        self.assertEqual(row["ext4_path"], str(dest))
        self.assertEqual(row["master_node_id"], "node-1")
        self.assertEqual(row["master_node_ip"], "192.168.18.7")
        self.assertEqual(row["ext4_size_bytes"], 2 * 1024 * 1024)
        self.assertEqual(len(row["ext4_sha256"]), 64)
        self.assertNotEqual(row["download_token"], "old-source-token-xyz")
        self.assertTrue(row["download_token"])
        self.assertEqual(row["template_spec_fingerprint"], f"fp-{aid}")
        self.assertNotIn(row["download_token"], json.dumps(report))
        self.assertNotIn("old-source-token-xyz", json.dumps(report))
        grj = json.loads(row["generated_request_json"])
        self.assertEqual(grj["annotations"]["cube.master.rootfs.image.volume"], f"img-{aid}")
        self.assertEqual(grj["annotations"]["cube.master.rootfs.artifact.id"], aid)
        self.assertEqual(grj["annotations"]["other"], "keep")
        self.assertNotIn("cube.master.rootfs.artifact.url", row["generated_request_json"])
        self.assertNotIn("cube.master.rootfs.artifact.token", row["generated_request_json"])
        self.assertNotIn("cube.master.rootfs.artifact.direct_url", row["generated_request_json"])
        pl = db.query("SELECT * FROM t_cube_artifact_node_placement")
        self.assertEqual(len(pl), 1)
        self.assertEqual(pl[0]["node_id"], "cubestor:shared")
        self.assertEqual(pl[0]["deferred_at"], 0)
        self.assertEqual(pl[0]["instance_type"], "cubebox")

    def test_idempotent_second_run_keeps_token(self):
        _tmp, bundle, cfg = self.make_env()
        db = H.SqliteDb()
        run_prepare(bundle, cfg, execute=True, db=db)
        token1 = db.query("SELECT download_token FROM t_cube_rootfs_artifact")[0]["download_token"]
        report = run_prepare(bundle, cfg, execute=True, db=db)
        self.assertEqual(report["status"], "PASS")
        art = report["artifacts"][0]
        self.assertEqual(art["action"], "skipped_existing")
        self.assertFalse(art["token_issued"])
        token2 = db.query("SELECT download_token FROM t_cube_rootfs_artifact")[0]["download_token"]
        self.assertEqual(token1, token2)
        self.assertEqual(len(db.query("SELECT * FROM t_cube_artifact_node_placement")), 1)
        self.assertNotIn(token1, json.dumps(report))

    def test_fingerprint_conflict_regenerates(self):
        _tmp, bundle, cfg = self.make_env()
        db = H.SqliteDb()
        aid = self._tpl_aid()
        db.execute(
            "INSERT INTO t_cube_rootfs_artifact (artifact_id, template_spec_fingerprint, "
            "status, ext4_sha256, ext4_size_bytes, download_token) VALUES (" +
            ", ".join(db.literal(v) for v in (
                "rfs-other", f"fp-{aid}", "READY", "b" * 64, 123, "other-token")) + ")")
        report = run_prepare(bundle, cfg, execute=True, db=db)
        self.assertEqual(report["status"], "PASS", report)
        art = report["artifacts"][0]
        self.assertEqual(art["fingerprint_action"], "regenerated_conflict")
        self.assertIn("rfs-other", art["fingerprint_note"])
        self.assertTrue(art["fingerprint"].startswith(f"offline:{aid}:"))
        rows = db.query(f"SELECT * FROM t_cube_rootfs_artifact WHERE artifact_id = {db.literal(aid)}")
        self.assertEqual(rows[0]["template_spec_fingerprint"], art["fingerprint"])
        other = db.query("SELECT * FROM t_cube_rootfs_artifact WHERE artifact_id = 'rfs-other'")[0]
        self.assertEqual(other["template_spec_fingerprint"], f"fp-{aid}")

    def test_fingerprint_both_conflict_fails_without_upload(self):
        _tmp, bundle, cfg = self.make_env()
        db = H.SqliteDb()
        aid = self._tpl_aid()
        src = json.loads((bundle / "cases" / "tpl-000000000000000000000001" / "source.json").read_text())
        sha = src["artifact"]["sha256"]
        generated = f"offline:{aid}:{sha[:16]}"
        for other_id, fp in (("rfs-other1", f"fp-{aid}"), ("rfs-other2", generated)):
            db.execute(
                "INSERT INTO t_cube_rootfs_artifact (artifact_id, template_spec_fingerprint, "
                "status, ext4_sha256, ext4_size_bytes, download_token) VALUES (" +
                ", ".join(db.literal(v) for v in (other_id, fp, "READY", "c" * 64, 1, "t")) + ")")
        report = run_prepare(bundle, cfg, execute=True, db=db)
        self.assertEqual(report["status"], "FAIL")
        self.assertIn("fingerprint conflict", json.dumps(report))
        self.assertFalse((Path(cfg["ops"]["artifact_dir"]) / f"{aid}.ext4").exists())
        self.assertEqual(len(db.query("SELECT * FROM t_cube_rootfs_artifact")), 2)

    def test_existing_ready_mismatch_fails(self):
        _tmp, bundle, cfg = self.make_env()
        db = H.SqliteDb()
        aid = self._tpl_aid()
        db.execute(
            "INSERT INTO t_cube_rootfs_artifact (artifact_id, template_spec_fingerprint, "
            "status, ext4_sha256, ext4_size_bytes, download_token) VALUES (" +
            ", ".join(db.literal(v) for v in (
                aid, f"fp-{aid}", "READY", "d" * 64, 2097152, "tok")) + ")")
        report = run_prepare(bundle, cfg, execute=True, db=db)
        self.assertEqual(report["status"], "FAIL")
        row = db.query("SELECT * FROM t_cube_rootfs_artifact")[0]
        self.assertEqual(row["download_token"], "tok")
        self.assertEqual(row["ext4_sha256"], "d" * 64)

    def test_only_filters_artifact(self):
        _tmp, bundle, cfg = self.make_env(template_artifact=True, snapshot_artifact=True)
        db = H.SqliteDb()
        snap_aid = self._snap_aid()
        report = run_prepare(bundle, cfg, only=snap_aid, execute=True, db=db)
        self.assertEqual(report["status"], "PASS")
        self.assertEqual([a["artifact_id"] for a in report["artifacts"]], [snap_aid])
        rows = db.query("SELECT artifact_id FROM t_cube_rootfs_artifact")
        self.assertEqual([r["artifact_id"] for r in rows], [snap_aid])
        with self.assertRaises(MigrateError):
            run_prepare(bundle, cfg, only="rfs-missing", execute=False)

    def test_s3_upload_command_layer(self):
        _tmp, bundle, cfg = self.make_env()
        cfg["ops"]["artifact_store"] = "s3"
        cfg["ops"]["s3"] = {"endpoint": "http://minio:9000", "bucket": "cube-volumes",
                            "prefix": "mig", "region": "us-east-1",
                            "access_key": "AK", "secret_key": "SKsecret"}
        cfg["ops"]["s3_upload_cmd"] = ["fake-s3-cp", "{src}", "s3://{bucket}/{key}"]
        calls = []

        def handler(args, env):
            calls.append(list(args))
            return {"rc": 0, "stdout": "", "stderr": ""}
        runner = H.FakeRunner(handler)
        db = H.SqliteDb()
        report = run_prepare(bundle, cfg, execute=True, db=db, runner=runner)
        self.assertEqual(report["status"], "PASS", report)
        aid = self._tpl_aid()
        self.assertEqual(calls[0][2], f"s3://cube-volumes/mig/{aid}.ext4")
        row = db.query("SELECT * FROM t_cube_rootfs_artifact")[0]
        self.assertEqual(row["artifact_url"], f"blobstore:s3:mig/{aid}.ext4")
        self.assertEqual(row["storage_backend"], "s3")
        self.assertEqual(row["object_key"], f"mig/{aid}.ext4")
        self.assertEqual(row["ext4_path"], "")
        self.assertNotIn("SKsecret", json.dumps(report))


class VerifyTests(unittest.TestCase):
    def make_env(self, master_url="http://127.0.0.1:8089"):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        tmp = Path(td.name)
        bundle = H.build_bundle(tmp, template_artifact=True, snapshot_artifact=False)
        cfg = _clone_cfg(tmp, master_url=master_url)
        db = H.SqliteDb()
        from target import converted_target_id
        tpl_src = "tpl-000000000000000000000001"
        snap_src = "snap-000000000000000000000002"
        tpl_target = converted_target_id(tpl_src, "template")
        snap_target = converted_target_id(snap_src, "runtime_snapshot")
        tpl_dir = bundle / "cases" / tpl_src
        src_data = json.loads((tpl_dir / "source.json").read_text())
        art_req = T.artifact_requirement(src_data, tpl_dir)
        H.insert_verified_rows(db, tpl_src, tpl_target, "template", art_req)
        H.insert_verified_rows(db, snap_src, snap_target, "runtime_snapshot", None)
        H.write_target_package(cfg["ops"]["shared_root"], cfg["ops"]["local_root"],
                               tpl_src, tpl_target, "template")
        H.write_target_package(cfg["ops"]["shared_root"], cfg["ops"]["local_root"],
                               snap_src, snap_target, "runtime_snapshot")
        sizes = {
            f"tpl-{tpl_target}-rootfs": 4096,
            f"tpl-{tpl_target}-memory": 4096,
            f"img-{art_req['artifact_id']}": art_req["size_bytes"],
            f"tpl-{snap_target}-rootfs": 4096,
            f"tpl-{snap_target}-memory": 4096,
        }
        runner = H.FakeRunner(_cycle_runner(sizes))
        return {
            "tmp": tmp, "bundle": bundle, "cfg": cfg, "db": db,
            "runner": runner, "tpl_src": tpl_src, "snap_src": snap_src,
            "tpl_target": tpl_target, "snap_target": snap_target,
            "art_req": art_req, "sizes": sizes,
        }

    def _names(self, report):
        out = {}
        for c in report["cases"]:
            for ch in c["checks"]:
                out[ch["name"]] = ch["status"]
        return out

    def test_verify_positive(self):
        env = self.make_env()
        report = run_verify(env["bundle"], env["cfg"], db=env["db"], runner=env["runner"])
        self.assertEqual(report["status"], "PASS", report)
        self.assertEqual(report["summary"], {"pass": 2, "fail": 0})
        names = self._names(report)
        for key in ("row_exists", "backend_cubestor", "row_status_ready",
                    "component_version_annotations", "old_artifact_annotations_cleared",
                    "replica_artifact_matches_row", "target_package", "artifact_row",
                    "artifact_placement_sentinel"):
            self.assertEqual(names[key], "PASS", key)
        for c in report["cases"]:
            vol_checks = [ch for ch in c["checks"] if ch["name"].startswith("volume_")]
            self.assertTrue(vol_checks)
            self.assertTrue(all(ch["status"] == "PASS" for ch in vol_checks))
        snap_case = [c for c in report["cases"] if c["source_id"] == env["snap_src"]][0]
        snap_names = {ch["name"]: ch["status"] for ch in snap_case["checks"]}
        for key in ("remote_status_ready", "mode_full", "display_name"):
            self.assertEqual(snap_names[key], "PASS", key)

    def _assert_fail(self, env, check_name, **kwargs):
        report = run_verify(env["bundle"], env["cfg"], db=env["db"],
                            runner=env["runner"], **kwargs)
        self.assertEqual(report["status"], "FAIL")
        failed_names = {ch["name"] for c in report["cases"]
                        for ch in c["checks"] if ch["status"] == "FAIL"}
        self.assertIn(check_name, failed_names, report)
        return report

    def test_verify_remote_status_pending(self):
        env = self.make_env()
        env["db"].execute(
            f"UPDATE t_cube_snapshot SET remote_status='pending' "
            f"WHERE snapshot_id={env['db'].literal(env['snap_target'])}")
        self._assert_fail(env, "remote_status_ready")

    def test_verify_old_annotation_present(self):
        env = self.make_env()
        rj = H.request_json_ok(env["snap_target"])
        obj = json.loads(rj)
        obj["annotations"]["cube.master.rootfs.artifact.url"] = "http://old/x?token=abc"
        env["db"].execute(
            f"UPDATE t_cube_snapshot SET request_json={env['db'].literal(json.dumps(obj))} "
            f"WHERE snapshot_id={env['db'].literal(env['snap_target'])}")
        self._assert_fail(env, "old_artifact_annotations_cleared")

    def test_verify_missing_component_annotation(self):
        env = self.make_env()
        obj = json.loads(H.request_json_ok(env["tpl_target"], env["art_req"]["artifact_id"]))
        obj["annotations"].pop("cube.master.components.cube-shim.version")
        env["db"].execute(
            f"UPDATE t_cube_template_definition SET request_json={env['db'].literal(json.dumps(obj))} "
            f"WHERE template_id={env['db'].literal(env['tpl_target'])}")
        self._assert_fail(env, "component_version_annotations")

    def test_verify_accepts_explicit_lossy_repair(self):
        env = self.make_env()
        case_dir = env["bundle"] / "cases" / env["tpl_src"]
        rootfs = (case_dir / "rootfs.raw").read_bytes()
        rootfs_sha = hashlib.sha256(rootfs).hexdigest()
        fsck_p = case_dir / "fsck.json"
        fsck = json.loads(fsck_p.read_text())
        fsck.update({
            "status": "repaired", "repaired": True,
            "before": {"rc": 4, "summary": "directory corrupted"},
            "after": {"rc": 0, "summary": "clean"},
            "sha256_before": "a" * 64, "sha256_after": rootfs_sha,
            "lossy": True, "accepted_lossy": True,
            "lossy_reasons": ["lost+found referenced"],
        })
        fsck_p.write_text(json.dumps(fsck, indent=2) + "\n")
        src_p = case_dir / "source.json"
        src = json.loads(src_p.read_text())
        src["fsck"] = {
            "rootfs": "repaired", "before": "rc=4", "after": "rc=0: clean",
            "lossy": True, "accepted_lossy": True,
            "lossy_reasons": ["lost+found referenced"],
        }
        src_p.write_text(json.dumps(src, indent=2) + "\n")
        bj_p = env["bundle"] / "bundle.json"
        bj = json.loads(bj_p.read_text())
        entry = [c for c in bj["cases"] if c["source_id"] == env["tpl_src"]][0]
        entry["fsck"] = {"rootfs": "repaired"}
        for rel in ("fsck.json", "source.json"):
            data = (case_dir / rel).read_bytes()
            entry["files"][rel] = {"sha256": hashlib.sha256(data).hexdigest(),
                                   "size": len(data)}
        bj_p.write_text(json.dumps(bj, indent=2) + "\n")
        report = run_verify(env["bundle"], env["cfg"], db=env["db"], runner=env["runner"])
        self.assertEqual(report["status"], "PASS", report)
        case = [c for c in report["cases"] if c["source_id"] == env["tpl_src"]][0]
        checks = {ch["name"]: ch for ch in case["checks"]}
        self.assertEqual(checks["fsck_lossy_accepted"]["status"], "PASS")
        self.assertIn("possible data loss", checks["fsck_lossy_accepted"]["detail"])

    def test_verify_stale_template_label(self):
        env = self.make_env()
        obj = json.loads(H.request_json_ok(env["snap_target"]))
        obj["labels"] = {"cube.master.appsnapshot.template.id": "tpl-old-source"}
        env["db"].execute(
            f"UPDATE t_cube_snapshot SET request_json={env['db'].literal(json.dumps(obj))} "
            f"WHERE snapshot_id={env['db'].literal(env['snap_target'])}")
        self._assert_fail(env, "labels_clean")

    def test_verify_stale_label_alias_and_container_annotation(self):
        env = self.make_env()
        obj = json.loads(H.request_json_ok(env["tpl_target"], env["art_req"]["artifact_id"]))
        obj["labels"] = {
            "cube.master.appsnapshot.template.id": env["tpl_target"],
            "cube.master.appsnapshot.template.alias": "old-alias",
        }
        obj["containers"] = [{
            "name": "cubebox-name-0",
            "image": {
                "image": env["art_req"]["artifact_id"],
                "storage_media": "ext4",
                "annotations": {
                    "cube.master.rootfs.artifact.id": env["art_req"]["artifact_id"],
                    "cube.master.rootfs.artifact.url": "http://old/x?token=abc",
                },
            },
        }]
        env["db"].execute(
            f"UPDATE t_cube_template_definition SET request_json={env['db'].literal(json.dumps(obj))} "
            f"WHERE template_id={env['db'].literal(env['tpl_target'])}")
        self._assert_fail(env, "labels_clean")
        self._assert_fail(env, "container_annotations")

    def test_verify_container_missing_artifact_volume(self):
        env = self.make_env()
        obj = json.loads(H.request_json_ok(env["tpl_target"], env["art_req"]["artifact_id"]))
        obj["containers"] = [{
            "name": "cubebox-name-0",
            "image": {
                "image": env["art_req"]["artifact_id"],
                "storage_media": "ext4",
                "annotations": {
                    "cube.master.rootfs.artifact.id": env["art_req"]["artifact_id"],
                },
            },
        }]
        env["db"].execute(
            f"UPDATE t_cube_template_definition SET request_json={env['db'].literal(json.dumps(obj))} "
            f"WHERE template_id={env['db'].literal(env['tpl_target'])}")
        self._assert_fail(env, "container_annotations")

    def test_verify_positive_container_and_labels_clean(self):
        env = self.make_env()
        obj = json.loads(H.request_json_ok(env["tpl_target"], env["art_req"]["artifact_id"]))
        obj["labels"] = {"cube.master.appsnapshot.template.id": env["tpl_target"],
                         "X-Caller": "X-Caller"}
        obj["containers"] = [{
            "name": "cubebox-name-0",
            "image": {
                "image": env["art_req"]["artifact_id"],
                "storage_media": "ext4",
                "annotations": {
                    "cube.master.rootfs.artifact.id": env["art_req"]["artifact_id"],
                    "cube.master.rootfs.image.volume": f"img-{env['art_req']['artifact_id']}",
                },
            },
        }]
        env["db"].execute(
            f"UPDATE t_cube_template_definition SET request_json={env['db'].literal(json.dumps(obj))} "
            f"WHERE template_id={env['db'].literal(env['tpl_target'])}")
        report = run_verify(env["bundle"], env["cfg"], db=env["db"], runner=env["runner"])
        self.assertEqual(report["status"], "PASS", report)
        names = self._names(report)
        self.assertEqual(names["labels_clean"], "PASS")
        self.assertEqual(names["container_annotations"], "PASS")

    def test_verify_replica_artifact_mismatch(self):
        env = self.make_env()
        env["db"].execute(
            f"UPDATE t_cube_template_replica SET artifact_id='rfs-wrong' "
            f"WHERE template_id={env['db'].literal(env['tpl_target'])}")
        self._assert_fail(env, "replica_artifact_matches_row")

    def test_verify_display_name_mismatch(self):
        env = self.make_env()
        env["db"].execute(
            f"UPDATE t_cube_snapshot SET display_name='other-name' "
            f"WHERE snapshot_id={env['db'].literal(env['snap_target'])}")
        self._assert_fail(env, "display_name")

    def test_verify_artifact_url_empty(self):
        env = self.make_env()
        env["db"].execute("UPDATE t_cube_rootfs_artifact SET artifact_url=''")
        self._assert_fail(env, "artifact_row")

    def test_verify_artifact_token_reused(self):
        env = self.make_env()
        env["db"].execute(
            "UPDATE t_cube_rootfs_artifact SET download_token='old-source-token-xyz'")
        report = self._assert_fail(env, "artifact_row")
        self.assertNotIn("old-source-token-xyz", json.dumps(report))

    def test_verify_placement_missing(self):
        env = self.make_env()
        env["db"].execute("DELETE FROM t_cube_artifact_node_placement")
        self._assert_fail(env, "artifact_placement_sentinel")

    def test_verify_package_bad_backend_and_missing(self):
        env = self.make_env()
        shared_pkg = Path(env["cfg"]["ops"]["shared_root"]) / "snapshots" / env["snap_target"]
        cat_p = shared_pkg / "metadata" / "catalog.json"
        cat = json.loads(cat_p.read_text())
        cat["backend"] = "s3"
        cat_p.write_text(json.dumps(cat))
        self._assert_fail(env, "target_package")

        env2 = self.make_env()
        import shutil
        shutil.rmtree(Path(env2["cfg"]["ops"]["local_root"]) / "snapshots" / env2["snap_target"])
        self._assert_fail(env2, "target_package")

    def test_verify_volume_info_size_and_check_dirty(self):
        env = self.make_env()
        sizes = dict(env["sizes"])
        vol = f"tpl-{env['tpl_target']}-rootfs"
        sizes[vol] = 8192
        env["runner"] = H.FakeRunner(_cycle_runner(sizes))
        self._assert_fail(env, f"volume_info:{vol}")

        env2 = self.make_env()
        env2["runner"] = H.FakeRunner(_cycle_runner(
            env2["sizes"], check_out="summary status clean issues 1"))
        self._assert_fail(env2, f"volume_check:tpl-{env2['tpl_target']}-rootfs")

    def test_verify_download_head_pass_fail_and_token_hidden(self):
        env = self.make_env()
        seen = []

        def head_ok(url, timeout):
            seen.append(url)
            return 200, {"ETag": '"' + env["art_req"]["sha256"] + '"'}
        report = run_verify(env["bundle"], env["cfg"], db=env["db"],
                            runner=env["runner"], check_download=True, http_head_fn=head_ok)
        self.assertEqual(report["status"], "PASS", report)
        self.assertIn("new-target-token-abc", seen[0])
        self.assertNotIn("new-target-token-abc", json.dumps(report))

        report2 = run_verify(env["bundle"], env["cfg"], db=env["db"],
                             runner=env["runner"], check_download=True,
                             http_head_fn=lambda url, timeout: (404, {}))
        self.assertEqual(report2["status"], "FAIL")
        self.assertEqual(self._names(report2)["artifact_download_head"], "FAIL")

    def test_verify_only_filter_and_dry_run(self):
        env = self.make_env()
        report = run_verify(env["bundle"], env["cfg"], only=env["tpl_target"],
                            db=env["db"], runner=env["runner"])
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(len(report["cases"]), 1)
        with self.assertRaises(MigrateError):
            run_verify(env["bundle"], env["cfg"], only="nope",
                       db=env["db"], runner=env["runner"])
        dry = run_verify(env["bundle"], env["cfg"], dry_run=True)
        self.assertEqual(dry["status"], "PASS")
        self.assertEqual(dry["summary"]["pass"], 2)
        self.assertEqual(dry["cases"][0]["checks"][0]["name"], "dry_run")


class CliAndDbTests(unittest.TestCase):
    def _env_files(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        tmp = Path(td.name)
        bundle = H.build_bundle(tmp)
        cfg = _clone_cfg(tmp)
        cfg_path = tmp / "config.json"
        cfg_path.write_text(json.dumps({"ops": cfg["ops"]}, indent=2))
        for sid in ("tpl-000000000000000000000001", "snap-000000000000000000000002"):
            (Path(cfg["ops"]["offline_source_root"]) / "cases" / sid).mkdir(parents=True, exist_ok=True)
        return tmp, bundle, cfg_path

    def _run(self, args, extra_env=None):
        env = {k: v for k, v in os.environ.items()
               if not k.startswith("CUBEMIGRATE_") and not k.startswith("CUBE_")}
        env["PYTHONPATH"] = TOOL_DIR
        if extra_env:
            env.update(extra_env)
        return subprocess.run([sys.executable, OPS_PY] + args,
                              capture_output=True, text=True, env=env, timeout=120)

    def test_help_all_commands(self):
        for args in (["--help"], ["preflight", "--help"],
                     ["prepare-artifact", "--help"], ["verify", "--help"]):
            p = self._run(args)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("usage:", p.stdout)
        p = self._run(["prepare-artifact", "--help"])
        self.assertIn("--dry-run", p.stdout)
        self.assertIn("--execute", p.stdout)

    def test_cli_preflight_dry_run_pass_and_bad_bundle(self):
        _tmp, bundle, cfg_path = self._env_files()
        p = self._run(["preflight", "--bundle", str(bundle), "--config",
                       str(cfg_path), "--dry-run", "--json"])
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        report = json.loads(p.stdout)
        self.assertEqual(report["status"], "PASS")
        p2 = self._run(["preflight", "--bundle", str(Path(bundle) / "missing"),
                        "--config", str(cfg_path), "--dry-run", "--json"])
        self.assertEqual(p2.returncode, 1)
        self.assertEqual(json.loads(p2.stdout)["status"], "FAIL")

    def test_cli_prepare_and_verify_dry_run(self):
        _tmp, bundle, cfg_path = self._env_files()
        p = self._run(["prepare-artifact", "--bundle", str(bundle), "--config",
                       str(cfg_path), "--dry-run", "--json"])
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        report = json.loads(p.stdout)
        self.assertTrue(report["dry_run"])
        self.assertEqual(report["status"], "PASS")
        self.assertNotIn("old-source-token-xyz", p.stdout)
        p2 = self._run(["verify", "--bundle", str(bundle), "--config",
                        str(cfg_path), "--dry-run", "--json"])
        self.assertEqual(p2.returncode, 0, p2.stderr + p2.stdout)
        rep2 = json.loads(p2.stdout)
        self.assertEqual(rep2["status"], "PASS")
        self.assertEqual(rep2["summary"]["pass"], 2)

    def test_mysql_cli_password_not_in_args_or_error(self):
        cfg = T.load_ops_config(None, {
            "mysql.host": "127.0.0.1", "mysql.user": "u",
            "mysql.password": "supersecretpw", "mysql.database": "db",
        }, env={})
        calls = []

        def fail(args, env):
            calls.append((args, env))
            return {"rc": 1, "stdout": "", "stderr": "Access denied using supersecretpw",
                    "rc": 1}
        with mock.patch("shutil.which", return_value="/bin/mysql"):
            db = T.MysqlCliDb(cfg, runner=H.FakeRunner(fail))
        with self.assertRaises(MigrateError) as cm:
            db.query("SELECT 1")
        msg = str(cm.exception)
        self.assertNotIn("supersecretpw", msg)
        self.assertIn("<redacted>", msg)
        self.assertEqual(calls[0][1]["MYSQL_PWD"], "supersecretpw")
        self.assertNotIn("supersecretpw", " ".join(calls[0][0]))

        def ok(args, env):
            return {"rc": 0, "stdout": "ok\n1\n", "stderr": ""}
        with mock.patch("shutil.which", return_value="/bin/mysql"):
            db2 = T.MysqlCliDb(cfg, runner=H.FakeRunner(ok))
        self.assertEqual(db2.query("SELECT 1 AS ok"), [{"ok": 1}])


if __name__ == "__main__":
    unittest.main()
