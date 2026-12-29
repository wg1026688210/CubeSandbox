#!/usr/bin/env python3
"""cubemigrate - export migration bundles from a v0.7.2 S3 cluster.

Commands:
  cubemigrate inventory --output inventory.json [--config FILE]
  cubemigrate export --inventory inventory.json --output-dir <bundle_dir> \
      [--only ID ...] [--repair-rootfs auto|never|strict] [--accept-lossy-repair] \
      [--resume] [--dry-run]
  cubemigrate validate --bundle <bundle_dir> [--strict] [--fast]

Config comes from --config JSON, env (CUBEMIGRATE_*), or CLI flags. No
credentials are printed. With --dry-run export writes nothing and calls no
mutating RPC.
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from common import MigrateError, redact_text, write_json_atomic  # noqa: E402
from config import load_config  # noqa: E402


def _add_common_config_args(p):
    p.add_argument("--config", default=None, help="JSON config file")


def _cmd_inventory(args):
    from inventory import run_inventory
    overrides = {
        "inventory_json": args.inventory_json,
        "mysql_dsn": args.mysql_dsn,
        "mysql.host": args.mysql_host,
        "mysql.port": args.mysql_port,
        "mysql.user": args.mysql_user,
        "mysql.password": args.mysql_password,
        "mysql.database": args.mysql_database,
        "s3lvol.sock": args.s3lvol_sock,
    }
    cfg = load_config(args.config, overrides)
    if args.no_redact:
        print("WARNING: --no-redact keeps raw artifact tokens/URLs in inventory output; "
              "protect the file (chmod 600) and delete after export", file=sys.stderr)
    inv = run_inventory(cfg, redact=not args.no_redact)
    if args.output == "-":
        json.dump(inv, sys.stdout, indent=2, ensure_ascii=False)
        sys.stdout.write("\n")
    else:
        write_json_atomic(args.output, inv)
        print(f"wrote {args.output}: templates={len(inv['templates'])} "
              f"snapshots={len(inv['snapshots'])} pause={len(inv['pause_snapshots'])} "
              f"unsupported={len(inv['unsupported'])}")
    return 0


def _cmd_export(args):
    from bundle import export_bundle
    only = None
    if args.only:
        only = [sid for group in args.only for sid in group]
    overrides = {
        "objects_dir": args.objects_dir,
        "manifests_dir": args.manifests_dir,
        "metadata_dir": args.metadata_dir,
        "source_root": args.source_root,
        "raw_source": args.raw_source,
        "s3lvol.sock": args.s3lvol_sock,
        "artifact.source": args.artifact_source,
        "artifact.file": args.artifact_file,
        "artifact.dir": args.artifact_dir,
        "artifact.url": args.artifact_url,
        "artifact.url_template": args.artifact_url_template,
        "artifact.legacy_master_url": args.legacy_master_url,
        "s3.endpoint": args.s3_endpoint,
        "s3.bucket": args.s3_bucket,
        "s3.region": args.s3_region,
        "s3.access_key": args.s3_access_key,
        "s3.secret_key": args.s3_secret_key,
        "node_id": args.node_id,
        "cluster": args.cluster,
        "exported_by": args.exported_by,
    }
    cfg = load_config(args.config, overrides)
    report = export_bundle(
        args.inventory, args.output_dir, cfg, only=only,
        repair=args.repair_rootfs, resume=args.resume, dry_run=args.dry_run,
        accept_lossy=args.accept_lossy_repair)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    if args.dry_run:
        return 0
    statuses = [c.get("status") for c in report.get("cases", [])]
    if any(s == "failed" for s in statuses):
        return 1
    if any(s == "quarantined" for s in statuses):
        return 2
    return 0


def _cmd_validate(args):
    from validate import validate_bundle
    if args.fast and args.strict:
        print("ERROR: --fast cannot be combined with --strict", file=sys.stderr)
        return 1
    res = validate_bundle(args.bundle, strict=args.strict, fast=args.fast)
    for c in res.checks:
        print(f"[ok]   {c}")
    for w in res.warnings:
        print(f"[warn] {w}")
    for e in res.errors:
        print(f"[FAIL] {e}")
    if res.errors:
        print(f"RESULT: FAIL ({len(res.errors)} errors, {len(res.warnings)} warnings)")
        return 1
    print(f"RESULT: PASS ({len(res.checks)} checks, {len(res.warnings)} warnings)")
    return 0


def build_parser():
    p = argparse.ArgumentParser(prog="cubemigrate", description="v0.7.2 -> cubestor export tool")
    p.add_argument("--version", action="version", version="cubemigrate 0.1.0")
    sub = p.add_subparsers(dest="command", required=True)

    pi = sub.add_parser("inventory", help="inventory old DB + s3lvol")
    pi.add_argument("--output", required=True, help="inventory.json path (or -)")
    _add_common_config_args(pi)
    pi.add_argument("--inventory-json", default=None,
                    help="fixture/sample DB inventory JSON instead of MySQL")
    pi.add_argument("--mysql-dsn", default=None)
    pi.add_argument("--mysql-host", default=None)
    pi.add_argument("--mysql-port", default=None)
    pi.add_argument("--mysql-user", default=None)
    pi.add_argument("--mysql-password", default=None)
    pi.add_argument("--mysql-database", default=None)
    pi.add_argument("--s3lvol-sock", default=None)
    pi.add_argument("--no-redact", action="store_true",
                    help="keep raw artifact tokens/URLs in inventory.json (sensitive)")
    pi.set_defaults(func=_cmd_inventory)

    pe = sub.add_parser("export", help="export cases into a bundle")
    pe.add_argument("--inventory", required=True)
    pe.add_argument("--output-dir", required=True)
    pe.add_argument("--only", action="append", nargs="+", metavar="ID",
                    help="export only these source IDs (repeatable)")
    pe.add_argument("--repair-rootfs", choices=("auto", "never", "strict"), default="auto")
    pe.add_argument("--accept-lossy-repair", action="store_true",
                    help="allow a repaired rootfs with e2fsck data-loss markers into ready "
                         "(default: quarantine; explicitly accepts data loss)")
    pe.add_argument("--resume", action="store_true")
    pe.add_argument("--dry-run", action="store_true")
    _add_common_config_args(pe)
    pe.add_argument("--objects-dir", default=None)
    pe.add_argument("--manifests-dir", default=None)
    pe.add_argument("--metadata-dir", default=None)
    pe.add_argument("--source-root", default=None)
    pe.add_argument("--raw-source", choices=("auto", "manifest", "blockdev"), default=None)
    pe.add_argument("--s3lvol-sock", default=None)
    pe.add_argument("--artifact-source", choices=("auto", "file", "url", "s3", "none"), default=None)
    pe.add_argument("--artifact-file", default=None)
    pe.add_argument("--artifact-dir", default=None)
    pe.add_argument("--artifact-url", default=None)
    pe.add_argument("--artifact-url-template", default=None)
    pe.add_argument("--legacy-master-url", default=None)
    pe.add_argument("--s3-endpoint", default=None)
    pe.add_argument("--s3-bucket", default=None)
    pe.add_argument("--s3-region", default=None)
    pe.add_argument("--s3-access-key", default=None)
    pe.add_argument("--s3-secret-key", default=None)
    pe.add_argument("--node-id", default=None)
    pe.add_argument("--cluster", default=None)
    pe.add_argument("--exported-by", default=None)
    pe.set_defaults(func=_cmd_export)

    pv = sub.add_parser("validate", help="validate a bundle")
    pv.add_argument("--bundle", required=True)
    pv.add_argument("--strict", action="store_true")
    pv.add_argument("--fast", action="store_true",
                    help="skip sha256 for large raw/artifact files (>16MiB) for quick checks "
                         "(not compatible with --strict)")
    pv.set_defaults(func=_cmd_validate)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except MigrateError as exc:
        print(f"ERROR: {redact_text(str(exc))}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("ERROR: interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
