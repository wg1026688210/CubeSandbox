#!/usr/bin/env python3
"""cubemigrate-ops - target-side preflight / artifact prep / post-import verify.

Commands:
  cubemigrate-ops preflight --bundle <bundle_dir> [--node ID] [--dry-run] [--json]
  cubemigrate-ops prepare-artifact --bundle <bundle_dir> [--only ARTIFACT_ID] \
      [--dry-run|--execute] [--json]
  cubemigrate-ops verify --bundle <bundle_dir> [--only ID_OR_TARGET] [--dry-run] \
      [--check-download] [--json]

Config: --config JSON (base keys from config.py plus an "ops" section), env
CUBEMIGRATE_OPS_* / CUBE_* and CLI flags. Credentials are never printed.
prepare-artifact defaults to dry-run; pass --execute to mutate target store/DB.
"""
import argparse
import json
import os
import sys

OPS_DIR = os.path.dirname(os.path.abspath(__file__))
TOOL_DIR = os.path.dirname(OPS_DIR)
for _p in (TOOL_DIR, OPS_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from common import MigrateError, redact_text  # noqa: E402
from target import load_ops_config  # noqa: E402


def _add_common(p, mysql=False):
    p.add_argument("--config", default=None, help="JSON config file (ops section)")
    p.add_argument("--json", action="store_true", help="print JSON report")
    p.add_argument("--dry-run", action="store_true", help="do not touch DB/commands/network")
    p.add_argument("--offline-source-root", default=None)
    p.add_argument("--component-versions-root", default=None)
    p.add_argument("--shared-root", default=None)
    p.add_argument("--local-root", default=None)
    p.add_argument("--master-url", default=None)
    p.add_argument("--cubestorcli", default=None)
    p.add_argument("--cubestor-config", default=None,
                   help="path passed as --config to cubestorcli")
    p.add_argument("--target-id-mode", choices=("converted", "same"), default=None)
    if mysql:
        p.add_argument("--mysql-dsn", default=None)
        p.add_argument("--mysql-host", default=None)
        p.add_argument("--mysql-port", default=None)
        p.add_argument("--mysql-user", default=None)
        p.add_argument("--mysql-password", default=None)
        p.add_argument("--mysql-database", default=None)


def _load_cfg(args):
    overrides = {
        "mysql.dsn": getattr(args, "mysql_dsn", None),
        "mysql.host": getattr(args, "mysql_host", None),
        "mysql.port": getattr(args, "mysql_port", None),
        "mysql.user": getattr(args, "mysql_user", None),
        "mysql.password": getattr(args, "mysql_password", None),
        "mysql.database": getattr(args, "mysql_database", None),
        "ops.offline_source_root": args.offline_source_root,
        "ops.component_versions_root": args.component_versions_root,
        "ops.shared_root": args.shared_root,
        "ops.local_root": args.local_root,
        "ops.master_url": args.master_url,
        "ops.cubestorcli": args.cubestorcli,
        "ops.target_id_mode": args.target_id_mode,
    }
    if args.cubestor_config:
        overrides["ops.cubestorcli_args"] = ["--config", args.cubestor_config]
    overrides = {k: v for k, v in overrides.items() if v is not None}
    return load_ops_config(args.config, overrides)


def _print_preflight(report):
    for c in report["checks"]:
        print(f"[{c['status']}] {c['name']}: {c['detail']}")
    if report.get("components_missing"):
        print("missing component versions:")
        for m in report["components_missing"]:
            print(f"  - {m['component']}/{m['version']} expected {m['expected']}")
    for w in report.get("warnings") or []:
        print(f"[warn] {w}")
    print(f"RESULT: {report['status']}")


def _cmd_preflight(args):
    from preflight import run_preflight
    cfg = _load_cfg(args)
    report = run_preflight(args.bundle, cfg, node=args.node,
                           dry_run=args.dry_run)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        _print_preflight(report)
    return 0 if report["status"] == "PASS" else 1


def _cmd_prepare(args):
    from prepare import run_prepare
    if args.dry_run and args.execute:
        raise MigrateError("--dry-run and --execute are mutually exclusive")
    execute = bool(args.execute)
    cfg = _load_cfg(args)
    report = run_prepare(args.bundle, cfg, only=args.only, execute=execute)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        mode = "execute" if execute else "dry-run"
        for a in report["artifacts"]:
            line = f"[{a.get('status')}] {a.get('action')} {a.get('artifact_id')}"
            if a.get("action_detail"):
                line += f" ({a['action_detail']})"
            print(f"{line} [{mode}]")
            if a.get("fingerprint"):
                print(f"  fingerprint={a['fingerprint']} ({a.get('fingerprint_action')})")
                if a.get("fingerprint_note"):
                    print(f"  note={a['fingerprint_note']}")
            if a.get("artifact_url"):
                print(f"  artifact_url={a['artifact_url']}")
            for e in a.get("errors") or []:
                print(f"  [FAIL] {e}")
        for e in report.get("errors") or []:
            print(f"[FAIL] {e}")
        print(f"RESULT: {report['status']} ({len(report['artifacts'])} artifact(s), "
              f"mode={mode})")
    return 0 if report["status"] == "PASS" else 1


def _cmd_verify(args):
    from verify import run_verify
    cfg = _load_cfg(args)
    report = run_verify(args.bundle, cfg, only=args.only, dry_run=args.dry_run,
                        check_download=args.check_download, node=args.node)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        for c in report["cases"]:
            print(f"[{c['status']}] {c['source_id']} -> {c['target_id']} "
                  f"({len(c['checks'])} checks)")
            for r in c["reasons"]:
                print(f"  [FAIL] {r}")
        s = report["summary"]
        print(f"RESULT: {report['status']} (pass={s['pass']} fail={s['fail']})")
    return 0 if report["status"] == "PASS" else 1


def build_parser():
    p = argparse.ArgumentParser(
        prog="cubemigrate-ops",
        description="Target v0.9.1 preflight, artifact preparation and post-import verify")
    p.add_argument("--version", action="version", version="cubemigrate-ops 0.1.0")
    sub = p.add_subparsers(dest="command", required=True)

    pf = sub.add_parser("preflight", help="read-only pre-import checklist")
    pf.add_argument("--bundle", required=True)
    pf.add_argument("--node", default=None, help="target node id")
    _add_common(pf, mysql=True)
    pf.set_defaults(func=_cmd_preflight)

    pp = sub.add_parser("prepare-artifact", help="upload/copy shared ext4 artifacts and set DB rows")
    pp.add_argument("--bundle", required=True)
    pp.add_argument("--only", default=None, metavar="ARTIFACT_ID")
    pp.add_argument("--execute", action="store_true",
                    help="actually copy/upload and write DB (default: dry-run)")
    _add_common(pp, mysql=True)
    pp.set_defaults(func=_cmd_prepare)

    pv = sub.add_parser("verify", help="read-only post-import acceptance checks")
    pv.add_argument("--bundle", required=True)
    pv.add_argument("--only", default=None, metavar="ID")
    pv.add_argument("--node", default=None, help="target node id (replica/package filter)")
    pv.add_argument("--check-download", action="store_true",
                    help="also HEAD artifact download endpoint (needs ops.master_url)")
    _add_common(pv, mysql=True)
    pv.set_defaults(func=_cmd_verify)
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
