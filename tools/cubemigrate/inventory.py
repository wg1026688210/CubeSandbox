"""Inventory old 0.7.2 DB tables + s3lvol RPC into inventory.json.

source_kind is always derived from the DB table (t_cube_template_definition =>
template, t_cube_snapshot => runtime_snapshot), never from catalog/row kind.
Pause snapshots are listed and marked not migratable.
"""
import json
import os
import re
import shutil
import subprocess
import sys

from common import (
    MigrateError, SECRET_KEY_RE, collect_secrets, read_json, redact_text, safe_id,
)
from stores import S3lvolClient

SECTION_ALIASES = {
    "templates": ("templates", "t_cube_template_definition"),
    "snapshots": ("snapshots", "t_cube_snapshot"),
    "pause_snapshots": ("pause_snapshots", "t_cube_pause_snapshot"),
    "replicas": ("replicas", "t_cube_template_replica"),
    "artifacts": ("artifacts", "t_cube_rootfs_artifact"),
    "placements": ("placements", "t_cube_artifact_node_placement"),
}

SQL_QUERIES = {
    "templates": (
        "SELECT * FROM t_cube_template_definition "
        "WHERE deleted_at IS NULL AND kind = 'template' "
        "AND LOWER(storage_backend) = 's3' ORDER BY created_at"
    ),
    "snapshots": (
        "SELECT * FROM t_cube_snapshot WHERE deleted_at IS NULL "
        "AND LOWER(backend) = 's3' AND status NOT IN ('DELETED', 'DELETING') "
        "ORDER BY created_at"
    ),
    "pause_snapshots": (
        "SELECT * FROM t_cube_pause_snapshot WHERE LOWER(backend) = 's3' "
        "ORDER BY created_at"
    ),
    "replicas": (
        "SELECT * FROM t_cube_template_replica WHERE template_id IN ("
        "SELECT template_id FROM t_cube_template_definition WHERE deleted_at IS NULL "
        "AND LOWER(storage_backend) = 's3' UNION "
        "SELECT snapshot_id FROM t_cube_snapshot WHERE deleted_at IS NULL "
        "AND LOWER(backend) = 's3') ORDER BY template_id, node_id"
    ),
    "artifacts": (
        "SELECT * FROM t_cube_rootfs_artifact WHERE artifact_id IN ("
        "SELECT rootfs_artifact_id FROM t_cube_template_definition WHERE deleted_at IS NULL "
        "AND rootfs_artifact_id <> '' UNION "
        "SELECT rootfs_artifact_id FROM t_cube_snapshot WHERE deleted_at IS NULL "
        "AND rootfs_artifact_id <> '' UNION "
        "SELECT artifact_id FROM t_cube_template_replica WHERE artifact_id <> '')"
    ),
    "placements": "SELECT * FROM t_cube_artifact_node_placement",
}


_EMBEDDED_SECRET_KEY_RE = re.compile(
    r'(?i)\\?"[^"\\]*(?:token|password|secret|credential|authorization)[^"\\]*\\?"'
    r'\s*:\s*\\?"([^"\\]{4,})')
_QUERY_SECRET_RE = re.compile(
    r'(?i)(?:token|password|X-Amz-Signature|X-Amz-Credential|X-Amz-Security-Token)'
    r'=([^&\s"\\]+)')


def _collect_inventory_secrets(value):
    secrets = set()
    if isinstance(value, dict):
        for k, v in value.items():
            if isinstance(k, str) and SECRET_KEY_RE.search(k) and isinstance(v, str):
                if v.strip() and v.strip() != "<redacted>":
                    secrets.add(v.strip())
            secrets |= _collect_inventory_secrets(v)
    elif isinstance(value, list):
        for item in value:
            secrets |= _collect_inventory_secrets(item)
    elif isinstance(value, str):
        for row in ({"request_json": value},):
            secrets |= collect_secrets([row])
        for raw in (value, value.replace("\\u0026", "&")):
            for m in _QUERY_SECRET_RE.finditer(raw):
                secret = m.group(1).strip()
                if len(secret) >= 4 and secret != "<redacted>":
                    secrets.add(secret)
            for m in _EMBEDDED_SECRET_KEY_RE.finditer(raw):
                secret = m.group(1).strip()
                if len(secret) >= 4 and secret != "<redacted>":
                    secrets.add(secret)
    return {x for x in secrets if isinstance(x, str) and len(x) >= 4 and x != "<redacted>"}


def _scrub_inventory(value, secrets):
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if isinstance(k, str) and SECRET_KEY_RE.search(k):
                out[k] = "<redacted>"
            elif isinstance(k, str) and k == "artifact_url" and isinstance(v, str):
                out[k] = redact_text(_scrub_inventory(v, secrets))
            else:
                out[k] = _scrub_inventory(v, secrets)
        return out
    if isinstance(value, list):
        return [_scrub_inventory(v, secrets) for v in value]
    if isinstance(value, str):
        out = redact_text(value)
        for secret in sorted(secrets, key=len, reverse=True):
            out = out.replace(secret, "<redacted>")
        return out
    return value


def redact_inventory(inv):
    """Return a deep copy with old artifact tokens/URL secrets redacted."""
    secrets = _collect_inventory_secrets(inv)
    return _scrub_inventory(json.loads(json.dumps(inv)), secrets)


def _normalize_list(value):
    if value is None:
        return []
    if isinstance(value, dict):
        if isinstance(value.get("rows"), list):
            return value["rows"]
        if isinstance(value.get("data"), list):
            return value["data"]
        return [value]
    if isinstance(value, list):
        out = []
        for v in value:
            if isinstance(v, dict) and isinstance(v.get("rows"), list):
                out.extend(v["rows"])
            elif isinstance(v, dict):
                out.append(v)
        return out
    return []


def load_inventory(path):
    raw = read_json(path, "inventory JSON")
    if not isinstance(raw, dict):
        raise MigrateError("inventory JSON must be a top-level object")
    out = {}
    for canon, names in SECTION_ALIASES.items():
        rows = []
        for n in names:
            rows.extend(_normalize_list(raw.get(n)))
        out[canon] = rows
    for extra in ("_meta", "s3lvol", "unsupported", "_summary"):
        if extra in raw:
            out[extra] = raw[extra]
    return out


def _parse_dsn(dsn):
    """Parse mysql://user:pass@host:port/db or user:pass@tcp(host:port)/db."""
    if not dsn:
        raise MigrateError("MySQL DSN not configured (CUBEMIGRATE_MYSQL_DSN or --mysql-*)")
    d = dsn.strip()
    if d.startswith("mysql://"):
        d = d[len("mysql://"):]
    if "@" not in d:
        raise MigrateError("invalid MySQL DSN: missing '@'")
    cred, rest = d.rsplit("@", 1)
    if ":" in cred:
        user, password = cred.split(":", 1)
    else:
        user, password = cred, ""
    if rest.startswith("tcp("):
        hostport, db = rest[4:].split(")", 1)
        db = db.lstrip("/")
    else:
        hostport, _, db = rest.partition("/")
    if ":" in hostport:
        host, port = hostport.rsplit(":", 1)
    else:
        host, port = hostport, "3306"
    return {"user": user, "password": password, "host": host or "127.0.0.1",
            "port": str(port or "3306"), "database": db}


def _coerce_value(v):
    if v is None:
        return None
    if not isinstance(v, str):
        return v
    if v == "NULL":
        return None
    if v and (v.isdigit() or (v[0] == "-" and v[1:].isdigit())):
        try:
            return int(v)
        except ValueError:
            return v
    return v


def _unescape_batch(s):
    out = []
    i = 0
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s):
            nxt = s[i + 1]
            out.append({"n": "\n", "t": "\t", "0": "\x00", "\\": "\\"}.get(nxt, nxt))
            i += 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


def mysql_query(sql, cfg):
    """Run one SELECT via mysql CLI (preferred) or pymysql. Returns row dicts."""
    db = dict(cfg.get("mysql") or {})
    if cfg.get("mysql_dsn") and not db.get("dsn"):
        db["dsn"] = cfg["mysql_dsn"]
    parsed = _parse_dsn(db.get("dsn")) if db.get("dsn") else None
    host = db.get("host") or (parsed and parsed["host"]) or "127.0.0.1"
    port = str(db.get("port") or (parsed and parsed["port"]) or "3306")
    user = db.get("user") or (parsed and parsed["user"]) or ""
    password = db.get("password") if "password" in db else (parsed and parsed["password"]) or ""
    database = db.get("database") or (parsed and parsed["database"]) or ""
    if not database:
        raise MigrateError("MySQL database not configured")
    mysql_bin = shutil.which("mysql")
    if mysql_bin:
        env = dict(os.environ)
        if password:
            env["MYSQL_PWD"] = password
        proc = subprocess.run(
            [mysql_bin, "--host", host, "--port", port, "--user", user,
             "--database", database, "--batch", "--raw", "--execute", sql],
            capture_output=True, text=True, env=env, timeout=300,
        )
        if proc.returncode != 0:
            raise MigrateError(
                f"mysql query failed (rc={proc.returncode}): {redact_text((proc.stderr or '').strip()[:400])}")
        lines = (proc.stdout or "").splitlines()
        if not lines:
            return []
        header = lines[0].split("\t")
        rows = []
        for line in lines[1:]:
            vals = line.split("\t")
            if len(vals) != len(header):
                raise MigrateError(f"unexpected mysql batch line column count: {len(vals)} != {len(header)}")
            row = {}
            for key, val in zip(header, vals):
                row[key] = _coerce_value(_unescape_batch(val))
            rows.append(row)
        return rows
    try:
        import pymysql  # type: ignore
    except ImportError:
        raise MigrateError("mysql CLI not found and pymysql not installed; cannot read MySQL inventory")
    conn = pymysql.connect(host=host, port=int(port), user=user, password=password,
                           database=database, cursorclass=pymysql.cursors.DictCursor,
                           autocommit=True)
    try:
        with conn.cursor() as cur:
            cur.execute("SET SESSION TRANSACTION ISOLATION LEVEL READ ONLY")
            cur.execute(sql)
            return [dict(r) for r in cur.fetchall()]
    finally:
        conn.close()


def read_db_inventory_from_mysql(cfg, query_fn=None):
    q = query_fn or (lambda sql: mysql_query(sql, cfg))
    out = {}
    for name, sql in SQL_QUERIES.items():
        out[name] = q(sql)
    return out


def _status_migratable(status):
    st = str(status or "").strip().upper()
    return st in ("", "READY")


def annotate_inventory(inv):
    """Return annotated copy with source_kind/target_kind/migratable flags."""
    out = json.loads(json.dumps(inv))
    unsupported = []
    for r in out.get("templates", []):
        r["source_kind"] = "template"  # from t_cube_template_definition
        r["target_kind"] = "template"
        r["migratable"] = True
        r["unsupported_reason"] = ""
        row_kind = str(r.get("kind") or "")
        if row_kind == "pause_snapshot":
            r["migratable"] = False
            r["unsupported_reason"] = "template table row kind=pause_snapshot"
        elif not safe_id(r.get("template_id")):
            r["migratable"] = False
            r["unsupported_reason"] = f"invalid template_id {r.get('template_id')!r}"
        elif row_kind and row_kind != "template":
            r["migratable"] = False
            r["unsupported_reason"] = f"unexpected template table kind={row_kind!r}"
        elif not _status_migratable(r.get("status")):
            r["migratable"] = False
            r["unsupported_reason"] = f"status={r.get('status')!r} (not READY)"
        if not r["migratable"]:
            unsupported.append({"source_id": r.get("template_id"), "source_kind": "template",
                                "reason": r["unsupported_reason"]})

    for r in out.get("snapshots", []):
        r["source_kind"] = "runtime_snapshot"  # from t_cube_snapshot
        r["target_kind"] = "snapshot"
        r["migratable"] = True
        r["unsupported_reason"] = ""
        row_kind = str(r.get("kind") or "")
        if row_kind == "pause_snapshot":
            r["migratable"] = False
            r["unsupported_reason"] = "snapshot table row kind=pause_snapshot"
        elif not safe_id(r.get("snapshot_id")):
            r["migratable"] = False
            r["unsupported_reason"] = f"invalid snapshot_id {r.get('snapshot_id')!r}"
        elif not _status_migratable(r.get("status")):
            r["migratable"] = False
            r["unsupported_reason"] = f"status={r.get('status')!r} (not READY)"
        if not r["migratable"]:
            unsupported.append({"source_id": r.get("snapshot_id"), "source_kind": "runtime_snapshot",
                                "reason": r["unsupported_reason"]})

    for r in out.get("pause_snapshots", []):
        r["source_kind"] = "pause_snapshot"  # from t_cube_pause_snapshot
        r["target_kind"] = ""
        r["migratable"] = False
        r["unsupported_reason"] = (
            "pause_snapshot is not migratable: resume the paused sandbox, then create a normal snapshot")
        unsupported.append({"source_id": r.get("snapshot_id"), "source_kind": "pause_snapshot",
                            "reason": r["unsupported_reason"]})

    out["unsupported"] = unsupported
    out["_summary"] = {
        "templates": len(out.get("templates", [])),
        "snapshots": len(out.get("snapshots", [])),
        "pause_snapshots": len(out.get("pause_snapshots", [])),
        "unsupported": len(unsupported),
    }
    return out


def run_inventory(cfg, query_fn=None, s3lvol_client=None, redact=True):
    inv_path = cfg.get("inventory_json")
    if inv_path:
        raw = load_inventory(inv_path)
    else:
        if not (query_fn or cfg.get("mysql_dsn") or (cfg.get("mysql") or {}).get("dsn")
                or (cfg.get("mysql") or {}).get("host")):
            raise MigrateError(
                "no inventory source configured: set CUBEMIGRATE_MYSQL_DSN/--mysql-* "
                "or CUBEMIGRATE_INVENTORY_JSON for fixture/sample mode")
        raw = read_db_inventory_from_mysql(cfg, query_fn=query_fn)

    client = s3lvol_client
    if client is None:
        try:
            client = S3lvolClient.from_config(cfg)
        except Exception:
            client = None
    if client is not None:
        try:
            lvstores = client.list_lvstores()
            exports = client.list_exports()
            raw["s3lvol"] = {"available": True, "lvstores": lvstores, "exports": exports}
        except Exception as exc:
            raw["s3lvol"] = {"available": False,
                             "error": redact_text(str(exc))[:400]}
    elif "s3lvol" not in raw:
        raw["s3lvol"] = {"available": False, "error": "s3lvol socket not configured"}

    out = annotate_inventory(raw)
    if redact:
        out = redact_inventory(out)
        out["redaction"] = {"applied": True}
    else:
        out["redaction"] = {"applied": False}
    return out


def main(argv=None):
    import argparse
    from common import write_json_atomic
    p = argparse.ArgumentParser(description="inventory old 0.7.2 cluster")
    p.add_argument("--output", required=True)
    p.add_argument("--config", default=None)
    p.add_argument("--no-redact", action="store_true",
                   help="keep raw artifact tokens/URLs in inventory output (sensitive)")
    args = p.parse_args(argv)
    from config import load_config
    cfg = load_config(args.config)
    if args.no_redact:
        print("WARNING: --no-redact keeps raw artifact tokens/URLs; protect inventory output", file=sys.stderr)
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


if __name__ == "__main__":
    sys.exit(main())
