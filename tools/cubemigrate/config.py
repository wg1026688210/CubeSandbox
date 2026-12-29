"""Config loading: JSON config file + environment + CLI overrides.

No credential value is ever logged. Environment variables:
  CUBEMIGRATE_MYSQL_DSN / CUBEMIGRATE_MYSQL_{HOST,PORT,USER,PASSWORD,DATABASE}
  CUBEMIGRATE_INVENTORY_JSON (fixture / sample DB inventory JSON)
  CUBEMIGRATE_S3_{ENDPOINT,REGION,BUCKET,ACCESS_KEY,SECRET_KEY,SESSION_TOKEN}
  CUBEMIGRATE_S3LVOL_SOCK (also poll_timeout/poll_interval via config file)
  CUBEMIGRATE_OBJECTS_DIR (local mirror: <dir>/<bucket>/<key> or <dir>/<key>)
  CUBEMIGRATE_MANIFESTS_DIR, CUBEMIGRATE_METADATA_DIR, CUBEMIGRATE_SOURCE_ROOT
  CUBEMIGRATE_RAW_SOURCE=auto|manifest|blockdev
  CUBEMIGRATE_ARTIFACT_SOURCE=auto|file|url|s3|none
  CUBEMIGRATE_ARTIFACT_FILE, CUBEMIGRATE_ARTIFACT_DIR, CUBEMIGRATE_ARTIFACT_URL,
  CUBEMIGRATE_ARTIFACT_URL_TEMPLATE, CUBEMIGRATE_LEGACY_MASTER_URL
  CUBEMIGRATE_NODE_ID, CUBEMIGRATE_SOURCE_CLUSTER, CUBEMIGRATE_EXPORTED_BY
  CUBEMIGRATE_ROOTFS_CAPTURE, CUBEMIGRATE_MAX_META_FILE_BYTES
"""
import copy
import getpass
import json
import os
import socket
from pathlib import Path

from common import DEFAULT_MAX_META_FILE_BYTES, MigrateError, read_json

DEFAULTS = {
    "mysql": {"dsn": None, "host": None, "port": None, "user": None,
              "password": None, "database": None},
    "mysql_dsn": None,
    "inventory_json": None,
    "s3": {"endpoint": None, "region": "us-east-1", "bucket": None,
           "access_key": None, "secret_key": None, "session_token": None},
    "s3lvol": {"sock": None, "timeout": 30, "poll_timeout": 600, "poll_interval": 2},
    "objects_dir": None,
    "manifests_dir": None,
    "metadata_dir": None,
    "source_root": None,
    "raw_source": "auto",
    "artifact": {"source": "auto", "file": None, "dir": None, "url": None,
                 "url_template": None, "legacy_master_url": None},
    "node_id": None,
    "cluster": "v0.7.2",
    "exported_by": None,
    "rootfs_capture": "",
    "max_meta_file_bytes": DEFAULT_MAX_META_FILE_BYTES,
    "fsck": {},
}

ENV_MAP = [
    ("CUBEMIGRATE_MYSQL_DSN", ("mysql_dsn",)),
    ("CUBEMIGRATE_MYSQL_HOST", ("mysql", "host")),
    ("CUBEMIGRATE_MYSQL_PORT", ("mysql", "port")),
    ("CUBEMIGRATE_MYSQL_USER", ("mysql", "user")),
    ("CUBEMIGRATE_MYSQL_PASSWORD", ("mysql", "password")),
    ("CUBEMIGRATE_MYSQL_DATABASE", ("mysql", "database")),
    ("CUBEMIGRATE_INVENTORY_JSON", ("inventory_json",)),
    ("CUBEMIGRATE_S3_ENDPOINT", ("s3", "endpoint")),
    ("CUBEMIGRATE_S3_REGION", ("s3", "region")),
    ("CUBEMIGRATE_S3_BUCKET", ("s3", "bucket")),
    ("CUBEMIGRATE_S3_ACCESS_KEY", ("s3", "access_key")),
    ("CUBEMIGRATE_S3_SECRET_KEY", ("s3", "secret_key")),
    ("CUBEMIGRATE_S3_SESSION_TOKEN", ("s3", "session_token")),
    ("CUBEMIGRATE_S3LVOL_SOCK", ("s3lvol", "sock")),
    ("CUBEMIGRATE_OBJECTS_DIR", ("objects_dir",)),
    ("CUBEMIGRATE_MANIFESTS_DIR", ("manifests_dir",)),
    ("CUBEMIGRATE_METADATA_DIR", ("metadata_dir",)),
    ("CUBEMIGRATE_SOURCE_ROOT", ("source_root",)),
    ("CUBEMIGRATE_RAW_SOURCE", ("raw_source",)),
    ("CUBEMIGRATE_ARTIFACT_SOURCE", ("artifact", "source")),
    ("CUBEMIGRATE_ARTIFACT_FILE", ("artifact", "file")),
    ("CUBEMIGRATE_ARTIFACT_DIR", ("artifact", "dir")),
    ("CUBEMIGRATE_ARTIFACT_URL", ("artifact", "url")),
    ("CUBEMIGRATE_ARTIFACT_URL_TEMPLATE", ("artifact", "url_template")),
    ("CUBEMIGRATE_LEGACY_MASTER_URL", ("artifact", "legacy_master_url")),
    ("CUBEMIGRATE_NODE_ID", ("node_id",)),
    ("CUBEMIGRATE_SOURCE_CLUSTER", ("cluster",)),
    ("CUBEMIGRATE_EXPORTED_BY", ("exported_by",)),
    ("CUBEMIGRATE_ROOTFS_CAPTURE", ("rootfs_capture",)),
    ("CUBEMIGRATE_MAX_META_FILE_BYTES", ("max_meta_file_bytes",)),
]


def _deep_merge(dst, src):
    for k, v in (src or {}).items():
        if isinstance(v, dict) and isinstance(dst.get(k), dict):
            _deep_merge(dst[k], v)
        else:
            dst[k] = v
    return dst


def set_key(cfg, dotted, value):
    parts = dotted.split(".")
    cur = cfg
    for p in parts[:-1]:
        if not isinstance(cur.get(p), dict):
            cur[p] = {}
        cur = cur[p]
    cur[parts[-1]] = value


def load_config(path=None, overrides=None, env=None):
    env = os.environ if env is None else env
    cfg = copy.deepcopy(DEFAULTS)
    if path:
        data = read_json(path, "config file")
        if not isinstance(data, dict):
            raise MigrateError("config file must be a JSON object")
        _deep_merge(cfg, data)
    for env_name, dotted in ENV_MAP:
        val = env.get(env_name)
        if val is not None and val != "":
            set_key(cfg, ".".join(dotted), val)
    if cfg.get("mysql_dsn") and not (cfg.get("mysql") or {}).get("dsn"):
        cfg["mysql"]["dsn"] = cfg["mysql_dsn"]
    if overrides:
        for dotted, val in overrides.items():
            if val is not None:
                set_key(cfg, dotted, val)
    try:
        cfg["max_meta_file_bytes"] = int(cfg.get("max_meta_file_bytes"))
        for k in ("timeout", "poll_timeout", "poll_interval"):
            if cfg["s3lvol"].get(k) is not None:
                cfg["s3lvol"][k] = float(cfg["s3lvol"][k]) if k != "timeout" else int(cfg["s3lvol"][k])
    except (TypeError, ValueError) as exc:
        raise MigrateError(f"invalid numeric config value: {exc}")
    if not cfg.get("node_id"):
        cfg["node_id"] = socket.gethostname()
    if not cfg.get("exported_by"):
        try:
            cfg["exported_by"] = getpass.getuser()
        except Exception:
            cfg["exported_by"] = "cubemigrate"
    return cfg
