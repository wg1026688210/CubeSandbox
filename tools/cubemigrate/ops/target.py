"""Target-cluster config, DB/command/HTTP layers and shared helpers for cubemigrate-ops.

No credential value is ever printed: MySQL password goes to MYSQL_PWD,
DSNs are parsed and discarded, artifact download tokens stay out of reports.
"""
import copy
import hashlib
import os
import shlex
import shutil
import socket
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from common import MigrateError, read_json, redact_text, safe_id
from config import load_config
from inventory import _coerce_value, _parse_dsn, _unescape_batch

OPS_DEFAULTS = {
    "offline_source_root": "/data/cubelet/storage/cubestor/offline",
    "component_versions_root": "/data/cubelet/root/component_versions",
    "shared_root": "/data/cubelet/storage/cubestor/share",
    "local_root": "/data/cubelet/storage/cubestor/packages",
    "master_url": None,
    "api_health_url": None,
    "cubestorcli": "cubestorcli",
    "cubestorcli_args": [],
    "cubestor_health_cmd": None,
    "artifact_store": "local",
    "artifact_dir": None,
    "s3": {"endpoint": None, "bucket": None, "prefix": "",
           "region": "us-east-1", "access_key": None, "secret_key": None},
    "s3_upload_cmd": None,
    "artifact_url_template": None,
    "master_node_id": "",
    "master_node_ip": "",
    "target_id_mode": "converted",
    "http_timeout": 10,
}

_ENV_MAP = [
    ("CUBE_OFFLINE_SOURCE_ROOT", "offline_source_root"),
    ("CUBEMIGRATE_OPS_OFFLINE_SOURCE_ROOT", "offline_source_root"),
    ("CUBEMIGRATE_OPS_COMPONENT_VERSIONS_ROOT", "component_versions_root"),
    ("CUBEMIGRATE_OPS_SHARED_ROOT", "shared_root"),
    ("CUBEMIGRATE_OPS_LOCAL_ROOT", "local_root"),
    ("CUBE_MASTER_URL", "master_url"),
    ("CUBEMIGRATE_OPS_MASTER_URL", "master_url"),
    ("CUBEMIGRATE_OPS_API_HEALTH_URL", "api_health_url"),
    ("CUBEMIGRATE_OPS_CUBESTORCLI", "cubestorcli"),
    ("CUBEMIGRATE_OPS_ARTIFACT_STORE", "artifact_store"),
    ("CUBEMIGRATE_OPS_ARTIFACT_DIR", "artifact_dir"),
    ("CUBEMIGRATE_OPS_TARGET_ID_MODE", "target_id_mode"),
    ("CUBEMIGRATE_OPS_ARTIFACT_URL_TEMPLATE", "artifact_url_template"),
    ("CUBEMIGRATE_OPS_MASTER_NODE_ID", "master_node_id"),
    ("CUBEMIGRATE_OPS_MASTER_NODE_IP", "master_node_ip"),
    ("CUBEMIGRATE_OPS_S3_ENDPOINT", "s3.endpoint"),
    ("CUBEMIGRATE_OPS_S3_BUCKET", "s3.bucket"),
    ("CUBEMIGRATE_OPS_S3_PREFIX", "s3.prefix"),
    ("CUBEMIGRATE_OPS_S3_REGION", "s3.region"),
    ("CUBEMIGRATE_OPS_S3_ACCESS_KEY", "s3.access_key"),
    ("CUBEMIGRATE_OPS_S3_SECRET_KEY", "s3.secret_key"),
    ("CUBEMIGRATE_OPS_HTTP_TIMEOUT", "http_timeout"),
]


def _set(cfg, dotted, val):
    parts = dotted.split(".")
    cur = cfg
    for p in parts[:-1]:
        if not isinstance(cur.get(p), dict):
            cur[p] = {}
        cur = cur[p]
    cur[parts[-1]] = val


def load_ops_config(path=None, overrides=None, env=None):
    env = os.environ if env is None else env
    base = load_config(path, overrides, env=env)
    ops = copy.deepcopy(OPS_DEFAULTS)
    file_ops = base.get("ops")
    if isinstance(file_ops, dict):
        for k, v in file_ops.items():
            if isinstance(v, dict) and isinstance(ops.get(k), dict):
                ops[k].update(v)
            else:
                ops[k] = v
    for env_name, dotted in _ENV_MAP:
        val = env.get(env_name)
        if val is not None and val != "":
            _set(ops, dotted, val)
    for env_name, key in (("CUBEMIGRATE_OPS_CUBESTORCLI_ARGS", "cubestorcli_args"),
                          ("CUBEMIGRATE_OPS_CUBESTOR_HEALTH_CMD", "cubestor_health_cmd"),
                          ("CUBEMIGRATE_OPS_S3_UPLOAD_CMD", "s3_upload_cmd")):
        val = env.get(env_name)
        if val:
            ops[key] = shlex.split(val)
    # Target CUBE_S3_* fallback (non-secret values only; secrets stay explicit).
    if not ops["s3"].get("endpoint") and env.get("CUBE_S3_ENDPOINT"):
        ops["s3"]["endpoint"] = env["CUBE_S3_ENDPOINT"]
    if not ops["s3"].get("bucket") and env.get("CUBE_S3_BUCKET"):
        ops["s3"]["bucket"] = env["CUBE_S3_BUCKET"]
    if not ops["s3"].get("prefix") and env.get("CUBE_S3_ARTIFACT_PREFIX"):
        ops["s3"]["prefix"] = env["CUBE_S3_ARTIFACT_PREFIX"]
    if env.get("CUBE_S3_REGION") and not env.get("CUBEMIGRATE_OPS_S3_REGION"):
        ops["s3"]["region"] = env["CUBE_S3_REGION"]
    # Fall back wholesale to export-side s3 config when ops.s3 was not configured.
    if not ops["s3"].get("endpoint") and not ops["s3"].get("bucket") and isinstance(base.get("s3"), dict):
        ops["s3"] = {**ops["s3"], **{k: v for k, v in base["s3"].items() if v is not None}}
    try:
        ops["http_timeout"] = float(ops.get("http_timeout") or 10)
    except (TypeError, ValueError):
        raise MigrateError("invalid ops.http_timeout")
    for key in ("cubestorcli_args", "cubestor_health_cmd", "s3_upload_cmd"):
        val = ops.get(key)
        if isinstance(val, str):
            ops[key] = shlex.split(val)
    base["ops"] = ops
    return base


# --- command layer ---------------------------------------------------------

class Runner:
    """Subprocess command layer (injectable for tests)."""

    def run(self, args, env=None, input_text=None, timeout=300):
        try:
            proc = subprocess.run(args, input=input_text, capture_output=True,
                                  text=True, env=env, timeout=timeout)
        except FileNotFoundError:
            return {"rc": 127, "stdout": "", "stderr": f"command not found: {args[0]}"}
        except subprocess.TimeoutExpired:
            return {"rc": 124, "stdout": "", "stderr": f"command timed out: {args[0]}"}
        return {"rc": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}


# --- DB layer --------------------------------------------------------------

def _quote(v, dialect):
    if v is None:
        return "NULL"
    if isinstance(v, bool):
        return "1" if v else "0"
    if isinstance(v, int):
        return str(v)
    s = str(v)
    if dialect == "mysql":
        s = s.replace("\\", "\\\\")
    return "'" + s.replace("'", "''") + "'"


class MysqlCliDb:
    """MySQL via CLI; password passed only through MYSQL_PWD."""

    dialect = "mysql"

    def __init__(self, cfg, runner=None):
        self.runner = runner or Runner()
        db = dict(cfg.get("mysql") or {})
        dsn = db.get("dsn") or cfg.get("mysql_dsn")
        parsed = _parse_dsn(dsn) if dsn else None
        self.host = db.get("host") or (parsed and parsed["host"]) or "127.0.0.1"
        self.port = str(db.get("port") or (parsed and parsed["port"]) or "3306")
        self.user = db.get("user") or (parsed and parsed["user"]) or ""
        self.password = db.get("password") if db.get("password") is not None else (
            parsed["password"] if parsed else "")
        self.database = db.get("database") or (parsed and parsed["database"]) or ""
        if not self.database:
            raise MigrateError("target MySQL database not configured")
        self.mysql_bin = shutil.which("mysql")
        if not self.mysql_bin:
            raise MigrateError("mysql CLI not found; install mysql-client or use an injected DB")

    def literal(self, v):
        return _quote(v, self.dialect)

    def _redact(self, text):
        text = str(text or "")
        if self.password:
            text = text.replace(self.password, "<redacted>")
        return redact_text(text)

    def _run(self, sql):
        env = dict(os.environ)
        if self.password:
            env["MYSQL_PWD"] = self.password
        args = [self.mysql_bin, "--host", self.host, "--port", self.port,
                "--user", self.user, "--database", self.database,
                "--batch", "--raw", "--execute", sql]
        res = self.runner.run(args, env=env, timeout=300)
        if res["rc"] != 0:
            raise MigrateError(f"mysql command failed (rc={res['rc']}): "
                               f"{self._redact(res.get('stderr', '').strip()[:400])}")
        return res.get("stdout", "")

    def query(self, sql):
        stdout = self._run(sql)
        lines = stdout.splitlines()
        if not lines:
            return []
        header = lines[0].split("\t")
        rows = []
        for line in lines[1:]:
            vals = line.split("\t")
            if len(vals) != len(header):
                raise MigrateError(f"unexpected mysql batch output: {len(vals)} != {len(header)} columns")
            rows.append({k: _coerce_value(_unescape_batch(v)) for k, v in zip(header, vals)})
        return rows

    def execute(self, sql):
        self._run(sql)

    def ping(self):
        self.query("SELECT 1 AS ok")
        return True


def mysql_configured(cfg):
    db = cfg.get("mysql") or {}
    return bool(db.get("dsn") or cfg.get("mysql_dsn") or
                (db.get("host") and db.get("database")))


def build_db(cfg, runner=None, required=False):
    if not mysql_configured(cfg):
        if required:
            raise MigrateError("target MySQL not configured "
                               "(set CUBEMIGRATE_MYSQL_DSN / --mysql-dsn / --mysql-host/database)")
        return None
    return MysqlCliDb(cfg, runner=runner)


# --- bundle / target helpers ----------------------------------------------

def converted_target_id(source_id, source_kind):
    prefix = "tpl-" if source_kind == "template" else "snap-"
    digest = hashlib.sha256(
        ("convert\x00" + str(source_id).strip() + "\x00cubestor").encode()).hexdigest()
    return prefix + digest[:24]


def target_id_for(source, mode="converted"):
    if mode == "same":
        return source["source_id"]
    if mode != "converted":
        raise MigrateError(f"invalid target_id_mode: {mode!r} (expected converted|same)")
    return converted_target_id(source["source_id"], source.get("source_kind"))


def load_bundle_cases(bundle_dir):
    """Return (bundle_json, cases) where each case has dir/source/entry."""
    bundle = Path(os.path.abspath(str(bundle_dir)))
    bj = read_json(bundle / "bundle.json", "bundle.json")
    cases = []
    for entry in bj.get("cases") or []:
        if not isinstance(entry, dict):
            continue
        sid = entry.get("source_id")
        cdir = bundle / "cases" / str(sid)
        source = None
        if sid and safe_id(str(sid)):
            try:
                source = read_json(cdir / "source.json", f"{sid} source.json")
            except MigrateError:
                source = None
        cases.append({"entry": entry, "dir": cdir, "source": source,
                      "source_id": sid, "status": entry.get("status")})
    return bj, cases


def artifact_requirement(source, case_dir):
    """Extract normalized artifact info from source.json, or None."""
    art_id = source.get("rootfs_artifact_id") or ""
    art = source.get("artifact")
    if not art_id and isinstance(art, dict):
        art_id = art.get("artifact_id") or ""
    if not art_id:
        return None
    if not isinstance(art, dict):
        art = {}
    sha = art.get("sha256") or art.get("ext4_sha256") or ""
    size = art.get("size_bytes", art.get("ext4_size_bytes"))
    try:
        size = int(size) if size is not None and not isinstance(size, bool) else None
    except (TypeError, ValueError):
        size = None
    return {
        "artifact_id": str(art_id),
        "sha256": str(sha),
        "size_bytes": size,
        "ext4_path": str(Path(case_dir) / "artifact.ext4"),
        "fingerprint": str(art.get("template_spec_fingerprint") or ""),
        "source_artifact": art,
        "rootfs_artifact_id": str(source.get("rootfs_artifact_id") or ""),
        "instance_type": str(source.get("instance_type") or ""),
    }


def check_artifact_file(req):
    """Return list of error strings for the artifact.ext4 file."""
    p = Path(req["ext4_path"])
    errs = []
    try:
        st = os.lstat(p)
    except OSError:
        return [f"missing artifact.ext4: {p}"]
    import stat as _stat
    if _stat.S_ISLNK(st.st_mode) or not _stat.S_ISREG(st.st_mode):
        return [f"artifact.ext4 is not a regular non-symlink file: {p}"]
    if st.st_size <= 0:
        errs.append(f"artifact.ext4 is empty: {p}")
    if st.st_size % (2 * 1024 * 1024) != 0:
        errs.append(f"artifact.ext4 size {st.st_size} not 2MiB-aligned: {p}")
    if req.get("size_bytes") is not None and st.st_size != req["size_bytes"]:
        errs.append(f"artifact.ext4 size {st.st_size} != source {req['size_bytes']}: {p}")
    if req.get("sha256"):
        from common import sha256_file
        actual = sha256_file(p)
        if actual != req["sha256"]:
            errs.append(f"artifact.ext4 sha256 mismatch: got {actual}, want {req['sha256']}: {p}")
    if len(req.get("artifact_id", "")) > 128 or not safe_id(req.get("artifact_id", "")):
        errs.append(f"unsafe artifact_id: {req.get('artifact_id')!r}")
    return errs


# --- network helpers -------------------------------------------------------

def http_head(url, timeout=10):
    """Return (status_code, headers dict) for HEAD; never raises on HTTP errors."""
    req = urllib.request.Request(url, method="HEAD")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers.items())
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers.items()) if exc.headers else {}


def http_get_status(url, timeout=10):
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status
    except urllib.error.HTTPError as exc:
        return exc.code


def tcp_check(url, timeout=10):
    split = urllib.parse.urlsplit(url if "://" in url else "http://" + url)
    host = split.hostname
    port = split.port or (443 if split.scheme == "https" else 80)
    if not host:
        raise MigrateError(f"invalid master URL: {url!r}")
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, f"{host}:{port} reachable"
    except OSError as exc:
        return False, f"{host}:{port} unreachable: {type(exc).__name__}"

