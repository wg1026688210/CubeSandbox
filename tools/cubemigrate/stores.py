"""Injected command/object-store layer for cubemigrate.

No credentials are logged. All external commands go through Runner so tests can
inject a fake; S3lvol JSON-RPC and S3 SigV4 use stdlib only.
"""
import hashlib
import hmac
import json
import os
import shlex
import socket
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from common import MigrateError, redact_text, safe_relpath
from assemble import DirStore, ObjectError, DictStore

__all__ = [
    "Runner", "S3lvolClient", "S3Store", "DirStore", "DictStore",
    "http_download", "read_blockdev", "build_object_store",
]


class Runner:
    """Run external commands with captured output; logs redacted commands."""

    def __init__(self, log=None):
        self.log = log
        self.calls = []

    def note(self, msg):
        if self.log is not None:
            self.log.append(redact_text(msg))

    def run(self, args, check=True, timeout=None, input_text=None):
        cmd = redact_text(" ".join(shlex.quote(str(a)) for a in args))
        self.note("$ " + cmd)
        self.calls.append(list(args))
        try:
            proc = subprocess.run(
                [str(a) for a in args],
                input=input_text,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except FileNotFoundError as exc:
            raise MigrateError(f"command not found: {args[0]}: {exc}")
        except subprocess.TimeoutExpired:
            raise MigrateError(f"command timed out: {cmd}")
        if check and proc.returncode != 0:
            tail = (proc.stderr or proc.stdout or "").strip()[-600:]
            raise MigrateError(f"command failed (rc={proc.returncode}): {cmd}: {redact_text(tail)}")
        return proc


def unix_jsonrpc(sock_path, method, params=None, timeout=30):
    req = {"jsonrpc": "2.0", "id": 1, "method": method}
    if params is not None:
        req["params"] = params
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        try:
            s.connect(sock_path)
        except OSError as exc:
            raise MigrateError(f"cannot connect to s3lvol socket {sock_path}: {exc}")
        s.sendall(json.dumps(req).encode())
        buf = b""
        resp = None
        while True:
            try:
                chunk = s.recv(65536)
            except socket.timeout:
                raise MigrateError(f"no s3lvol reply within {timeout}s for {method}")
            if not chunk:
                break
            buf += chunk
            try:
                resp = json.loads(buf.decode())
                break
            except ValueError:
                continue
    finally:
        s.close()
    if resp is None:
        raise MigrateError(f"s3lvol closed connection without reply for {method}")
    if "error" in resp:
        raise MigrateError(f"s3lvol {method} error: {json.dumps(resp['error'])[:400]}")
    result = resp.get("result")
    if (
        isinstance(result, dict)
        and {"bool_value", "string_value"} <= set(result)
        and set(result) - {"bool_value", "string_value"} <= {"deferred"}
        and isinstance(result["bool_value"], bool)
        and isinstance(result["string_value"], str)
    ):
        if not result["bool_value"]:
            raise MigrateError(f"s3lvol {method} failed: {result['string_value'][:400]}")
        return result["string_value"]
    return result


class S3lvolClient:
    """Thin s3lvol RPC wrapper (read-mostly); rpc_fn injectable for tests."""

    def __init__(self, sock=None, rpc_fn=None, timeout=30, poll_timeout=600,
                 poll_interval=2, sleep=time.sleep):
        self.sock = sock
        self.rpc_fn = rpc_fn
        self.timeout = timeout
        self.poll_timeout = poll_timeout
        self.poll_interval = poll_interval
        self.sleep = sleep

    @classmethod
    def from_config(cls, cfg):
        s3l = cfg.get("s3lvol") or {}
        sock = s3l.get("sock")
        if not sock:
            return None
        return cls(
            sock=sock,
            timeout=int(s3l.get("timeout", 30)),
            poll_timeout=float(s3l.get("poll_timeout", 600)),
            poll_interval=float(s3l.get("poll_interval", 2)),
        )

    def rpc(self, method, params=None):
        if self.rpc_fn is not None:
            return self.rpc_fn(method, params)
        if not self.sock:
            raise MigrateError("s3lvol socket not configured (CUBEMIGRATE_S3LVOL_SOCK)")
        return unix_jsonrpc(self.sock, method, params, timeout=self.timeout)

    def list_lvstores(self):
        return self.rpc("rcow_get_lvstores")

    def list_exports(self):
        return _parse_exports(self.rpc("rcow_get_exports"))

    def find_export_uuid(self, snapshot_name, exports=None):
        if exports is None:
            exports = self.list_exports()
        exports = _parse_exports(exports)
        for e in exports:
            if isinstance(e, dict) and e.get("snapshot") == snapshot_name and e.get("export_uuid"):
                return str(e["export_uuid"])
        return None

    def export_snapshot(self, snapshot_name):
        res = self.rpc("rcow_export_snapshot", {"snapshot_name": snapshot_name})
        uuid = _extract_uuid(res)
        if not uuid:
            raise MigrateError(f"rcow_export_snapshot returned no export uuid: {str(res)[:200]}")
        return uuid

    def snapshot_status(self, export_uuid):
        res = self.rpc("rcow_get_snapshot_status", {"export_uuid": export_uuid})
        if isinstance(res, str):
            try:
                res = json.loads(res)
            except ValueError:
                pass
        return res

    def wait_export_done(self, export_uuid):
        deadline = time.monotonic() + self.poll_timeout
        while True:
            st = self.snapshot_status(export_uuid)
            status = ""
            if isinstance(st, dict):
                status = str(st.get("export_status") or st.get("status") or "").upper()
            elif isinstance(st, str):
                status = st.upper()
            if status == "DONE":
                return
            if status in ("NONE", "FAILED", "ERROR"):
                raise MigrateError(f"export {export_uuid} status={status}")
            if time.monotonic() >= deadline:
                raise MigrateError(f"export {export_uuid} not DONE within {self.poll_timeout}s (status={status or 'unknown'})")
            self.sleep(self.poll_interval)

    def ensure_export(self, snapshot_name, existing_uuid=None, exports=None):
        if existing_uuid:
            return str(existing_uuid)
        found = self.find_export_uuid(snapshot_name, exports=exports)
        if found:
            return found
        uuid = self.export_snapshot(snapshot_name)
        self.wait_export_done(uuid)
        return uuid

    def active_bdev(self, device_name):
        return self.rpc("rcow_active_bdev", {"device_name": device_name})

    def get_bdev(self, device_name):
        return self.rpc("rcow_get_bdev", {"device_name": device_name})

    def deactive_bdev(self, device_name):
        return self.rpc("rcow_deactive_bdev", {"device_name": device_name})


def _parse_exports(res):
    """Normalize rcow_get_exports replies (JSON string / dict envelope / list)."""
    value = res
    for _ in range(3):
        if isinstance(value, str):
            text = value.strip()
            if not text:
                return []
            try:
                value = json.loads(text)
            except ValueError:
                return []
            continue
        if isinstance(value, dict):
            for key in ("exports", "data", "result"):
                if key in value:
                    value = value[key]
                    break
            else:
                return [value] if value.get("snapshot") or value.get("export_uuid") else []
            continue
        break
    if isinstance(value, list):
        return [e for e in value if isinstance(e, dict)]
    return []


def _extract_uuid(res):
    if isinstance(res, str):
        s = res.strip()
        if s.startswith("{"):
            try:
                res = json.loads(s)
            except ValueError:
                pass
        else:
            return s or None
    if isinstance(res, dict):
        for key in ("export_uuid", "uuid", "string_value", "id"):
            val = res.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return None


def _extract_device_path(res, device_name):
    if isinstance(res, str):
        s = res.strip()
        if s.startswith("{") or s.startswith("["):
            try:
                res = json.loads(s)
            except ValueError:
                return s
        else:
            return s
    if isinstance(res, list):
        for item in res:
            if isinstance(item, dict) and (item.get("device_name") == device_name or not device_name):
                if item.get("device_path"):
                    return str(item["device_path"])
        if res and isinstance(res[0], dict):
            return str(res[0].get("device_path") or "") or None
        return None
    if isinstance(res, dict):
        return str(res.get("device_path") or "") or None
    return None


def read_blockdev(vol_name, out_path, client, runner):
    """Activate snapshot lvol, read-only dd to out_path, always deactivate."""
    active = client.active_bdev(vol_name)
    if isinstance(active, dict) and active.get("bool_value") is False:
        raise MigrateError(f"rcow_active_bdev failed for {vol_name}")
    try:
        bdev = client.get_bdev(vol_name)
        path = _extract_device_path(bdev, vol_name)
        if not path or not path.startswith("/dev/"):
            raise MigrateError(f"invalid/empty device_path for {vol_name}: {path!r}")
        if any(ch in path for ch in ("\n", "\r", " ")):
            raise MigrateError(f"unsafe device_path for {vol_name}: {path!r}")
        runner.run(["dd", f"if={path}", f"of={str(out_path)}", "bs=1M",
                    "iflag=fullblock", "status=none"], timeout=6 * 3600)
    finally:
        try:
            client.deactive_bdev(vol_name)
        except Exception:
            pass


def http_download(url, dest, timeout=300):
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + ".partial")
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp, open(tmp, "wb") as f:
            while True:
                chunk = resp.read(1 << 20)
                if not chunk:
                    break
                f.write(chunk)
        os.replace(tmp, dest)
    except BaseException as exc:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise MigrateError(f"HTTP download failed: {type(exc).__name__}: {redact_text(str(exc))[:300]}")
    return dest


def _hmac(key, msg):
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


class S3Store:
    """Minimal S3 GET with AWS SigV4 (path-style), stdlib only."""

    def __init__(self, endpoint, bucket, region="us-east-1", access_key="",
                 secret_key="", session_token="", timeout=300):
        if not endpoint or not bucket:
            raise MigrateError("S3 endpoint/bucket not configured")
        ep = endpoint if "://" in endpoint else "http://" + endpoint
        self.endpoint = ep.rstrip("/")
        self.bucket = bucket
        self.region = region or "us-east-1"
        self.access_key = access_key
        self.secret_key = secret_key
        self.session_token = session_token
        self.timeout = timeout

    def _signed_request(self, key):
        key = key.lstrip("/")
        if not safe_relpath(key):
            raise ObjectError("unsafe object key: %r" % (key,))
        split = urllib.parse.urlsplit(self.endpoint)
        base_path = split.path.rstrip("/")
        canonical_uri = base_path + "/" + urllib.parse.quote(self.bucket, safe="-_.~") + "/" + urllib.parse.quote(key, safe="/-_.~")
        url = f"{split.scheme}://{split.netloc}{canonical_uri}"
        host = split.netloc
        now = datetime.now(timezone.utc)
        amzdate = now.strftime("%Y%m%dT%H%M%SZ")
        datestamp = now.strftime("%Y%m%d")
        payload_hash = hashlib.sha256(b"").hexdigest()
        headers = {
            "host": host,
            "x-amz-content-sha256": payload_hash,
            "x-amz-date": amzdate,
        }
        if self.session_token:
            headers["x-amz-security-token"] = self.session_token
        signed_keys = sorted(headers)
        canonical_headers = "".join(f"{k}:{headers[k]}\n" for k in signed_keys)
        signed_headers = ";".join(signed_keys)
        canonical_request = "\n".join([
            "GET", canonical_uri, "", canonical_headers, signed_headers, payload_hash,
        ])
        scope = f"{datestamp}/{self.region}/s3/aws4_request"
        string_to_sign = "\n".join([
            "AWS4-HMAC-SHA256", amzdate, scope,
            hashlib.sha256(canonical_request.encode()).hexdigest(),
        ])
        k_date = _hmac(("AWS4" + self.secret_key).encode(), datestamp)
        k_region = _hmac(k_date, self.region)
        k_service = _hmac(k_region, "s3")
        k_signing = _hmac(k_service, "aws4_request")
        signature = hmac.new(k_signing, string_to_sign.encode(), hashlib.sha256).hexdigest()
        auth = (f"AWS4-HMAC-SHA256 Credential={self.access_key}/{scope}, "
                f"SignedHeaders={signed_headers}, Signature={signature}")
        req_headers = {
            "Host": host,
            "x-amz-content-sha256": payload_hash,
            "x-amz-date": amzdate,
            "Authorization": auth,
        }
        if self.session_token:
            req_headers["x-amz-security-token"] = self.session_token
        return urllib.request.Request(url, headers=req_headers, method="GET")

    def get(self, key):
        req = self._signed_request(key)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return resp.read()
        except urllib.error.HTTPError as exc:
            raise ObjectError(f"S3 GET {key} failed: HTTP {exc.code}")
        except Exception as exc:
            raise ObjectError(f"S3 GET {key} failed: {type(exc).__name__}: {redact_text(str(exc))[:200]}")

    def fetch_to(self, key, dest):
        req = self._signed_request(key)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp, open(dest, "wb") as f:
                while True:
                    chunk = resp.read(1 << 20)
                    if not chunk:
                        break
                    f.write(chunk)
        except urllib.error.HTTPError as exc:
            raise ObjectError(f"S3 GET {key} failed: HTTP {exc.code}")
        except Exception as exc:
            raise ObjectError(f"S3 GET {key} failed: {type(exc).__name__}: {redact_text(str(exc))[:200]}")


def build_object_store(cfg):
    """Build object store from config: objects_dir (DirStore) or S3 settings."""
    s3 = cfg.get("s3") or {}
    objects_dir = cfg.get("objects_dir")
    if objects_dir:
        return DirStore(objects_dir, bucket=s3.get("bucket") or None)
    if s3.get("endpoint") and s3.get("bucket") and s3.get("access_key") and s3.get("secret_key"):
        return S3Store(
            s3["endpoint"], s3["bucket"], region=s3.get("region") or "us-east-1",
            access_key=s3["access_key"], secret_key=s3["secret_key"],
            session_token=s3.get("session_token") or "",
        )
    return None
