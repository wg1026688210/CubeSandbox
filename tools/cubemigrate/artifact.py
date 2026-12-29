"""Artifact download/verification (file / HTTP / S3 abstractions)."""
import os
import shutil
import stat
import urllib.parse
from pathlib import Path

from common import MigrateError, redact_text, sha256_file
from stores import http_download


def _regular_file(path, label):
    p = Path(path)
    try:
        st = os.lstat(p)
    except OSError:
        raise MigrateError(f"{label} not found: {p}")
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise MigrateError(f"{label} must be a regular non-symlink file: {p}")
    return p


def _expected(artifact_row):
    art_id = str(artifact_row.get("artifact_id") or "")
    sha = str(artifact_row.get("ext4_sha256") or "").strip()
    size = artifact_row.get("ext4_size_bytes")
    if isinstance(size, str) and size.strip().isdigit():
        size = int(size.strip())
    if not art_id:
        raise MigrateError("artifact row missing artifact_id")
    if not sha:
        raise MigrateError(f"artifact {art_id} has empty ext4_sha256")
    if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
        raise MigrateError(f"artifact {art_id} has invalid ext4_size_bytes: {size!r}")
    return art_id, sha, size


def _verify(tmp, sha, size):
    _regular_file(tmp, "downloaded artifact")
    try:
        actual_size = os.path.getsize(tmp)
        actual_sha = sha256_file(tmp)
    except OSError as exc:
        raise MigrateError(f"cannot read downloaded artifact: {exc}")
    if actual_sha != sha:
        raise MigrateError(f"artifact sha256 mismatch: got {actual_sha}, want {sha}")
    if actual_size != size:
        raise MigrateError(f"artifact size mismatch: got {actual_size}, want {size}")
    return actual_sha, actual_size


def fetch_artifact(artifact_row, source_id, dest, cfg, object_store=None,
                   source_root=None, log=None):
    """Fetch artifact into dest, verify sha256/size. Returns (sha, size, info)."""
    art_id, exp_sha, exp_size = _expected(artifact_row)
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + ".partial")
    if tmp.exists() or tmp.is_symlink():
        tmp.unlink()
    acfg = cfg.get("artifact") or {}
    mode = str(acfg.get("source") or "auto")
    token = str(artifact_row.get("download_token") or "")
    plan = {"mode": None, "artifact_id": art_id, "expected_sha256": exp_sha,
            "expected_size_bytes": exp_size}

    def note(msg):
        if log is not None:
            log.append(redact_text(msg))

    def file_source():
        f = acfg.get("file")
        if f:
            p = Path(f)
            if p.is_dir():
                p = p / f"{art_id}.ext4"
            return p
        d = acfg.get("dir")
        if d:
            return Path(d) / f"{art_id}.ext4"
        if source_root:
            sr = Path(source_root)
            for cand in (sr / "cases" / source_id / "artifact.ext4",
                         sr / "artifacts" / f"{art_id}.ext4"):
                if cand.exists() or cand.is_symlink():
                    return cand
        return None

    def url_source():
        url = acfg.get("url") or acfg.get("url_template")
        if url:
            return url.format(artifact_id=art_id, token=token,
                              object_key=artifact_row.get("object_key") or f"{art_id}.ext4")
        master = acfg.get("legacy_master_url")
        if master:
            if not token:
                raise MigrateError(f"artifact {art_id} has empty download_token; cannot use legacy download URL")
            q = urllib.parse.urlencode({"artifact_id": art_id, "token": token})
            return f"{master.rstrip('/')}/cube/template/artifact/download?{q}"
        return None

    try:
        if mode == "auto":
            fs = file_source()
            if fs is not None:
                mode = "file"
            elif acfg.get("url") or acfg.get("url_template") or acfg.get("legacy_master_url"):
                mode = "url"
            elif object_store is not None:
                mode = "s3"
            else:
                raise MigrateError(
                    "artifact required but no source configured "
                    "(set artifact.file/dir, artifact.url/url_template/legacy_master_url, or S3)")

        if mode == "file":
            src = file_source()
            if src is None:
                raise MigrateError("artifact source=file but no artifact file/dir configured")
            src = _regular_file(src, "artifact source file")
            shutil.copyfile(src, tmp)
            plan.update({"mode": "file", "source": str(src)})
            note(f"artifact {art_id}: copy {src} -> {dest}")
        elif mode == "url":
            url = url_source()
            if not url:
                raise MigrateError("artifact source=url but no URL configured")
            plan.update({"mode": "url", "url_masked": redact_text(url)})
            note(f"artifact {art_id}: GET {redact_text(url)} -> {dest}")
            http_download(url, tmp)
        elif mode == "s3":
            if object_store is None:
                raise MigrateError("artifact source=s3 but no object store configured")
            key = str(artifact_row.get("object_key") or f"{art_id}.ext4")
            plan.update({"mode": "s3", "object_key": key})
            note(f"artifact {art_id}: s3 get {key} -> {dest}")
            try:
                if hasattr(object_store, "fetch_to"):
                    object_store.fetch_to(key, tmp)
                else:
                    with open(tmp, "wb") as f:
                        f.write(object_store.get(key))
            except KeyError:
                raise MigrateError(f"artifact object missing: {key}")
            except Exception as exc:
                raise MigrateError(f"artifact fetch failed for {key}: {exc}")
        else:
            raise MigrateError(
                f"artifact source={mode!r} is not supported for a case with rootfs_artifact_id")
        actual_sha, actual_size = _verify(tmp, exp_sha, exp_size)
        os.replace(tmp, dest)
        plan.update({"sha256": actual_sha, "size_bytes": actual_size})
        return actual_sha, actual_size, plan
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
