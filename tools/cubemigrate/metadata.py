"""Read-only metadata disk extraction and metadata tree validation.

Supports two raw-image extractors: debugfs (default, unprivileged) and a
read-only loop mount fallback (`mount -o ro,loop,noload`). Both reject
symlinks/FIFOs/sockets/devices and oversized files. Also copies an already
extracted metadata directory safely (fixture / sample mode).
"""
import json
import os
import shutil
import stat
import tempfile
from pathlib import Path

from common import (
    DEFAULT_MAX_META_FILE_BYTES, MigrateError, REQUIRED_METADATA_FILES,
    safe_relpath,
)
from stores import Runner

SKIP_TOP = {"lost+found"}
FTYPE_DIR = 0o040000
FTYPE_REG = 0o100000


def _lstat(path):
    try:
        return os.lstat(path)
    except OSError as exc:
        raise MigrateError(f"cannot lstat {path}: {exc}")


def scan_metadata_tree(src, max_file_bytes=DEFAULT_MAX_META_FILE_BYTES):
    """Return sorted (relpath, 'file'|'dir', size); reject symlink/special/oversize."""
    src = Path(src)
    st = _lstat(src)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise MigrateError(f"metadata source is not a regular directory: {src}")
    entries = []
    for root, dirs, files in os.walk(src, followlinks=False):
        root_p = Path(root)
        for name in sorted(dirs) + sorted(files):
            p = root_p / name
            rel = p.relative_to(src).as_posix()
            parts = rel.split("/")
            if parts[0] in SKIP_TOP:
                continue
            if not safe_relpath(rel) or any(ch in name for ch in ('"', "\\", "\n", "\r", "\x00")):
                raise MigrateError(f"unsafe metadata path: {rel!r}")
            est = _lstat(p)
            mode = est.st_mode
            if stat.S_ISLNK(mode):
                raise MigrateError(f"refusing symlink in metadata tree: {rel}")
            if stat.S_ISDIR(mode):
                entries.append((rel, "dir", est.st_size))
            elif stat.S_ISREG(mode):
                if est.st_size > max_file_bytes:
                    raise MigrateError(
                        f"refusing very large metadata file {rel} ({est.st_size} > {max_file_bytes})")
                entries.append((rel, "file", est.st_size))
            else:
                raise MigrateError(
                    f"refusing non-regular file in metadata tree: {rel} (mode={oct(mode)})")
    entries.sort(key=lambda x: x[0])
    return entries


def validate_metadata_dir(meta_dir, require_catalog=False):
    """Validate required JSON files and reject pause packages. Returns catalog."""
    meta = Path(meta_dir)
    if meta.is_symlink() or not meta.is_dir():
        raise MigrateError(f"metadata is not a directory: {meta}")
    for rel in REQUIRED_METADATA_FILES:
        p = meta / rel
        est = _lstat(p) if (p.exists() or p.is_symlink()) else None
        if est is None or not stat.S_ISREG(est.st_mode) or stat.S_ISLNK(est.st_mode):
            raise MigrateError(f"missing required metadata file (or not regular): {rel}")
        try:
            data = json.loads(p.read_text())
        except Exception as exc:
            raise MigrateError(f"invalid JSON in required metadata file {rel}: {exc}")
        if not isinstance(data, dict):
            raise MigrateError(f"required metadata file {rel} must be a JSON object")
        if rel == "metadata.json":
            for key in ("kernel_version", "image_version", "ch_version"):
                if not isinstance(data.get(key), str) or not data[key].strip():
                    raise MigrateError(f"metadata.json missing required field {key!r}")
            if not isinstance(data.get("vm_res"), dict):
                raise MigrateError("metadata.json missing serde-required object vm_res")
        if rel == "snapshot/state.json" and not data:
            raise MigrateError("snapshot/state.json is an empty object")

    catalog = {}
    cat_path = meta / "catalog.json"
    if cat_path.exists() or cat_path.is_symlink():
        est = _lstat(cat_path)
        if stat.S_ISLNK(est.st_mode) or not stat.S_ISREG(est.st_mode):
            raise MigrateError("catalog.json must be a regular non-symlink file")
        try:
            catalog = json.loads(cat_path.read_text())
        except Exception as exc:
            raise MigrateError(f"invalid JSON in catalog.json: {exc}")
        if not isinstance(catalog, dict):
            raise MigrateError("catalog.json must be a JSON object")
        if str(catalog.get("kind") or "") == "pause_snapshot":
            raise MigrateError("catalog kind=pause_snapshot: pause snapshots are not migratable")
    elif require_catalog:
        raise MigrateError("missing catalog.json in metadata/")
    return catalog


def copy_metadata_dir(src, dst, max_file_bytes=DEFAULT_MAX_META_FILE_BYTES):
    """Safely copy an extracted metadata dir into dst (fresh). Returns catalog."""
    src = Path(src)
    entries = scan_metadata_tree(src, max_file_bytes)
    validate_metadata_dir(src)
    dst = Path(dst)
    if dst.exists() or dst.is_symlink():
        raise MigrateError(f"metadata destination already exists: {dst}")
    dst.mkdir(parents=True)
    for rel, etype, _size in entries:
        out = dst / rel
        if etype == "dir":
            out.mkdir(parents=True, exist_ok=True)
        else:
            out.parent.mkdir(parents=True, exist_ok=True)
            with open(src / rel, "rb") as fin, open(out, "xb") as fout:
                shutil.copyfileobj(fin, fout, 1 << 20)
    return validate_metadata_dir(dst)


def _debugfs_bin():
    for cand in ("/usr/sbin/debugfs", "/sbin/debugfs", shutil.which("debugfs")):
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def _debugfs_ls(runner, dbg, raw_path, dir_path):
    proc = runner.run([dbg, "-R", f'ls -p "{dir_path}"', str(raw_path)], check=False)
    if proc.returncode != 0:
        raise MigrateError(f"debugfs list failed for {dir_path}: {(proc.stderr or '')[:300]}")
    entries = []
    for line in (proc.stdout or "").splitlines():
        line = line.strip()
        if not line.startswith("/"):
            continue
        parts = line.split("/")
        # /inode/mode/uid/gid/name/size/
        if len(parts) != 8 or parts[0] != "" or parts[-1] != "":
            raise MigrateError(f"cannot parse debugfs ls -p line: {line!r}")
        _inode, mode_s, _uid, _gid, name, size_s, _ = parts[1:]
        if name in (".", ".."):
            continue
        size = int(size_s or "0")
        mode = int(mode_s, 8)
        entries.append((name, mode & 0o170000, size))
    return entries


def _debugfs_scan(runner, dbg, raw_path, dir_path, max_file_bytes, out):
    for name, ftype, size in _debugfs_ls(runner, dbg, raw_path, dir_path):
        if dir_path == "/" and name in SKIP_TOP:
            continue
        rel = name if dir_path == "/" else dir_path.lstrip("/") + "/" + name
        if (
            not safe_relpath(rel)
            or any(ch in name for ch in ('"', "\\", "\n", "\r", "\x00"))
        ):
            raise MigrateError(f"unsafe metadata path in disk image: {rel!r}")
        if ftype == FTYPE_DIR:
            out.append((rel, "dir", size))
            _debugfs_scan(runner, dbg, raw_path, "/" + rel, max_file_bytes, out)
        elif ftype == FTYPE_REG:
            if size > max_file_bytes:
                raise MigrateError(
                    f"refusing very large metadata file {rel} ({size} > {max_file_bytes})")
            out.append((rel, "file", size))
        elif ftype == 0o120000:
            raise MigrateError(f"refusing symlink in metadata disk image: {rel}")
        elif ftype in (0o010000, 0o020000, 0o060000, 0o140000):
            raise MigrateError(
                f"refusing FIFO/socket/device in metadata disk image: {rel} (type={oct(ftype)})")
        else:
            raise MigrateError(f"refusing special file in metadata disk image: {rel} (type={oct(ftype)})")


def _extract_debugfs(dbg, raw_path, dst, runner, max_file_bytes):
    entries = []
    _debugfs_scan(runner, dbg, raw_path, "/", max_file_bytes, entries)
    entries.sort(key=lambda x: x[0])
    dst.mkdir(parents=True)
    for rel, etype, _size in entries:
        out = dst / rel
        if etype == "dir":
            out.mkdir(parents=True, exist_ok=True)
            continue
        out.parent.mkdir(parents=True, exist_ok=True)
        proc = runner.run(
            [dbg, "-R", f'dump "/{rel}" "{out}"', str(raw_path)], check=False)
        est = None
        try:
            est = os.lstat(out)
        except OSError:
            pass
        if proc.returncode != 0 or est is None or not stat.S_ISREG(est.st_mode) or stat.S_ISLNK(est.st_mode):
            tail = (proc.stderr or proc.stdout or "").strip()[-300:]
            raise MigrateError(f"debugfs dump failed for {rel}: {tail}")
    return validate_metadata_dir(dst)


def _extract_loop(raw_path, dst, runner, max_file_bytes):
    mnt = Path(tempfile.mkdtemp(prefix="cubemigrate-mnt-"))
    try:
        runner.run(["mount", "-o", "ro,loop,noload", str(raw_path), str(mnt)])
        try:
            entries = scan_metadata_tree(mnt, max_file_bytes)
            validate_metadata_dir(mnt)
            dst.mkdir(parents=True)
            for rel, etype, _size in entries:
                out = dst / rel
                if etype == "dir":
                    out.mkdir(parents=True, exist_ok=True)
                else:
                    out.parent.mkdir(parents=True, exist_ok=True)
                    with open(mnt / rel, "rb") as fin, open(out, "xb") as fout:
                        shutil.copyfileobj(fin, fout, 1 << 20)
        finally:
            runner.run(["umount", str(mnt)], check=False)
        return validate_metadata_dir(dst)
    finally:
        try:
            os.rmdir(mnt)
        except OSError:
            pass


def extract_metadata_raw(raw_path, dst, runner=None, max_file_bytes=DEFAULT_MAX_META_FILE_BYTES):
    """Extract metadata disk root from meta.raw into dst. Returns catalog dict."""
    raw_path = Path(raw_path)
    dst = Path(dst)
    est = _lstat(raw_path)
    if stat.S_ISLNK(est.st_mode) or not stat.S_ISREG(est.st_mode):
        raise MigrateError(f"metadata raw must be a regular non-symlink file: {raw_path}")
    if dst.exists() or dst.is_symlink():
        raise MigrateError(f"metadata destination already exists: {dst}")
    runner = runner or Runner()
    dbg = _debugfs_bin()
    if dbg:
        return _extract_debugfs(dbg, raw_path, dst, runner, max_file_bytes)
    return _extract_loop(raw_path, dst, runner, max_file_bytes)
