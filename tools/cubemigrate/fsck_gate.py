#!/usr/bin/env python3
"""rootfs ext4 fsck gate for the S3->Cubestor migration tool.

Public API (frozen by 工具开发契约.md §4):
  check_and_repair(raw_path, mode="auto", log_dir=None, max_log_bytes=1<<20) -> dict
  validate_fsck_record(record) -> (ok, reason)

Only the given file (a bundle copy) is ever modified; source exports are
never touched. Uses the system e2fsck (or fsck.ext4) binary.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import subprocess
import tempfile

TOOL_NAME = "e2fsck"
DEFAULT_MAX_LOG_BYTES = 1 << 20
FSCK_TIMEOUT_SECONDS = 1800
VALID_MODES = ("auto", "never", "strict")
VALID_STATUSES = ("clean", "repaired", "quarantined", "failed")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_EXT_SUPERBLOCK_OFFSET = 1024
_EXT_MAGIC_OFFSET = _EXT_SUPERBLOCK_OFFSET + 56  # s_magic
_EXT_MAGIC = 0xEF53

# Outputs from e2fsck -fy that mean the repair discarded or relocated data
# (directories moved to lost+found, salvaged blocks, cleared entries).  A
# structure-clean "repaired" filesystem with these markers is not data-safe.
_LOSSY_PATTERNS = (
    (re.compile(r"Unconnected directory inode", re.I),
     "unconnected directory moved to lost+found"),
    (re.compile(r"Connect to /lost\+found\?\s*yes", re.I),
     "directory connected to /lost+found"),
    (re.compile(r"lost\+found", re.I), "lost+found referenced"),
    (re.compile(r"Salvage\?\s*yes", re.I), "corrupted directory salvaged"),
    (re.compile(r"\bRelocating\b", re.I), "block/inode relocated"),
    (re.compile(r"directory corrupted", re.I), "directory corrupted"),
    (re.compile(r"\bClear\?\s*yes\b", re.I), "e2fsck cleared damaged entry/inode"),
)


def detect_lossy_reasons(text):
    """Return human-readable reasons when e2fsck output indicates data loss."""
    reasons = []
    text = text or ""
    for pattern, reason in _LOSSY_PATTERNS:
        if pattern.search(text) and reason not in reasons:
            reasons.append(reason)
    return reasons


def find_e2fsck():
    """Return an executable path for e2fsck/fsck.ext4, or None.

    CUBEMIGRATE_E2FSCK overrides probing (and only that path is used, so an
    explicit bad override fails loudly instead of silently falling back).
    """
    override = os.environ.get("CUBEMIGRATE_E2FSCK")
    if override:
        if os.path.isfile(override) and os.access(override, os.X_OK):
            return override
        return None
    seen = set()
    candidates = []
    for name in ("e2fsck", "fsck.ext4"):
        found = shutil.which(name)
        if found:
            candidates.append(found)
    for name in ("e2fsck", "fsck.ext4"):
        for directory in (
            "/usr/sbin",
            "/sbin",
            "/usr/bin",
            "/bin",
            "/usr/local/sbin",
            "/usr/local/bin",
        ):
            candidates.append(os.path.join(directory, name))
    for cand in candidates:
        real = os.path.realpath(cand)
        if real in seen:
            continue
        seen.add(real)
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(4 * 1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _read_ext_superblock(path):
    """Read the 1 KiB primary superblock, or None on I/O/short read."""
    try:
        with open(path, "rb") as f:
            f.seek(_EXT_SUPERBLOCK_OFFSET)
            sb = f.read(1024)
    except OSError:
        return None
    return sb if len(sb) == 1024 else None


def _has_ext_magic(path):
    sb = _read_ext_superblock(path)
    if sb is None:
        return False
    return int.from_bytes(sb[56:58], "little") == _EXT_MAGIC


def _ext_expected_size(path):
    """Filesystem byte size per the superblock, or None if unparseable."""
    sb = _read_ext_superblock(path)
    if sb is None:
        return None
    blocks_lo = int.from_bytes(sb[4:8], "little")
    log_block_size = int.from_bytes(sb[24:28], "little")
    if log_block_size > 6:  # e2fsck supports up to 64 KiB blocks
        return None
    block_size = 1024 << log_block_size
    incompat = int.from_bytes(sb[96:100], "little")
    blocks_hi = int.from_bytes(sb[336:340], "little") if (incompat & 0x80) else 0
    blocks = blocks_lo | (blocks_hi << 32)
    if blocks <= 0:
        return None
    return blocks * block_size


def _run_e2fsck(tool, flags, raw_path):
    """Run e2fsck non-interactively; return (rc, combined_output)."""
    cmd = [tool, *flags, raw_path]
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=FSCK_TIMEOUT_SECONDS,
            env=env,
        )
        return proc.returncode, proc.stdout.decode("utf-8", "replace")
    except subprocess.TimeoutExpired as exc:
        raw = exc.stdout or b""
        if isinstance(raw, str):
            raw = raw.encode("utf-8", "replace")
        out = raw.decode("utf-8", "replace")
        out += f"\n[e2fsck timed out after {FSCK_TIMEOUT_SECONDS}s]"
        return 124, out
    except OSError as exc:
        return 8, f"[failed to execute e2fsck: {exc}]"


def _summarize(rc, output):
    lines = [ln.strip() for ln in output.splitlines() if ln.strip()]
    kept = [ln for ln in lines if not ln.startswith("Pass ")]
    if rc == 0:
        if any(k in output for k in ("Fix? no", "WARNING", "wrong")):
            warns = [ln for ln in kept if "wrong" in ln or "Fix? no" in ln][:3]
            if warns:
                return "clean with warnings: " + "; ".join(warns)
            return "clean with warnings"
        return "clean"
    tail = [ln for ln in kept if ln != "Fix? no"][-4:]
    detail = " | ".join(tail)
    if not detail:
        detail = f"e2fsck exit code {rc}"
    return detail[:500]


def _truncate_bytes(data, max_log_bytes):
    limit = max(0, int(max_log_bytes))
    if len(data) <= limit:
        return data, False
    marker = b"\n...[truncated]\n"
    if limit <= len(marker):
        return data[:limit], True
    return data[: limit - len(marker)] + marker, True


def _emit_log(log_dir, raw_path, text, max_log_bytes):
    data, _ = _truncate_bytes(text.encode("utf-8", "replace"), max_log_bytes)
    if not log_dir:
        return data.decode("utf-8", "replace")
    try:
        os.makedirs(log_dir, exist_ok=True)
        base = os.path.basename(raw_path) or "rootfs"
        fd, log_path = tempfile.mkstemp(prefix=f"{base}.fsck-", suffix=".log", dir=log_dir)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        return log_path
    except OSError as exc:
        tail = data[:4096].decode("utf-8", "replace")
        return f"[log file write failed: {exc}] {tail}"


def _make_record(status, before, after, repaired, sha_before, sha_after, log_text, log_dir, raw_path, max_log_bytes,
                 lossy=False, lossy_reasons=None):
    log_value = _emit_log(log_dir, raw_path, log_text, max_log_bytes)
    return {
        "status": status,
        "before": before,
        "after": after,
        "repaired": repaired,
        "sha256_before": sha_before,
        "sha256_after": sha_after,
        "tool": TOOL_NAME,
        "log": log_value,
        "lossy": bool(lossy),
        "lossy_reasons": list(lossy_reasons or []),
    }


def check_and_repair(raw_path, mode="auto", log_dir=None, max_log_bytes=DEFAULT_MAX_LOG_BYTES):
    """Check (and in auto mode repair) one ext4 rootfs.raw file.

    Returns the dict defined in 工具开发契约.md §4. Never raises for bad input,
    missing tools or e2fsck failures; those map to failed/quarantined.
    """
    try:
        path = os.fspath(raw_path)
    except TypeError:
        path = ""
    chunks = []

    def finish(status, before, after, repaired, sha_before, sha_after,
               lossy=False, lossy_reasons=None):
        return _make_record(
            status,
            before,
            after,
            repaired,
            sha_before,
            sha_after,
            "\n".join(chunks) + "\n",
            log_dir,
            path or "rootfs.raw",
            max_log_bytes,
            lossy=lossy,
            lossy_reasons=lossy_reasons,
        )

    def fail(reason, sha_before=""):
        chunks.append(f"preflight/failure: {reason}")
        return finish("failed", {"rc": -1, "summary": reason}, None, False, sha_before, sha_before)

    if mode not in VALID_MODES:
        return fail(f"invalid mode: {mode!r} (expected one of {', '.join(VALID_MODES)})")

    tool = find_e2fsck()
    if not tool:
        return fail("e2fsck/fsck.ext4 not found (install e2fsprogs or set CUBEMIGRATE_E2FSCK)")

    if not path:
        return fail("raw_path is empty")
    try:
        st = os.lstat(path)
    except OSError as exc:
        return fail(f"cannot stat raw_path: {exc}")
    if not stat.S_ISREG(st.st_mode):
        return fail("raw_path is not a regular file (refusing symlink/device/dir)")

    try:
        sha_before = sha256_file(path)
    except OSError as exc:
        return fail(f"cannot read raw_path: {exc}")

    if st.st_size == 0:
        return fail("empty file (0 bytes)", sha_before)
    if st.st_size < _EXT_MAGIC_OFFSET + 2 or not _has_ext_magic(path):
        return fail("not an ext2/ext3/ext4 filesystem (bad superblock magic)", sha_before)
    expected_size = _ext_expected_size(path)
    if expected_size is not None and st.st_size < expected_size:
        return fail(
            f"truncated ext4 image: file size {st.st_size} < superblock size {expected_size}",
            sha_before,
        )

    chunks.append(f"file={path} size={st.st_size} sha256_before={sha_before}")
    chunks.append(f"tool={tool} mode={mode}")

    def run_step(flags):
        rc, out = _run_e2fsck(tool, flags, path)
        chunks.append(f"$ {tool} {' '.join(flags)} {path}")
        chunks.append(f"rc={rc}")
        chunks.append(out.rstrip("\n"))
        return rc, out

    before_rc, before_out = run_step(["-n"])
    before = {"rc": before_rc, "summary": _summarize(before_rc, before_out)}

    if before_rc == 0:
        chunks.append("result: clean (no repair needed)")
        return finish("clean", before, None, False, sha_before, sha_before)

    before_lossy = detect_lossy_reasons(before_out)
    if mode == "never":
        chunks.append("result: quarantined (mode=never, errors present, not repaired)")
        return finish("quarantined", before, None, False, sha_before, sha_before,
                      lossy=bool(before_lossy), lossy_reasons=before_lossy)

    if mode == "strict":
        chunks.append("result: failed (mode=strict, errors present, repair forbidden)")
        return finish("failed", before, None, False, sha_before, sha_before,
                      lossy=bool(before_lossy), lossy_reasons=before_lossy)

    # mode == "auto": attempt non-interactive repair, then re-check.
    repair_rc, repair_out = run_step(["-fy"])
    chunks.append(f"repair_rc={repair_rc} repair_summary={_summarize(repair_rc, repair_out)}")
    after_rc, after_out = run_step(["-n"])
    after = {"rc": after_rc, "summary": _summarize(after_rc, after_out)}
    try:
        sha_after = sha256_file(path)
    except OSError as exc:
        chunks.append(f"cannot re-hash raw_path after repair: {exc}")
        sha_after = ""

    lossy_reasons = detect_lossy_reasons("\n".join([before_out, repair_out]))
    if after_rc == 0:
        chunks.append("result: repaired (re-check clean)")
        if lossy_reasons:
            chunks.append("lossy: possible data loss detected: " + "; ".join(lossy_reasons))
        return finish("repaired", before, after, True, sha_before, sha_after,
                      lossy=bool(lossy_reasons), lossy_reasons=lossy_reasons)

    chunks.append("result: quarantined (repair attempted, re-check still reports errors)")
    return finish("quarantined", before, after, False, sha_before, sha_after,
                  lossy=bool(lossy_reasons), lossy_reasons=lossy_reasons)


def _is_sha(value):
    return isinstance(value, str) and bool(_SHA256_RE.match(value))


def _valid_step(step):
    return (
        isinstance(step, dict)
        and isinstance(step.get("rc"), int)
        and not isinstance(step.get("rc"), bool)
        and isinstance(step.get("summary"), str)
    )


def validate_fsck_record(record):
    """Validate a check_and_repair() record for import/export gating.

    Returns (True, reason) only for a schema-valid record whose rootfs is
    importable (status clean or repaired). quarantined/failed/malformed records
    return (False, reason).
    """
    if not isinstance(record, dict):
        return False, "fsck record is not an object"
    status = record.get("status")
    if status not in VALID_STATUSES:
        return False, f"invalid fsck status: {status!r}"
    if record.get("tool") != TOOL_NAME:
        return False, f"invalid fsck tool: {record.get('tool')!r}"
    before = record.get("before")
    if not _valid_step(before):
        return False, "invalid fsck before block"
    after = record.get("after")
    if after is not None and not _valid_step(after):
        return False, "invalid fsck after block"
    repaired = record.get("repaired")
    if not isinstance(repaired, bool):
        return False, "fsck repaired flag is not boolean"
    sha_before = record.get("sha256_before")
    sha_after = record.get("sha256_after")
    if not isinstance(sha_before, str) or not isinstance(sha_after, str):
        return False, "fsck sha256 fields must be strings"
    if not isinstance(record.get("log"), str):
        return False, "fsck log field must be a string"
    lossy = record.get("lossy", False)
    if not isinstance(lossy, bool):
        return False, "fsck lossy flag is not boolean"
    reasons = record.get("lossy_reasons", [])
    if not isinstance(reasons, list) or any(not isinstance(r, str) for r in reasons):
        return False, "fsck lossy_reasons must be a list of strings"
    accepted_lossy = record.get("accepted_lossy", False)
    if not isinstance(accepted_lossy, bool):
        return False, "fsck accepted_lossy flag is not boolean"

    if status in ("quarantined", "failed"):
        return False, f"rootfs fsck status is {status}: {before['summary']}"

    if not _is_sha(sha_before) or not _is_sha(sha_after):
        return False, "fsck record missing valid sha256_before/sha256_after"

    if status == "clean":
        if before["rc"] != 0:
            return False, "clean record has nonzero before rc"
        if repaired:
            return False, "clean record must not be marked repaired"
        if after is not None:
            return False, "clean record must not carry an after block"
        if sha_before != sha_after:
            return False, "clean record sha256 changed without repair"
        if lossy:
            return False, "clean record must not be marked lossy"
        if accepted_lossy:
            return False, "clean record must not be marked accepted_lossy"
        return True, "clean"

    # status == "repaired"
    if before["rc"] == 0:
        return False, "repaired record has clean before rc"
    if not repaired:
        return False, "repaired record must be marked repaired"
    if after is None:
        return False, "repaired record missing after block"
    if after["rc"] != 0:
        return False, "repaired record after rc is not 0"
    if sha_before == sha_after:
        return False, "repaired record sha256 did not change"
    if lossy:
        detail = "; ".join(reasons) or "e2fsck output indicates data loss"
        if not accepted_lossy:
            return False, (
                f"repaired rootfs is lossy (possible data loss: {detail}); "
                "quarantine/rebuild or re-export with --accept-lossy-repair")
        return True, f"repaired (lossy accepted: {detail})"
    if accepted_lossy:
        return False, "repaired record accepted_lossy=true but lossy is false"
    return True, "repaired"
