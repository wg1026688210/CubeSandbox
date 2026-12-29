"""Test-only stub of T2's fsck_gate contract (NOT the production module).

Implements check_and_repair/validate_fsck_record with real e2fsck so T1 tests
can exercise the export/validate integration before T2's module is merged.
"""
import hashlib
import os
import shutil
import subprocess


def _tool():
    for cand in ("/usr/sbin/e2fsck", "/sbin/e2fsck", shutil.which("e2fsck"),
                 "/usr/sbin/fsck.ext4", shutil.which("fsck.ext4")):
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    raise RuntimeError("e2fsck not found")


def _sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def _run(tool, args):
    p = subprocess.run([tool] + args, capture_output=True, text=True, env={**os.environ, "LC_ALL": "C"})
    out = ((p.stdout or "") + "\n" + (p.stderr or "")).strip()
    lines = [ln for ln in out.splitlines() if ln.strip()]
    summary = lines[-1][:300] if lines else ""
    return p.returncode, summary, out


def check_and_repair(raw_path, *, mode="auto", log_dir=None, max_log_bytes=1 << 20):
    tool = _tool()
    sha_before = _sha(raw_path)
    rc, summary, out = _run(tool, ["-n", "-f", raw_path])
    before = {"rc": rc, "summary": summary}
    after = None
    repaired = False
    log_text = out
    if rc == 0:
        status = "clean"
    elif mode in ("never", "strict"):
        status = "quarantined" if mode == "never" else "failed"
    elif mode == "auto":
        rc_fix, _summary_fix, out_fix = _run(tool, ["-fy", raw_path])
        rc2, summary2, out2 = _run(tool, ["-n", "-f", raw_path])
        after = {"rc": rc2, "summary": summary2}
        log_text += "\n--repair--\n" + out_fix + "\n--after--\n" + out2
        repaired = True
        status = "repaired" if rc2 == 0 else "quarantined"
    else:
        raise ValueError(f"unknown mode {mode!r}")
    sha_after = _sha(raw_path)
    log_path = ""
    if log_dir:
        os.makedirs(log_dir, exist_ok=True)
        log_path = os.path.join(log_dir, "fsck.log")
        with open(log_path, "w") as f:
            f.write(log_text[:max_log_bytes])
    return {
        "status": status,
        "before": before,
        "after": after,
        "repaired": repaired,
        "sha256_before": sha_before,
        "sha256_after": sha_after,
        "tool": "e2fsck",
        "log": log_path,
    }


def validate_fsck_record(record):
    if not isinstance(record, dict):
        return False, "record is not an object"
    if record.get("status") not in ("clean", "repaired", "quarantined", "failed"):
        return False, "bad status"
    if not isinstance(record.get("before"), dict) or not isinstance(record["before"].get("rc"), int):
        return False, "bad before"
    if record.get("after") is not None and not isinstance(record.get("after"), dict):
        return False, "bad after"
    for key in ("sha256_before", "sha256_after"):
        val = record.get(key)
        if not isinstance(val, str) or len(val) != 64:
            return False, f"bad {key}"
    if not isinstance(record.get("repaired"), bool):
        return False, "bad repaired"
    if record["status"] == "repaired" and not record["repaired"]:
        return False, "repaired status without repaired=true"
    return True, "ok"
