"""Read-only preflight for importing a bundle into a v0.9.1 cubestor cluster."""
import os
import stat
from pathlib import Path

import fsck_gate
from common import COMPONENTS, MigrateError, read_json, redact_text
from validate import validate_bundle

from target import (
    artifact_requirement, build_db, check_artifact_file, http_get_status,
    load_bundle_cases, tcp_check,
)


def _check(checks, name, status, detail, data=None):
    item = {"name": name, "status": status, "detail": redact_text(str(detail))}
    if data is not None:
        item["data"] = data
    checks.append(item)


def _readable_dir(path):
    if not path:
        return False, "not configured"
    try:
        st = os.lstat(path)
    except OSError:
        return False, f"missing directory: {path}"
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return False, f"not a regular directory (or is a symlink): {path}"
    if not os.access(path, os.R_OK | os.X_OK):
        return False, f"directory not readable: {path}"
    return True, str(path)


def _version_candidates(root, comp, version):
    vals = [version]
    if version.startswith("sha256-"):
        vals.append("sha256:" + version[len("sha256-"):])
    elif version.startswith("sha256:"):
        vals.append("sha256-" + version[len("sha256:"):])
    out = []
    for v in vals:
        if v not in out:
            out.append(v)
    return [os.path.join(root, comp, v) for v in out]


def _component_requirements(cases):
    req = {}
    for c in cases:
        if c.get("status") != "ready" or not isinstance(c.get("source"), dict):
            continue
        cv = c["source"].get("component_versions")
        if not isinstance(cv, dict):
            continue
        for comp in COMPONENTS:
            ver = cv.get(comp)
            if isinstance(ver, str) and ver.strip():
                req.setdefault(comp, {}).setdefault(ver.strip(), []).append(c["source_id"])
    return req


def _collect_artifacts(cases, checks):
    by_id = {}
    order = []
    for c in cases:
        if c.get("status") != "ready" or not isinstance(c.get("source"), dict):
            continue
        req = artifact_requirement(c["source"], c["dir"])
        if req is None:
            continue
        aid = req["artifact_id"]
        if aid not in by_id:
            by_id[aid] = {"artifact_id": aid, "sha256": req["sha256"],
                          "size_bytes": req["size_bytes"],
                          "ext4_path": req["ext4_path"], "ext4_paths": [req["ext4_path"]],
                          "cases": [c["source_id"]], "errors": [],
                          "requirements": [req]}
            order.append(aid)
        else:
            entry = by_id[aid]
            if entry["sha256"] != req["sha256"] or entry["size_bytes"] != req["size_bytes"]:
                entry["errors"].append(
                    f"conflicting sha256/size for artifact {aid} across cases "
                    f"(case {c['source_id']})")
            if req["ext4_path"] not in entry["ext4_paths"]:
                entry["ext4_paths"].append(req["ext4_path"])
            entry["cases"].append(c["source_id"])
            entry["requirements"].append(req)

    artifacts = []
    for aid in order:
        entry = by_id[aid]
        for req in entry["requirements"]:
            for err in check_artifact_file(req):
                if err not in entry["errors"]:
                    entry["errors"].append(err)
        entry["aligned_2mib"] = not any("2MiB" in e for e in entry["errors"])
        entry["sha256_ok"] = not any("sha256" in e for e in entry["errors"])
        entry["status"] = "FAIL" if entry["errors"] else "PASS"
        artifacts.append({
            "artifact_id": aid, "sha256": entry["sha256"],
            "size_bytes": entry["size_bytes"], "ext4_path": entry["ext4_path"],
            "ext4_paths": entry["ext4_paths"], "cases": entry["cases"],
            "aligned_2mib": entry["aligned_2mib"],
            "sha256_ok": entry["sha256_ok"],
            "status": entry["status"], "errors": entry["errors"],
        })
    bad = [a for a in artifacts if a["status"] == "FAIL"]
    if bad:
        detail = "; ".join(f"{a['artifact_id']}: {', '.join(a['errors'])}" for a in bad)
        _check(checks, "shared_artifacts", "FAIL", detail, artifacts)
    elif artifacts:
        _check(checks, "shared_artifacts", "PASS",
               f"{len(artifacts)} unique artifact(s) present and verified", artifacts)
    else:
        _check(checks, "shared_artifacts", "PASS", "no shared artifacts required", artifacts)
    return artifacts


def run_preflight(bundle_dir, cfg, node=None, dry_run=False, db=None, runner=None,
                  http_getter=None):
    checks = []
    warnings = []
    ops = cfg["ops"]
    bundle = Path(os.path.abspath(str(bundle_dir)))
    report = {
        "tool": "cubemigrate-ops", "command": "preflight",
        "bundle": str(bundle), "node": node, "dry_run": bool(dry_run),
        "status": "FAIL", "checks": checks, "warnings": warnings,
        "cases": [], "components_required": {}, "components_missing": [],
        "artifacts": [],
    }

    # 1. Bundle / source.json / fsck validation.
    res = validate_bundle(bundle)
    errors = list(res.errors)
    warnings.extend(res.warnings)
    ready_ids = []
    bad_fsck = []
    try:
        _bj, cases = load_bundle_cases(bundle)
    except MigrateError as exc:
        errors.append(str(exc))
        cases = []
    for c in cases:
        sid = c["source_id"]
        c["target_id"] = None
        if c.get("status") == "ready":
            ready_ids.append(sid)
            fsck_p = c["dir"] / "fsck.json"
            try:
                rec = read_json(fsck_p, "fsck.json")
                ok, reason = fsck_gate.validate_fsck_record(rec)
                if not ok:
                    bad_fsck.append(f"{sid}: {reason}")
                elif rec.get("lossy"):
                    reasons = "; ".join(rec.get("lossy_reasons") or []) or "e2fsck data-loss markers"
                    warnings.append(
                        f"{sid}: fsck repaired rootfs accepted with possible data loss "
                        f"(lossy: {reasons}); rebuild recommended")
            except MigrateError as exc:
                bad_fsck.append(f"{sid}: {exc}")
        report["cases"].append({
            "source_id": sid, "source_kind": (c.get("source") or {}).get("source_kind"),
            "status": c.get("status"),
        })
    non_ready = [c["source_id"] for c in cases if c.get("status") != "ready"]
    if non_ready:
        errors.append(f"non-ready case(s) in bundle: {', '.join(str(x) for x in non_ready)}")
    if errors:
        _check(checks, "bundle_validate", "FAIL",
               "bundle validation failed: " + "; ".join(errors))
    else:
        _check(checks, "bundle_validate", "PASS",
               f"bundle valid ({len(cases)} case(s), {len(res.checks)} checks)")
    if bad_fsck:
        _check(checks, "fsck_records", "FAIL", "; ".join(bad_fsck))
    elif ready_ids:
        _check(checks, "fsck_records", "PASS", f"{len(ready_ids)} ready case fsck record(s) valid")
    else:
        _check(checks, "fsck_records", "WARN", "no ready cases to check")

    # 2. Target cubestor service/health + directories.
    health = []
    for label, key in (("cubestor_shared_root", "shared_root"),
                       ("cubestor_local_root", "local_root")):
        ok, msg = _readable_dir(ops.get(key))
        health.append({"name": label, "ok": ok, "detail": msg})
    health_cmd = ops.get("cubestor_health_cmd")
    if health_cmd:
        from target import Runner
        r = (runner or Runner()).run(list(health_cmd), timeout=int(ops.get("http_timeout") or 10) * 6)
        ok = r.get("rc") == 0
        detail = (r.get("stdout") or r.get("stderr") or "").strip()[:400]
        health.append({"name": "cubestor_health_cmd", "ok": ok,
                       "detail": detail or f"rc={r.get('rc')}"})
    if all(h["ok"] for h in health):
        _check(checks, "cubestor_service", "PASS",
               ", ".join(h["name"] for h in health) + " ok")
    else:
        _check(checks, "cubestor_service", "FAIL",
               "; ".join(f"{h['name']}: {h['detail']}" for h in health if not h["ok"]))

    # 3. Offline source root readability (+ optional package presence).
    offline_root = ops.get("offline_source_root")
    if node and isinstance(offline_root, str):
        offline_root = offline_root.replace("{node}", node)
    ok, msg = _readable_dir(offline_root)
    if ok:
        missing_pkgs = []
        for c in cases:
            sid = c["source_id"]
            if not sid:
                continue
            cands = [os.path.join(offline_root, bundle.name, "cases", sid),
                     os.path.join(offline_root, "cases", sid)]
            if not any(os.path.isdir(p) for p in cands):
                missing_pkgs.append(sid)
        if missing_pkgs:
            _check(checks, "offline_source_root", "WARN",
                   f"{offline_root} readable; case package(s) not staged yet: "
                   f"{', '.join(missing_pkgs)}")
            warnings.append(f"offline source packages missing under {offline_root}: {missing_pkgs}")
        else:
            _check(checks, "offline_source_root", "PASS",
                   f"{offline_root} readable; all case packages present")
    else:
        _check(checks, "offline_source_root", "FAIL", msg)
    report["offline_source_root"] = offline_root

    # 4. Component versions coverage.
    req = _component_requirements(cases)
    comp_report = {comp: sorted(vers) for comp, vers in req.items()}
    report["components_required"] = comp_report
    cv_root = ops.get("component_versions_root") or ""
    if node:
        cv_root = cv_root.replace("{node}", node)
    missing = []
    for comp in sorted(req):
        for ver in sorted(req[comp]):
            cands = _version_candidates(cv_root, comp, ver)
            found = next((p for p in cands
                          if os.path.isdir(p) and not os.path.islink(p)), None)
            if not found:
                missing.append({"component": comp, "version": ver,
                                "expected":" or ".join(cands),
                                "cases": req[comp][ver]})
    report["components_missing"] = missing
    report["component_versions_root"] = cv_root
    if missing:
        _check(checks, "component_versions", "FAIL",
               "missing component versions: " + "; ".join(
                   f"{m['component']}/{m['version']} (expected {m['expected']})"
                   for m in missing), missing)
    elif req:
        total = sum(len(v) for v in req.values())
        _check(checks, "component_versions", "PASS",
               f"all {total} required component version(s) present under {cv_root}")
    else:
        _check(checks, "component_versions", "WARN", "no component_versions in bundle")

    # 5. Shared artifact requirements.
    report["artifacts"] = _collect_artifacts(cases, checks)

    # 6. Optional target DB/API reachability (dry-run skips side effects).
    if dry_run:
        _check(checks, "target_db", "SKIP", "dry-run: not connecting")
        _check(checks, "target_api", "SKIP", "dry-run: not connecting")
    else:
        if db is None:
            try:
                db = build_db(cfg, runner=runner, required=False)
            except MigrateError as exc:
                db = None
                _check(checks, "target_db", "FAIL", str(exc))
            else:
                if db is None:
                    _check(checks, "target_db", "SKIP",
                           "target MySQL not configured")
        if db is not None:
            try:
                db.ping()
                _check(checks, "target_db", "PASS", "SELECT 1 ok")
            except Exception as exc:
                _check(checks, "target_db", "FAIL", f"ping failed: {exc}")

        master_url = ops.get("master_url")
        if not master_url:
            _check(checks, "target_api", "SKIP", "master_url not configured")
        else:
            try:
                timeout = ops.get("http_timeout") or 10
                if ops.get("api_health_url"):
                    getter = http_getter or http_get_status
                    status = getter(ops["api_health_url"], timeout)
                    ok = 200 <= int(status) < 300
                    detail = f"GET health -> HTTP {status}"
                else:
                    ok, detail = tcp_check(master_url, timeout)
            except Exception as exc:
                ok, detail = False, f"probe failed: {type(exc).__name__}: {exc}"
            _check(checks, "target_api", "PASS" if ok else "FAIL", detail)

    if any(c["status"] == "FAIL" for c in checks):
        report["status"] = "FAIL"
    else:
        report["status"] = "PASS"
    return report
