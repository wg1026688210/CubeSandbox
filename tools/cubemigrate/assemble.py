#!/usr/bin/env python3
"""Reconstruct raw images from CubeS3lvol export manifests (v0.7.2 format).

Adapted from /home/wgcn007/migration-verify/v1/assemble_manifest.py (28 tests
there). Supports manifest v2/v3, ref/dense layouts, partial chunks, holes,
srcs/src_idx multi-prefix refs, and SPDK crc32c (Castagnoli, init 0, no final
inversion). Object store is injected: ObjectStore.get(key) -> bytes.
"""
import base64
import hashlib
import io
import json
import os
import struct
import sys
import uuid
from pathlib import Path

BLOCK_SIZE = 4096
S3_EXPORT_MAX_SOURCES = 16
S3_EXPORT_REF_WIRE_SIZE = 16
S3_EXPORT_PARTIAL_WIRE_SIZE = 4


class ManifestError(ValueError):
    """Manifest is malformed, inconsistent, or fails its crc."""


class ObjectError(RuntimeError):
    """A chunk object is missing or has the wrong length."""


def crc32c_raw(data: bytes, crc: int = 0) -> int:
    """SPDK crc32c for one buffer, continuing from crc (no final xor)."""
    poly = 0x82F63B78
    crc &= 0xFFFFFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ (poly if crc & 1 else 0)
    return crc & 0xFFFFFFFF


def _b64_exact(value, n, what):
    if not isinstance(value, str):
        raise ManifestError("%s is not a base64 string" % what)
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception as exc:
        raise ManifestError("%s is not valid base64: %s" % (what, exc))
    if len(raw) != n:
        raise ManifestError("%s decodes to %d bytes, want %d" % (what, len(raw), n))
    return raw


def _need(obj, name):
    if name not in obj:
        raise ManifestError("manifest is missing required member %r" % name)
    return obj[name]


def validate_manifest(m):
    """Validate like s3_export_manifest_parse(); return a normalized view."""
    if not isinstance(m, dict):
        raise ManifestError("manifest is not a JSON object")

    version = _need(m, "version")
    layout = _need(m, "layout")
    export_uuid = _need(m, "export_uuid")
    src = _need(m, "source")
    if not isinstance(src, dict) or not isinstance(src.get("prefix"), str) \
            or src["prefix"] == "":
        raise ManifestError("source.prefix is required and must be non-empty")

    if not isinstance(version, int) or isinstance(version, bool):
        raise ManifestError("version is not an integer")
    if version < 2 or version > 3:
        raise ManifestError("version %d is not supported (want 2..3)" % version)
    if layout not in ("ref", "dense"):
        raise ManifestError("layout %r is not supported" % layout)

    size_bytes = _need(m, "size_bytes")
    chunk_size = _need(m, "chunk_size")
    block_size = _need(m, "block_size")
    num_chunks = _need(m, "num_chunks")
    present_chunks = _need(m, "present_chunks")
    crc32c = _need(m, "crc32c")
    present_b64 = _need(m, "present")

    if block_size != BLOCK_SIZE:
        raise ManifestError("block_size %r != %d" % (block_size, BLOCK_SIZE))
    if not isinstance(chunk_size, int) or chunk_size < BLOCK_SIZE or \
            (chunk_size & (chunk_size - 1)) != 0:
        raise ManifestError("chunk_size %r must be a power of two >= %d"
                            % (chunk_size, BLOCK_SIZE))
    if not isinstance(size_bytes, int) or size_bytes <= 0:
        raise ManifestError("size_bytes must be > 0")
    if size_bytes % chunk_size != 0:
        raise ManifestError("size_bytes %d is not a whole number of %d-byte chunks"
                            % (size_bytes, chunk_size))
    if num_chunks != size_bytes // chunk_size:
        raise ManifestError("num_chunks %r contradicts geometry %d"
                            % (num_chunks, size_bytes // chunk_size))
    nbytes = (num_chunks + 7) // 8
    present = _b64_exact(present_b64, nbytes, "present bitmap")
    pop = sum(bin(b).count("1") for b in present)
    if present_chunks != pop:
        raise ManifestError("present_chunks %r does not match bitmap popcount %d"
                            % (present_chunks, pop))

    refs = full = partials = None
    srcs = None
    src_idx_bytes = None
    valid_map = {}      # chunk index -> valid_bytes (ref only)
    ref_uuid_map = {}   # chunk index -> raw 16-byte uuid (ref only)

    if layout == "ref":
        if "refs" not in m or "full" not in m or "partials" not in m:
            raise ManifestError("ref manifest needs full, refs and partials")
        full_wire = _b64_exact(m["full"], nbytes, "full bitmap")
        full = bytearray(nbytes)
        partials_raw = m["partials"]
        num_partials = 0
        for i in range(num_chunks):
            p = (present[i // 8] >> (i % 8)) & 1
            f = (full_wire[i // 8] >> (i % 8)) & 1
            if p and not f:
                num_partials += 1
        refs = _b64_exact(m["refs"], pop * S3_EXPORT_REF_WIRE_SIZE, "ref table")
        partials = _b64_exact(partials_raw,
                              num_partials * S3_EXPORT_PARTIAL_WIRE_SIZE,
                              "partial length table")
        ref_at = 0
        part_at = 0
        for i in range(num_chunks):
            p = (present[i // 8] >> (i % 8)) & 1
            if not p:
                continue
            f = (full_wire[i // 8] >> (i % 8)) & 1
            ref_uuid_map[i] = refs[ref_at:ref_at + S3_EXPORT_REF_WIRE_SIZE]
            ref_at += S3_EXPORT_REF_WIRE_SIZE
            if f:
                vb = chunk_size
                full[i // 8] |= 1 << (i % 8)
            else:
                vb = struct.unpack("<I", partials[part_at:part_at + 4])[0]
                part_at += 4
                if vb == 0 or vb >= chunk_size:
                    raise ManifestError(
                        "chunk %d listed partial with valid_bytes %d, outside 1..%d"
                        % (i, vb, chunk_size - 1))
            valid_map[i] = vb

        has_srcs = "srcs" in m and m["srcs"] is not None
        has_src_idx = "src_idx" in m and m["src_idx"] is not None
        if has_srcs != has_src_idx:
            raise ManifestError("manifest has %s but not %s"
                                % ("srcs" if has_srcs else "src_idx",
                                   "src_idx" if has_srcs else "srcs"))
        if has_srcs:
            if version < 3:
                raise ManifestError("version %d manifest carries a source table"
                                    % version)
            raw_srcs = m["srcs"]
            if not isinstance(raw_srcs, list) or len(raw_srcs) == 0:
                raise ManifestError("empty or malformed srcs table")
            if 1 + len(raw_srcs) > S3_EXPORT_MAX_SOURCES:
                raise ManifestError("more than %d sources" % S3_EXPORT_MAX_SOURCES)
            srcs = []
            for n, e in enumerate(raw_srcs, 1):
                if not isinstance(e, dict) or not isinstance(e.get("prefix"), str) \
                        or e["prefix"] == "":
                    raise ManifestError("srcs[%d] has no non-empty prefix" % (n - 1))
                srcs.append(e)
            src_idx_bytes = _b64_exact(m["src_idx"], pop, "source indices")
            total = 1 + len(srcs)
            at = 0
            for i in range(num_chunks):
                p = (present[i // 8] >> (i % 8)) & 1
                if not p:
                    continue
                idx = src_idx_bytes[at]
                at += 1
                if idx >= total:
                    raise ManifestError("chunk %d names source %d of %d"
                                        % (i, idx, total))
    else:  # dense
        if "refs" in m and m["refs"] is not None:
            raise ManifestError("dense manifest carries a ref table")
        if ("full" in m and m["full"] is not None) or \
                ("partials" in m and m["partials"] is not None):
            raise ManifestError("dense manifest carries a full bitmap or partials")

    # crc32c, exactly in s3_export_manifest_seal() order.
    crc = crc32c_raw(present, 0)
    if layout == "ref":
        crc = crc32c_raw(bytes(full), crc)
        for i in range(num_chunks):
            if (present[i // 8] >> (i % 8)) & 1:
                crc = crc32c_raw(ref_uuid_map[i], crc)
        for i in range(num_chunks):
            if ((present[i // 8] >> (i % 8)) & 1) and \
                    not ((full[i // 8] >> (i % 8)) & 1):
                crc = crc32c_raw(struct.pack("<I", valid_map[i]), crc)
        if version >= 3 and src_idx_bytes is not None:
            present_idx = [src_idx_bytes[j] for j in range(pop)]
            crc = crc32c_raw(bytes(present_idx), crc)
    if crc != crc32c:
        raise ManifestError("manifest crc mismatch: got %d, want %d"
                            % (crc, crc32c))

    return {
        "version": version,
        "layout": layout,
        "export_uuid": export_uuid,
        "source_prefix": src["prefix"],
        "size_bytes": size_bytes,
        "chunk_size": chunk_size,
        "num_chunks": num_chunks,
        "present": present,
        "full": bytes(full) if full is not None else None,
        "ref_uuid_map": ref_uuid_map,
        "valid_map": valid_map,
        "srcs": srcs,
        "src_idx": src_idx_bytes,
    }


def chunk_object_key(v, i, present_ordinal):
    """Return (object key, bytes to read) for present chunk i."""
    if v["layout"] == "dense":
        key = "%s/exports/%s/%016x" % (v["source_prefix"], v["export_uuid"], i)
        return key, v["chunk_size"]
    if v["src_idx"] is None:
        sidx = 0
    else:
        sidx = v["src_idx"][present_ordinal]
    if sidx == 0:
        prefix = v["source_prefix"]
    else:
        prefix = v["srcs"][sidx - 1]["prefix"]
    uuid_raw = v["ref_uuid_map"][i]
    key = "%s/data/%s" % (prefix, str(uuid.UUID(bytes=uuid_raw)))
    return key, v["valid_map"][i]


def assemble(m, store, out, sparse=False):
    """Write the raw image described by manifest m to binary file-like out.

    sparse=True seeks over holes (file becomes sparse; final size still exact).
    """
    v = validate_manifest(m)
    chunk_size = v["chunk_size"]
    total_size = v["size_bytes"]
    zero_chunk = b"\x00" * chunk_size
    present = v["present"]
    hasher = hashlib.sha256()
    present_ordinal = 0
    stats = {"chunks": v["num_chunks"], "present": 0, "holes": 0,
             "bytes_read": 0, "bytes_written": total_size, "sparse": bool(sparse)}
    for i in range(v["num_chunks"]):
        is_present = (present[i // 8] >> (i % 8)) & 1
        if not is_present:
            if sparse:
                out.seek(chunk_size, io.SEEK_CUR)
            else:
                out.write(zero_chunk)
            hasher.update(zero_chunk)
            stats["holes"] += 1
        else:
            key, need = chunk_object_key(v, i, present_ordinal)
            present_ordinal += 1
            try:
                data = store.get(key)
            except KeyError:
                raise ObjectError("missing chunk object: %s" % key)
            except OSError as exc:
                raise ObjectError("cannot read chunk object %s: %s" % (key, exc))
            if not isinstance(data, (bytes, bytearray)):
                raise ObjectError("chunk object %s returned non-bytes" % key)
            if v["layout"] == "dense" and len(data) != chunk_size:
                raise ObjectError("dense chunk object %s is %d bytes, want %d"
                                  % (key, len(data), chunk_size))
            if len(data) < need:
                raise ObjectError("chunk object %s is %d bytes, need %d"
                                  % (key, len(data), need))
            body = bytes(data[:need])
            stats["bytes_read"] += len(data)
            if need < chunk_size:
                body += b"\x00" * (chunk_size - need)
            out.write(body)
            hasher.update(body)
            stats["present"] += 1
    if sparse:
        out.truncate(total_size)
    stats["sha256"] = hasher.hexdigest()
    return stats


def assemble_to_file(manifest, store, out_path, sparse=True):
    """Assemble manifest into out_path atomically (.partial then replace)."""
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = out_path.with_name(out_path.name + ".partial")
    if tmp.exists() or tmp.is_symlink():
        tmp.unlink()
    try:
        with open(tmp, "wb") as out:
            stats = assemble(manifest, store, out, sparse=sparse)
        actual = tmp.stat().st_size
        if actual != manifest["size_bytes"]:
            raise ObjectError("assembled size %d != manifest size_bytes %d"
                              % (actual, manifest["size_bytes"]))
        os.replace(tmp, out_path)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    return stats


class DictStore:
    def __init__(self, objects):
        self.objects = dict(objects)

    def get(self, key):
        if key not in self.objects:
            raise KeyError(key)
        return self.objects[key]

    def fetch_to(self, key, dest):
        with open(dest, "wb") as f:
            f.write(self.get(key))


class DirStore:
    """Directory tree: <root>/<bucket>/<s3 key> or <root>/<s3 key>.

    Read-only; rejects keys escaping the root and symlinked object files.
    """

    def __init__(self, root, bucket=None):
        self.root = Path(root).resolve()
        self.buckets = []
        if bucket:
            self.buckets.append(str(bucket))
        if not self.root.is_dir():
            raise ObjectError("objects dir does not exist: %s" % root)

    def _candidates(self, key):
        if (
            not isinstance(key, str)
            or key == ""
            or key.startswith("/")
            or "\\" in key
            or any(p in ("", ".", "..") for p in key.split("/"))
        ):
            raise ObjectError("unsafe object key: %r" % (key,))
        out = [self.root / b / key for b in self.buckets]
        out.append(self.root / key)
        return out

    def _find(self, key):
        seen = set()
        for cand in self._candidates(key):
            s = str(cand)
            if s in seen:
                continue
            seen.add(s)
            try:
                resolved = cand.resolve(strict=True)
            except OSError:
                continue
            if not str(resolved).startswith(str(self.root) + os.sep):
                continue
            try:
                st = os.lstat(resolved)
            except OSError:
                continue
            if not os.path.isfile(resolved) or os.path.islink(cand):
                continue
            return resolved
        return None

    def get(self, key):
        resolved = self._find(key)
        if resolved is None:
            raise KeyError(key)
        with open(resolved, "rb") as f:
            return f.read()

    def fetch_to(self, key, dest):
        import shutil
        resolved = self._find(key)
        if resolved is None:
            raise KeyError(key)
        shutil.copyfile(resolved, dest)


def load_manifest_file(path):
    try:
        data = json.loads(Path(path).read_text())
    except Exception as exc:
        raise ManifestError("cannot read manifest %s: %s" % (path, exc))
    return data


def main(argv=None):
    import argparse
    p = argparse.ArgumentParser(description="assemble raw image from export manifest")
    p.add_argument("--manifest", required=True)
    p.add_argument("--objects-dir", required=True)
    p.add_argument("--object-bucket", default=None)
    p.add_argument("--out", required=True)
    p.add_argument("--no-sparse", action="store_true")
    args = p.parse_args(argv)
    try:
        m = load_manifest_file(args.manifest)
        stats = assemble_to_file(m, DirStore(args.objects_dir, args.object_bucket),
                                 args.out, sparse=not args.no_sparse)
    except (ManifestError, ObjectError) as exc:
        print("ERROR: %s" % exc, file=sys.stderr)
        return 1
    print(json.dumps(stats, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
