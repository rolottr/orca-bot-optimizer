#!/usr/bin/env python3
"""Freeze, verify, and atomically apply staged files with SHA-256 drift protection and 0600 backups."""

import argparse
import hashlib
import json
import os
import stat
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _orca_paths import atomic_write_bytes, safe_chmod


ORCA_MANAGED_FILENAMES = {"agents.md", "claude.md", "bot.json"}
SYSTEM_SYMLINKS = {"/var", "/tmp", "/etc", "/home"}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _check_no_symlink_components(dst):
    if os.path.islink(dst):
        raise ValueError(f"Refusing symlink destination: {dst}")
    abs_dst = os.path.abspath(dst)
    # Allow canonical OS root/home symlinks (e.g. /var -> /private/var on macOS, /home -> /mnt/home on Linux)
    home_orig = os.path.abspath(os.path.expanduser("~"))
    home_real = os.path.realpath(home_orig)
    allowed_symlinks = set(SYSTEM_SYMLINKS)
    if home_orig != home_real:
        cur_h = home_orig
        while cur_h and cur_h != os.path.dirname(cur_h):
            if os.path.islink(cur_h):
                allowed_symlinks.add(cur_h)
            cur_h = os.path.dirname(cur_h)

    cur = os.path.dirname(abs_dst)
    while cur and cur != os.path.dirname(cur):
        if cur not in allowed_symlinks and os.path.islink(cur):
            raise ValueError(f"Refusing destination under symlinked directory {cur}: {dst}")
        cur = os.path.dirname(cur)


def freeze_manifest(manifest_path, file_paths):
    if not file_paths:
        raise ValueError("At least one file path is required for --freeze")
    entries = {}
    for raw_p in file_paths:
        p = os.path.abspath(os.path.expanduser(raw_p))
        if not os.path.isfile(p):
            raise FileNotFoundError(f"Cannot freeze missing or non-regular file: {p}")
        entries[p] = {
            "sha256": sha256_file(p),
            "bytes": os.path.getsize(p),
        }
    manifest = {
        "version": 1,
        "frozen_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "files": dict(sorted(entries.items())),
    }
    atomic_write_bytes(manifest_path, (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8"), mode=0o600)
    return manifest


def load_manifest(manifest_path):
    mp = os.path.abspath(os.path.expanduser(manifest_path))
    if not os.path.isfile(mp):
        raise FileNotFoundError(f"Manifest not found: {mp}")
    with open(mp, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or not isinstance(data.get("files"), dict) or not data["files"]:
        raise ValueError(f"Invalid manifest structure: {mp}")
    return data


def verify_manifest(manifest_path):
    data = load_manifest(manifest_path)
    mismatches = []
    for path, meta in data["files"].items():
        expected_sha = meta.get("sha256")
        expected_bytes = meta.get("bytes")
        if not os.path.isfile(path):
            mismatches.append({"path": path, "reason": "missing"})
            continue
        actual_sha = sha256_file(path)
        actual_bytes = os.path.getsize(path)
        if actual_sha != expected_sha or (expected_bytes is not None and actual_bytes != expected_bytes):
            mismatches.append({
                "path": path,
                "reason": "sha256_mismatch",
                "expected": expected_sha,
                "actual": actual_sha,
            })
    return data, mismatches


def apply_staged(manifest_path, mappings, backup_dir):
    if not mappings:
        raise ValueError("At least one --map src=dst is required for --apply")
    if not backup_dir:
        raise ValueError("--backup-dir is required for --apply")

    manifest, mismatches = verify_manifest(manifest_path)
    if mismatches:
        raise ValueError(f"Manifest verification failed (drift detected): {mismatches}")

    backup_root = os.path.abspath(os.path.expanduser(backup_dir))
    if os.path.islink(backup_root):
        raise ValueError(f"Refusing symlink backup directory: {backup_root}")
    if os.path.exists(backup_root) and not os.path.isdir(backup_root):
        raise NotADirectoryError(f"Backup path exists and is not a directory: {backup_root}")

    parsed_maps = []
    seen_dsts = set()
    seen_canon_dsts = set()
    for idx, item in enumerate(mappings):
        if "=" not in item:
            raise ValueError(f"Invalid --map entry (expected src=dst): {item}")
        src_raw, dst_raw = item.split("=", 1)
        src = os.path.abspath(os.path.expanduser(src_raw))
        dst = os.path.abspath(os.path.expanduser(dst_raw))
        if src not in manifest["files"]:
            raise ValueError(f"Source file is not in frozen manifest: {src}")

        canon_dst = os.path.realpath(dst)
        norm_canon_dst = os.path.normcase(canon_dst)
        if sys.platform == "darwin":
            norm_canon_dst = norm_canon_dst.lower()
        if (
            os.path.basename(dst).lower() in ORCA_MANAGED_FILENAMES
            or os.path.basename(canon_dst).lower() in ORCA_MANAGED_FILENAMES
        ):
            raise ValueError(f"Refusing to overwrite Orca-managed file: {dst}")

        if dst in seen_dsts or norm_canon_dst in seen_canon_dsts:
            raise ValueError(f"Duplicate canonical destination in --map: {dst} -> {canon_dst}")
        seen_dsts.add(dst)
        seen_canon_dsts.add(norm_canon_dst)

        _check_no_symlink_components(dst)

        if os.path.isdir(dst):
            raise IsADirectoryError(f"Destination is a directory: {dst}")

        parent_dir = os.path.dirname(dst)
        if not os.path.isdir(parent_dir):
            raise FileNotFoundError(f"Destination parent directory does not exist: {parent_dir}")
        if not os.access(parent_dir, os.W_OK | os.X_OK):
            raise PermissionError(f"Destination parent directory is not writable: {parent_dir}")

        backup_path = None
        if os.path.lexists(dst):
            safe_name = f"{idx:02d}-{os.path.basename(dst)}.bak"
            backup_path = os.path.join(backup_root, safe_name)
            if os.path.lexists(backup_path):
                raise FileExistsError(f"Refusing to overwrite existing backup file: {backup_path}")

        parsed_maps.append((src, dst, manifest["files"][src]["sha256"], backup_path))

    staged_payloads = []
    for src, dst, expected_sha, backup_path in parsed_maps:
        with open(src, "rb") as fh:
            payload = fh.read()
        actual_sha = hashlib.sha256(payload).hexdigest()
        if actual_sha != expected_sha:
            raise ValueError(f"Post-verification drift detected on {src}: {actual_sha} != {expected_sha}")
        src_mode = stat.S_IMODE(os.stat(src).st_mode)
        staged_payloads.append((src, dst, expected_sha, payload, backup_path, src_mode))

    os.makedirs(backup_root, mode=0o700, exist_ok=True)
    safe_chmod(backup_root, 0o700)

    applied = []
    rollback_stack = []
    try:
        for src, dst, expected_sha, payload, backup_path, src_mode in staged_payloads:
            existed = os.path.isfile(dst)
            # Preserve existing destination mode, or carry over owner executable bit on new scripts
            target_mode = 0o700 if (src_mode & stat.S_IXUSR) else 0o600
            if existed:
                if backup_path is None:
                    raise RuntimeError(f"Missing planned backup path for existing target: {dst}")
                if os.path.lexists(backup_path):
                    raise FileExistsError(f"Refusing to overwrite existing backup file: {backup_path}")
                target_mode = stat.S_IMODE(os.stat(dst).st_mode)
                with open(dst, "rb") as bfh:
                    atomic_write_bytes(backup_path, bfh.read(), mode=0o600, create_dirs=False)
            rollback_stack.append((dst, existed, backup_path, target_mode))
            atomic_write_bytes(dst, payload, mode=target_mode, create_dirs=False)
            if sha256_file(dst) != expected_sha:
                raise RuntimeError(f"Written destination failed byte verification: {dst}")
            applied.append({"src": src, "dst": dst, "sha256": expected_sha, "backup": backup_path})
    except BaseException as apply_err:
        rollback_errors = []
        for dst, existed, backup_path, orig_mode in reversed(rollback_stack):
            try:
                if existed and backup_path and os.path.isfile(backup_path):
                    with open(backup_path, "rb") as rfh:
                        atomic_write_bytes(dst, rfh.read(), mode=orig_mode, create_dirs=False)
                elif not existed and os.path.lexists(dst):
                    os.unlink(dst)
            except Exception as rb_err:
                rollback_errors.append(f"{dst}: {rb_err}")
        if rollback_errors:
            raise RuntimeError(f"{apply_err}; rollback errors: {rollback_errors}") from apply_err
        raise
    return applied


def main(argv=None):
    ap = argparse.ArgumentParser(description="Freeze, verify, and apply staged files with SHA-256 drift guards.")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--freeze", metavar="MANIFEST", help="Write SHA-256 manifest for given files")
    mode.add_argument("--verify", metavar="MANIFEST", help="Verify all files in manifest match frozen SHA-256")
    mode.add_argument("--apply", metavar="MANIFEST", help="Verify manifest, back up targets (0600), and apply mapped files")
    ap.add_argument("--map", action="append", default=[], help="Source-to-destination mapping src=dst (for --apply)")
    ap.add_argument("--backup-dir", default=None, help="Directory for 0600 target backups (for --apply)")
    ap.add_argument("files", nargs="*", help="Files to freeze (for --freeze)")
    args = ap.parse_args(argv)

    try:
        if args.freeze:
            m = freeze_manifest(args.freeze, args.files)
            print(f"OK frozen {len(m['files'])} file(s) -> {args.freeze}")
            return 0
        if args.verify:
            m, mismatches = verify_manifest(args.verify)
            if mismatches:
                print(f"FAIL drift detected ({len(mismatches)} mismatch(es)): {json.dumps(mismatches)}", file=sys.stderr)
                return 1
            print(f"OK verified {len(m['files'])} file(s) against {args.verify}")
            return 0
        if args.apply:
            applied = apply_staged(args.apply, args.map, args.backup_dir)
            print(f"OK applied {len(applied)} file(s) with backups in {args.backup_dir}")
            return 0
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
