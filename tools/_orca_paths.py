#!/usr/bin/env python3
"""Cross-platform Orca path helpers, safe read-only SQLite access, and atomic writes."""

import os
import re
import sqlite3
import sys
import tempfile
import urllib.parse


def default_orca_data_dir():
    """Return Orca's application data directory (ORCA_DATA_DIR -> ORCA_USER_DATA_PATH -> OS default)."""
    for env_key in ("ORCA_DATA_DIR", "ORCA_USER_DATA_PATH"):
        env_dir = os.environ.get(env_key)
        if env_dir:
            return os.path.abspath(os.path.expanduser(env_dir))
    if sys.platform == "darwin":
        return os.path.expanduser("~/Library/Application Support/orca")
    if sys.platform.startswith("win"):
        appdata = os.environ.get("APPDATA") or os.path.expanduser("~")
        return os.path.join(appdata, "orca")
    xdg_config = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    xdg_data = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    for cand in (os.path.join(xdg_config, "orca"), os.path.join(xdg_data, "orca")):
        if os.path.isdir(cand):
            return cand
    return os.path.join(xdg_config, "orca")


def default_bots_root():
    env_dir = os.environ.get("ORCA_BOTS_DIR")
    if env_dir:
        return os.path.abspath(os.path.expanduser(env_dir))
    return os.path.expanduser("~/.orca/bots")


def detect_bot_home(start_dir=None):
    """Return start_dir (or cwd) as the bot home directory."""
    return os.path.abspath(os.path.expanduser(start_dir or os.getcwd()))


def claude_project_slug(path):
    """Encode an absolute directory path into Claude Code's ~/.claude/projects/<slug> ASCII slug."""
    real = os.path.realpath(path)
    return re.sub(r"[^A-Za-z0-9-]", "-", real)


def ro_conn(path):
    """Open an existing SQLite database strictly read-only with PRAGMA query_only = ON."""
    if not os.path.exists(path):
        raise FileNotFoundError(f"SQLite database not found: {path}")
    # Handle Windows drive-letter paths cleanly for SQLite file: URIs
    norm = os.path.abspath(path).replace("\\", "/")
    if not norm.startswith("/"):
        norm = "/" + norm
    quoted = urllib.parse.quote(norm, safe="/:")
    c = None
    try:
        c = sqlite3.connect(f"file:{quoted}?mode=ro", uri=True, timeout=10)
        c.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchall()
    except sqlite3.OperationalError as exc:
        if c is not None:
            try:
                c.close()
            except Exception:
                pass
        if "unable to open database file" not in str(exc).lower() or os.path.exists(path + "-wal"):
            raise
        c = sqlite3.connect(f"file:{quoted}?mode=ro&immutable=1", uri=True, timeout=10)
        c.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchall()
    c.execute("PRAGMA query_only = ON")
    c.row_factory = sqlite3.Row
    return c


def safe_chmod(path, mode):
    """Best-effort chmod (skips POSIX permission bits safely on Windows)."""
    if sys.platform.startswith("win"):
        return
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def atomic_write_bytes(dest_path, data, mode=0o600, create_dirs=True):
    """Atomically write bytes to dest_path with owner-only permissions on POSIX and safe fallback on Windows."""
    target_dir = os.path.dirname(os.path.abspath(dest_path))
    if create_dirs:
        os.makedirs(target_dir, mode=0o700, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".tmp-", dir=target_dir)
    try:
        if hasattr(os, "fchmod") and not sys.platform.startswith("win"):
            try:
                os.fchmod(fd, mode)
            except OSError:
                pass
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp_path, dest_path)
        safe_chmod(dest_path, mode)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def atomic_write_text(dest_path, content, mode=0o600, create_dirs=True):
    atomic_write_bytes(dest_path, content.encode("utf-8"), mode=mode, create_dirs=create_dirs)
