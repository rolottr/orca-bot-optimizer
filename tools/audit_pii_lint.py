#!/usr/bin/env python3
"""Read-only PII, secret-prefix, 0-byte markdown, and permission linter for audit directories."""

import argparse
import json
import os
import re
import stat
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _secrets import BEARER_LITERAL_RE, DOC_PLACEHOLDER_RE, REAL_SECRET_RE, token_prefix_label


EMAIL_RE = re.compile(
    r"(?<![\w.%+\-])((?:[\w.+\-]|%(?!40))+)(?:@|%40|\s*(?:\[at\]|\(at\))\s*)((?:[\w\-]+\.)+[^\W\d_]{2,})\b",
    re.I,
)
DEFAULT_ALLOWLIST_DOMAINS = {
    "example.com",
    "example.org",
    "example.net",
    "github.com",
    "users.noreply.github.com",
    "iam.gserviceaccount.com",
    "localhost.localdomain",
}
DEFAULT_ALLOWLIST_SUFFIXES = (
    ".example.com",
    ".example.org",
    ".example.net",
    ".users.noreply.github.com",
    ".iam.gserviceaccount.com",
)
SEMVER_PRERELEASE_RE = re.compile(
    r"^\d+\.\d+\.\d+-[A-Za-z0-9.\-]+\.(?:rc|alpha|beta|pre|preview|canary|nightly|next|snapshot|post|build)\d*$",
    re.I,
)

PRIVATE_IP_RE = re.compile(
    r"\b(?:10\.(?:\d{1,3}\.){2}\d{1,3}|"
    r"192\.168\.\d{1,3}\.\d{1,3}|"
    r"172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b"
)

BINARY_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".mp4", ".mov", ".zip", ".gz", ".zst", ".pdf", ".sqlite", ".db"}


def build_allowlist(extra_domains=None):
    domains = set(DEFAULT_ALLOWLIST_DOMAINS)
    suffixes = list(DEFAULT_ALLOWLIST_SUFFIXES)
    env_raw = os.environ.get("BOT_OPTIMIZER_ALLOW_DOMAINS", "")
    extras = list(extra_domains or [])
    if env_raw:
        extras.extend(x.strip() for x in env_raw.split(",") if x.strip())
    for dom in extras:
        dl = dom.strip().lower().lstrip(".")
        if dl:
            domains.add(dl)
            suffixes.append("." + dl)
    return domains, tuple(suffixes)


def is_allowlisted_domain(domain, extra_domains=None):
    dl = str(domain or "").lower()
    if not dl:
        return True
    if SEMVER_PRERELEASE_RE.match(dl):
        return True
    domains, suffixes = build_allowlist(extra_domains)
    if dl in domains:
        return True
    if any(dl.endswith(suf) for suf in suffixes):
        return True
    return False


def lint_directory(target_dir, allow_domains=None):
    target_dir = os.path.abspath(os.path.expanduser(target_dir))
    if not os.path.isdir(target_dir):
        raise FileNotFoundError(f"Target directory not found: {target_dir}")

    domains, suffixes = build_allowlist(allow_domains)
    external_emails = []
    secret_hits = []
    zero_byte_files = []
    zero_byte_md = []
    unreadable_files = []
    bad_permissions = []
    private_ip_count = 0
    private_ip_files = set()
    files_scanned = 0

    def domain_allowed(domain):
        dl = str(domain or "").lower()
        if not dl or SEMVER_PRERELEASE_RE.match(dl):
            return True
        return dl in domains or any(dl.endswith(suf) for suf in suffixes)

    def check_perm(path):
        if sys.platform.startswith("win"):
            return
        try:
            st = os.lstat(path)
        except OSError as exc:
            unreadable_files.append({"path": os.path.relpath(path, target_dir), "error": str(exc)})
            return
        if stat.S_ISLNK(st.st_mode):
            return
        mode = stat.S_IMODE(st.st_mode)
        if mode & 0o077:
            bad_permissions.append({
                "path": os.path.relpath(path, target_dir),
                "mode": oct(mode),
            })

    check_perm(target_dir)

    def on_walk_error(err):
        err_path = getattr(err, "filename", None) or target_dir
        unreadable_files.append({
            "path": os.path.relpath(err_path, target_dir),
            "error": str(err),
        })

    for root, dirs, files in os.walk(target_dir, onerror=on_walk_error):
        dirs[:] = sorted(d for d in dirs if d != ".git")
        for d in dirs:
            check_perm(os.path.join(root, d))
        for fn in sorted(files):
            fp = os.path.join(root, fn)
            rel = os.path.relpath(fp, target_dir)
            check_perm(fp)
            try:
                sz = os.path.getsize(fp)
            except OSError as exc:
                unreadable_files.append({"path": rel, "error": str(exc)})
                continue
            if sz == 0:
                zero_byte_files.append(rel)
                if fn.endswith(".md"):
                    zero_byte_md.append(rel)
            ext = os.path.splitext(fn)[1].lower()
            if ext in BINARY_EXTS:
                continue
            try:
                with open(fp, "r", encoding="utf-8", errors="ignore") as fh:
                    files_scanned += 1
                    for lno, line in enumerate(fh, 1):
                        for em in EMAIL_RE.finditer(line):
                            domain = em.group(2)
                            if not domain_allowed(domain):
                                external_emails.append({
                                    "path": rel,
                                    "line": lno,
                                    "domain": domain.lower(),
                                })
                        for sm in REAL_SECRET_RE.finditer(line):
                            tok = sm.group(2)
                            if DOC_PLACEHOLDER_RE.match(tok):
                                continue
                            secret_hits.append({
                                "path": rel,
                                "line": lno,
                                "prefix": token_prefix_label(tok),
                            })
                        if "bearer" in line.lower():
                            for _ in BEARER_LITERAL_RE.finditer(line):
                                secret_hits.append({
                                    "path": rel,
                                    "line": lno,
                                    "prefix": "Bearer_literal",
                                })
                        ips = PRIVATE_IP_RE.findall(line)
                        if ips:
                            private_ip_count += len(ips)
                            private_ip_files.add(rel)
            except OSError as exc:
                unreadable_files.append({"path": rel, "error": str(exc)})
                continue

    return {
        "target_dir": target_dir,
        "files_scanned": files_scanned,
        "external_emails_count": len(external_emails),
        "external_emails": external_emails,
        "secret_hits_count": len(secret_hits),
        "secret_hits": secret_hits,
        "zero_byte_files_count": len(zero_byte_files),
        "zero_byte_files": zero_byte_files,
        "zero_byte_md_count": len(zero_byte_md),
        "zero_byte_md": zero_byte_md,
        "unreadable_files_count": len(unreadable_files),
        "unreadable_files": unreadable_files,
        "bad_permissions_count": len(bad_permissions),
        "bad_permissions": bad_permissions,
        "private_ip_hits": private_ip_count,
        "private_ip_files_count": len(private_ip_files),
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description="Lint audit directory for external PII, secrets, 0-byte files, unreadable files, and permissions.")
    ap.add_argument("target_dir", nargs="?", default=os.path.join(os.getcwd(), "memory", "audits"))
    ap.add_argument("--allow-domain", action="append", default=[], help="Allowlist an additional internal email domain (repeatable)")
    ap.add_argument("--strict", action="store_true", help="Exit 1 on external emails, secrets, 0-byte files, unreadable files, or loose perms")
    ap.add_argument("--fail-on-ip", action="store_true", help="Also fail in --strict mode if private IPs are found")
    ap.add_argument("--json", action="store_true", dest="as_json")
    args = ap.parse_args(argv)

    try:
        res = lint_directory(args.target_dir, allow_domains=args.allow_domain)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps(res, indent=2))
    else:
        print(
            f"PII Lint ({res['target_dir']}): scanned={res['files_scanned']} files | "
            f"external_emails={res['external_emails_count']}, secrets={res['secret_hits_count']}, "
            f"zero_byte_files={res['zero_byte_files_count']} (md={res['zero_byte_md_count']}), "
            f"unreadable={res['unreadable_files_count']}, bad_perms={res['bad_permissions_count']}, "
            f"private_ips={res['private_ip_hits']} (info, {res['private_ip_files_count']} files)"
        )
        for e in res["external_emails"][:30]:
            print(f"  [EMAIL] {e['path']}:{e['line']} (domain={e['domain']})")
        for s in res["secret_hits"][:30]:
            print(f"  [SECRET] {s['path']}:{s['line']} (prefix={s['prefix']})")
        for z in res["zero_byte_files"][:30]:
            print(f"  [ZERO-BYTE] {z}")
        for u in res["unreadable_files"][:30]:
            print(f"  [UNREADABLE] {u['path']}: {u['error']}")
        for p in res["bad_permissions"][:30]:
            print(f"  [PERM] {p['path']} ({p['mode']})")

    if args.strict:
        failed = (
            res["external_emails_count"] > 0
            or res["secret_hits_count"] > 0
            or res["zero_byte_files_count"] > 0
            or res["unreadable_files_count"] > 0
            or res["bad_permissions_count"] > 0
            or (args.fail_on_ip and res["private_ip_hits"] > 0)
        )
        return 1 if failed else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
