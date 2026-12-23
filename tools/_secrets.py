#!/usr/bin/env python3
"""Shared secret-pattern definitions used by both audit_pii_lint.py and build_bot_dossier.py."""

import re

KNOWN_TOKEN_PREFIXES = (
    "polar_oat_",
    "polar_whs_",
    "github_pat_",
    "glpat-",
    "sk-ant-",
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "whsec_",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "xoxs-",
    "xoxe-",
    "xapp-",
    "phx_",
    "ghp_",
    "gho_",
    "ghs_",
    "ghu_",
    "ghr_",
    "npm_",
    "hf_",
    "tvly-",
    "vcp_",
    "sk-",
    "AIza",
    "AKIA",
    "ASIA",
    "eyJ",
    "-----BEGIN ",
)

TOKEN_BOUNDARY_RE_STR = (
    r"(^|[^A-Za-z0-9_]|\\[nrt]|(?:\x1b|\\u001[bB]|\\x1[bB]|\\033)\[[0-9;?]*[A-Za-z])"
)

# Full PEM private key block (matches literal multiline blocks AND JSON-escaped \n / \\n single-line blocks)
PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----|[^\n]*)"
)

TOKEN_PREFIX_PRECHECK_RE = re.compile(
    r"polar_oat_|polar_whs_|github_pat_|glpat-|sk-ant-|sk_live_|sk_test_|rk_live_|whsec_|"
    r"xox[abprse]-|xapp-|phx_|gh[posur]_|npm_|hf_|tvly-|vcp_|sk-|AIza|AKIA|ASIA|eyJ|"
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
)

REAL_SECRET_RE = re.compile(
    TOKEN_BOUNDARY_RE_STR
    + r"("
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|"
    r"polar_oat_[A-Za-z0-9_\-]{12,}|"
    r"polar_whs_[A-Za-z0-9_\-]{12,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|"
    r"glpat-[A-Za-z0-9_\-]{16,}|"
    r"sk-ant-[A-Za-z0-9_\-]{16,}|"
    r"sk_live_[A-Za-z0-9_\-]{16,}|"
    r"sk_test_[A-Za-z0-9_\-]{16,}|"
    r"rk_live_[A-Za-z0-9_\-]{16,}|"
    r"whsec_[A-Za-z0-9_\-]{16,}|"
    r"xox[abprse]-[A-Za-z0-9\-]{12,}|"
    r"xapp-[A-Za-z0-9\-]{12,}|"
    r"phx_[A-Za-z0-9_\-]{16,}|"
    r"gh[posur]_[A-Za-z0-9]{20,}|"
    r"npm_[A-Za-z0-9]{20,}|"
    r"hf_[A-Za-z0-9]{20,}|"
    r"tvly-[A-Za-z0-9_\-]{16,}|"
    r"vcp_[A-Za-z0-9_\-]{16,}|"
    r"sk-(?:proj-|live-|test-)?[A-Za-z0-9_\-]{20,}|"
    r"AIza[0-9A-Za-z_\-]{20,}|"
    r"(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Z])|"
    r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{8,}"
    r")"
)

BEARER_LITERAL_RE = re.compile(
    TOKEN_BOUNDARY_RE_STR
    + r"(Bearer(?:\s+|%20)+(?:\\?[\"']|%22|%27)?)"
    r"(?!\{|\$|<|\[?REDACTED|\[?redacted|placeholder\b|example\b|dummy\b|x{8,}\b|0{8,}\b|YOUR_)"
    r"([A-Za-z0-9._\-+/=]{16,})",
    re.I,
)

DOC_PLACEHOLDER_RE = re.compile(
    r"^(?:gh[posur]_|github_pat_|glpat-|sk-ant-|sk-|sk_live_|sk_test_|rk_live_|phx_|"
    r"polar_oat_|polar_whs_|whsec_|npm_|hf_|tvly-|vcp_|xox[abprse]-|xapp-|AIza|AKIA|ASIA)"
    r"(?:x{4,}|0{6,}|1{6,}|example|test|dummy|redacted|placeholder)",
    re.I,
)


def token_prefix_label(tok):
    if tok.startswith("-----BEGIN "):
        return "PEM_PRIVATE_KEY"
    if tok.startswith("eyJ"):
        return "JWT"
    for pref in KNOWN_TOKEN_PREFIXES:
        if tok.startswith(pref):
            return pref
    return "secret_prefix"
