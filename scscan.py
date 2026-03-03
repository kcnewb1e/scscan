#!/usr/bin/env python3
"""
SCscan v.1 - SiberCat Static Analysis
Author  : Kcnewbie
Version : 1.0.0
GitHub  : https://github.com/kcnewb1e/scscan

Static Application Security Testing (SAST) tool.

Engines:
  pattern  - YAML/YARA-inspired regex rules (offline, fast, free)
  ai       - Pure AI analysis via Claude or Gemini (context-aware)
  both     - Run both engines, merge and cross-validate results

Usage:
  scscan.py TARGET [options]

  TARGET:
    /path/to/code/          local directory or file
    https://github.com/...  git repository (auto clone)
    archive.zip / .tar.gz   archive file (auto extract)
"""

import os, sys, re, json, hashlib, shutil, subprocess
import zipfile, tarfile, tempfile, textwrap, time, argparse, bisect
from dataclasses import dataclass, field
from typing import Optional
from datetime import datetime
from pathlib import Path
from collections import defaultdict

# ── Optional deps — checked at runtime
try:
    import yaml
    HAS_YAML = True
except ImportError:
    HAS_YAML = False

try:
    from jinja2 import Environment
    HAS_JINJA = True
except ImportError:
    HAS_JINJA = False

try:
    import openpyxl  # noqa — checked at runtime
    HAS_OPENPYXL = True
except ImportError:
    HAS_OPENPYXL = False

try:
    import yara
    HAS_YARA = True
except ImportError:
    HAS_YARA = False

try:
    import docx  # python-docx
    HAS_DOCX = True
except ImportError:
    HAS_DOCX = False

try:
    import matplotlib
    HAS_MATPLOTLIB = True
except ImportError:
    HAS_MATPLOTLIB = False

# ─────────────────────────────────────────────
# Color
# ─────────────────────────────────────────────
class C:
    _t = sys.stdout.isatty()
    RESET   = "\033[0m"   if _t else ""
    BOLD    = "\033[1m"   if _t else ""
    DIM     = "\033[2m"   if _t else ""
    RED     = "\033[91m"  if _t else ""
    GREEN   = "\033[92m"  if _t else ""
    YELLOW  = "\033[93m"  if _t else ""
    BLUE    = "\033[94m"  if _t else ""
    MAGENTA = "\033[95m"  if _t else ""
    CYAN    = "\033[96m"  if _t else ""
    WHITE   = "\033[97m"  if _t else ""

def _c(color, text): return f"{color}{text}{C.RESET}"
def info(m): print(f"  {_c(C.CYAN,  '[*]')} {m}")
def ok(m):   print(f"  {_c(C.GREEN, '[+]')} {m}")
def warn(m): print(f"  {_c(C.YELLOW,'[!]')} {m}")
def err(m):  print(f"  {_c(C.RED,   '[-]')} {m}")

def section(title):
    w = 62
    print()
    print(_c(C.MAGENTA + C.BOLD, "-" * w))
    print(_c(C.MAGENTA + C.BOLD, f"  >> {title}"))
    print(_c(C.MAGENTA + C.BOLD, "-" * w))

SEV_COLOR = {
    "CRITICAL": C.RED + C.BOLD,
    "HIGH":     C.RED,
    "MEDIUM":   C.YELLOW,
    "LOW":      C.CYAN,
    "INFO":     C.DIM,
}
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

# ─────────────────────────────────────────────
# Constants
# ─────────────────────────────────────────────
VERSION       = "1.0.0"
RULES_DIR     = Path(__file__).parent / "rules"
CACHE_FILE    = Path(tempfile.gettempdir()) / "scscan_cache.json"
MAX_FILE_SIZE = 500_000   # bytes — skip files larger than this (override with --max-filesize)

LANG_EXTENSIONS = {
    "php":        [".php", ".php5", ".phtml", ".inc", ".blade.php"],
    "python":     [".py"],
    "javascript": [".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"],
    "ruby":       [".rb", ".erb", ".rake"],
    "java":       [".java"],
    "go":         [".go"],
    "aspx":       [".asp", ".aspx", ".ascx", ".cshtml", ".vbhtml", ".master"],
    "csharp":     [".cs"],
    "template":   [".twig", ".jinja", ".jinja2", ".html", ".htm"],
    "config":     [".env", ".ini", ".cfg", ".conf", ".yaml", ".yml",
                   ".xml", ".toml", ".properties"],
}

SKIP_DIRS = {
    "node_modules", ".git", "vendor", "__pycache__", ".venv",
    "venv", "dist", "build", ".next", ".nuxt", "coverage",
    "target", "out", ".idea", ".vscode",
}

DEP_FILES = {
    "php":        ["composer.json", "composer.lock"],
    "python":     ["requirements.txt", "Pipfile", "pyproject.toml"],
    "javascript": ["package.json", "package-lock.json", "yarn.lock"],
    "ruby":       ["Gemfile", "Gemfile.lock"],
    "java":       ["pom.xml", "build.gradle"],
}

# ─────────────────────────────────────────────
# OWASP & CVSS Mapping Tables
# ─────────────────────────────────────────────

# ── OWASP Web Top 10 2021 ────────────────────────────────────────────────────
OWASP_WEB: dict[str, str] = {
    # category keyword → "AXX:2021 – Name"
    "injection":            "A03:2021 – Injection",
    "sqli":                 "A03:2021 – Injection",
    "sql_injection":        "A03:2021 – Injection",
    "cmdi":                 "A03:2021 – Injection",
    "command_injection":    "A03:2021 – Injection",
    "ldap":                 "A03:2021 – Injection",
    "xpath":                "A03:2021 – Injection",
    "xss":                  "A03:2021 – Injection",
    "xxe":                  "A05:2021 – Security Misconfiguration",
    "deserialization":      "A08:2021 – Software and Data Integrity Failures",
    "crypto":               "A02:2021 – Cryptographic Failures",
    "cryptography":         "A02:2021 – Cryptographic Failures",
    "secrets":              "A02:2021 – Cryptographic Failures",
    "auth":                 "A07:2021 – Identification and Authentication Failures",
    "authentication":       "A07:2021 – Identification and Authentication Failures",
    "session":              "A07:2021 – Identification and Authentication Failures",
    "access_control":       "A01:2021 – Broken Access Control",
    "authorization":        "A01:2021 – Broken Access Control",
    "idor":                 "A01:2021 – Broken Access Control",
    "open_redirect":        "A01:2021 – Broken Access Control",
    "misconfig":            "A05:2021 – Security Misconfiguration",
    "misconfiguration":     "A05:2021 – Security Misconfiguration",
    "file_operations":      "A01:2021 – Broken Access Control",
    "file_upload":          "A04:2021 – Insecure Design",
    "information_disclosure":"A05:2021 – Security Misconfiguration",
    "dependency":           "A06:2021 – Vulnerable and Outdated Components",
    "logging":              "A09:2021 – Security Logging and Monitoring Failures",
    "ssrf":                 "A10:2021 – Server-Side Request Forgery",
    "path_traversal":       "A01:2021 – Broken Access Control",
    "xst":                  "A05:2021 – Security Misconfiguration",
    "cors":                 "A05:2021 – Security Misconfiguration",
    "csrf":                 "A01:2021 – Broken Access Control",
    "general":              "A05:2021 – Security Misconfiguration",
}

# ── OWASP Mobile Top 10 2024 ─────────────────────────────────────────────────
OWASP_MOBILE: dict[str, str] = {
    "injection":            "M4:2024 – Insufficient Input/Output Validation",
    "sqli":                 "M4:2024 – Insufficient Input/Output Validation",
    "xss":                  "M4:2024 – Insufficient Input/Output Validation",
    "cmdi":                 "M4:2024 – Insufficient Input/Output Validation",
    "crypto":               "M10:2024 – Insufficient Cryptography",
    "cryptography":         "M10:2024 – Insufficient Cryptography",
    "secrets":              "M9:2024 – Insecure Data Storage",
    "auth":                 "M3:2024 – Insecure Authentication/Authorization",
    "authentication":       "M3:2024 – Insecure Authentication/Authorization",
    "access_control":       "M3:2024 – Insecure Authentication/Authorization",
    "authorization":        "M3:2024 – Insecure Authentication/Authorization",
    "information_disclosure":"M9:2024 – Insecure Data Storage",
    "misconfig":            "M8:2024 – Security Misconfiguration",
    "misconfiguration":     "M8:2024 – Security Misconfiguration",
    "deserialization":      "M4:2024 – Insufficient Input/Output Validation",
    "logging":              "M9:2024 – Insecure Data Storage",
    "file_operations":      "M9:2024 – Insecure Data Storage",
    "file_upload":          "M4:2024 – Insufficient Input/Output Validation",
    "dependency":           "M6:2024 – Inadequate Privacy Controls",
    "session":              "M3:2024 – Insecure Authentication/Authorization",
    "open_redirect":        "M4:2024 – Insufficient Input/Output Validation",
    "ssrf":                 "M4:2024 – Insufficient Input/Output Validation",
    "cors":                 "M8:2024 – Security Misconfiguration",
    "general":              "M8:2024 – Security Misconfiguration",
}

# ── OWASP API Security Top 10 2023 ───────────────────────────────────────────
OWASP_API: dict[str, str] = {
    "access_control":       "API1:2023 – Broken Object Level Authorization",
    "idor":                 "API1:2023 – Broken Object Level Authorization",
    "authorization":        "API1:2023 – Broken Object Level Authorization",
    "auth":                 "API2:2023 – Broken Authentication",
    "authentication":       "API2:2023 – Broken Authentication",
    "session":              "API2:2023 – Broken Authentication",
    "information_disclosure":"API3:2023 – Broken Object Property Level Authorization",
    "secrets":              "API3:2023 – Broken Object Property Level Authorization",
    "injection":            "API8:2023 – Security Misconfiguration",
    "sqli":                 "API8:2023 – Security Misconfiguration",
    "xss":                  "API8:2023 – Security Misconfiguration",
    "cmdi":                 "API8:2023 – Security Misconfiguration",
    "misconfig":            "API8:2023 – Security Misconfiguration",
    "misconfiguration":     "API8:2023 – Security Misconfiguration",
    "cors":                 "API8:2023 – Security Misconfiguration",
    "crypto":               "API2:2023 – Broken Authentication",
    "cryptography":         "API2:2023 – Broken Authentication",
    "deserialization":      "API8:2023 – Security Misconfiguration",
    "file_upload":          "API8:2023 – Security Misconfiguration",
    "dependency":           "API9:2023 – Improper Inventory Management",
    "logging":              "API10:2023 – Unsafe Consumption of APIs",
    "ssrf":                 "API7:2023 – Server Side Request Forgery",
    "open_redirect":        "API1:2023 – Broken Object Level Authorization",
    "general":              "API8:2023 – Security Misconfiguration",
}

def _norm_category(cat: str) -> str:
    """Normalise category string to lowercase key for OWASP lookup."""
    return cat.lower().strip().replace("-", "_").replace(" ", "_")

def get_owasp(category: str, app_type: str = "web") -> str:
    """Return OWASP classification string for a given category and app type."""
    k = _norm_category(category)
    if app_type == "mobile":
        return OWASP_MOBILE.get(k, OWASP_MOBILE.get("general", "–"))
    elif app_type == "api":
        return OWASP_API.get(k, OWASP_API.get("general", "–"))
    else:  # web (default)
        return OWASP_WEB.get(k, OWASP_WEB.get("general", "–"))

# ── CVSS 3.1 Base Score ───────────────────────────────────────────────────────
# Formula: CVSS v3.1 Base Score = f(ISS, ESS) per specification.
# We use a lookup table per (category, severity) to produce consistent,
# pre-calibrated vector strings and numeric scores.
# Vector components: AV/AC/PR/UI/S/C/I/A
_CVSS_TABLE: dict[tuple[str, str], tuple[str, float]] = {
    # (norm_category, severity) → (vector_string, score)

    # ── CRITICAL ─────────────────────────────────────────────────────────────
    ("injection",            "CRITICAL"): ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("sqli",                 "CRITICAL"): ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("sql_injection",        "CRITICAL"): ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("cmdi",                 "CRITICAL"): ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("command_injection",    "CRITICAL"): ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("deserialization",      "CRITICAL"): ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("crypto",               "CRITICAL"): ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", 9.1),
    ("cryptography",         "CRITICAL"): ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", 9.1),
    ("secrets",              "CRITICAL"): ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", 9.1),
    ("file_operations",      "CRITICAL"): ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("file_upload",          "CRITICAL"): ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("access_control",       "CRITICAL"): ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("auth",                 "CRITICAL"): ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("authentication",       "CRITICAL"): ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),

    # ── HIGH ─────────────────────────────────────────────────────────────────
    ("injection",            "HIGH"):     ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", 9.1),
    ("sqli",                 "HIGH"):     ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", 9.1),
    ("sql_injection",        "HIGH"):     ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", 9.1),
    ("xss",                  "HIGH"):     ("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:H/A:N", 8.2),
    ("cmdi",                 "HIGH"):     ("AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9),
    ("deserialization",      "HIGH"):     ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("open_redirect",        "HIGH"):     ("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("crypto",               "HIGH"):     ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    ("cryptography",         "HIGH"):     ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    ("secrets",              "HIGH"):     ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    ("access_control",       "HIGH"):     ("AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", 8.1),
    ("auth",                 "HIGH"):     ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", 9.1),
    ("authentication",       "HIGH"):     ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", 9.1),
    ("misconfig",            "HIGH"):     ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    ("misconfiguration",     "HIGH"):     ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    ("file_operations",      "HIGH"):     ("AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", 8.1),
    ("file_upload",          "HIGH"):     ("AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8),
    ("ssrf",                 "HIGH"):     ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N", 8.6),
    ("ldap",                 "HIGH"):     ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", 9.1),
    ("xpath",                "HIGH"):     ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    ("xxe",                  "HIGH"):     ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("cors",                 "HIGH"):     ("AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N", 9.3),
    ("dependency",           "HIGH"):     ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),

    # ── MEDIUM ───────────────────────────────────────────────────────────────
    ("xss",                  "MEDIUM"):   ("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("open_redirect",        "MEDIUM"):   ("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("injection",            "MEDIUM"):   ("AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N", 6.5),
    ("sqli",                 "MEDIUM"):   ("AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N", 6.5),
    ("access_control",       "MEDIUM"):   ("AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.5),
    ("auth",                 "MEDIUM"):   ("AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N", 7.4),
    ("authentication",       "MEDIUM"):   ("AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N", 7.4),
    ("crypto",               "MEDIUM"):   ("AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9),
    ("cryptography",         "MEDIUM"):   ("AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9),
    ("misconfig",            "MEDIUM"):   ("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
    ("misconfiguration",     "MEDIUM"):   ("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
    ("information_disclosure","MEDIUM"):  ("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
    ("file_operations",      "MEDIUM"):   ("AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.5),
    ("logging",              "MEDIUM"):   ("AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N", 4.3),
    ("ssrf",                 "MEDIUM"):   ("AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:N/A:N", 6.8),
    ("cors",                 "MEDIUM"):   ("AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:L/A:N", 6.8),
    ("csrf",                 "MEDIUM"):   ("AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N", 6.5),
    ("dependency",           "MEDIUM"):   ("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N", 6.5),

    # ── LOW ──────────────────────────────────────────────────────────────────
    ("xss",                  "LOW"):      ("AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N", 4.7),
    ("open_redirect",        "LOW"):      ("AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N", 4.7),
    ("misconfig",            "LOW"):      ("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
    ("misconfiguration",     "LOW"):      ("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
    ("information_disclosure","LOW"):     ("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
    ("access_control",       "LOW"):      ("AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:N", 4.2),
    ("logging",              "LOW"):      ("AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N", 3.3),
    ("auth",                 "LOW"):      ("AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N", 4.2),
    ("authentication",       "LOW"):      ("AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N", 4.2),
    ("secrets",              "LOW"):      ("AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N", 3.3),
    ("dependency",           "LOW"):      ("AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", 3.7),
    ("general",              "LOW"):      ("AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", 3.7),
}

# Fallback score per severity when no specific (category, severity) entry exists
_CVSS_FALLBACK: dict[str, tuple[str, float]] = {
    "CRITICAL": ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    "HIGH":     ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",  9.1),
    "MEDIUM":   ("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",  5.3),
    "LOW":      ("AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",  3.7),
    "INFO":     ("AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:N",  0.0),
}

def get_cvss(category: str, severity: str) -> tuple[str, float]:
    """Return (vector_string, score) for a finding's category + severity."""
    k = _norm_category(category)
    s = severity.upper()
    entry = _CVSS_TABLE.get((k, s))
    if entry:
        return entry
    # Try parent category (strip suffix after _)
    parts = k.split("_")
    if len(parts) > 1:
        entry = _CVSS_TABLE.get((parts[0], s))
        if entry:
            return entry
    return _CVSS_FALLBACK.get(s, _CVSS_FALLBACK["INFO"])

def enrich_finding(f: "Finding", app_type: str = "web") -> "Finding":
    """Attach owasp + cvss_vector/score to a Finding in-place."""
    f.owasp       = get_owasp(f.category, app_type)
    vec, score    = get_cvss(f.category, f.severity)
    f.cvss_vector = vec
    f.cvss_score  = score
    return f

# ─────────────────────────────────────────────
# Data Classes
# ─────────────────────────────────────────────
@dataclass
class RuleString:
    name:    str
    pattern: str
    flags:   list = field(default_factory=list)

@dataclass
class Rule:
    id:          str
    name:        str
    severity:    str
    confidence:  str
    description: str
    remediation: str
    strings:     list        # list of RuleString
    condition:   str
    language:    str
    category:    str
    source_file: str = ""

@dataclass
class Finding:
    rule_id:     str
    rule_name:   str
    severity:    str
    confidence:  str
    category:    str
    language:    str
    filepath:    str
    line:        int
    snippet:     str         # context lines around finding
    match_line:  str         # the exact matching line
    description: str
    remediation: str
    engine:      str         # "pattern" | "ai" | "yara" | "both"
    # Classification fields — auto-populated by enrich_finding()
    owasp:       str = ""    # OWASP classification (web/mobile/api — selected by app_type)
    cvss_vector: str = ""    # CVSS v3.1 vector string
    cvss_score:  float = 0.0 # CVSS v3.1 base score
    # AI-added fields
    ai_confirmed:   Optional[str] = None   # yes / no / maybe
    ai_explanation: Optional[str] = None
    ai_impact:      Optional[str] = None
    ai_fix:         Optional[str] = None
    ai_fp_chance:   Optional[str] = None   # low / medium / high

# ─────────────────────────────────────────────
# Rule Loader
# ─────────────────────────────────────────────
class RuleLoader:
    def load_file(self, path: str) -> list[Rule]:
        if not HAS_YAML:
            err("PyYAML not installed. Run: pip3 install pyyaml")
            return []
        rules = []
        try:
            with open(path) as f:
                doc = yaml.safe_load(f)
            file_lang     = doc.get("language", "generic")
            file_category = doc.get("category", "General")
            for r in doc.get("rules", []):
                # Support both dict-of-named-strings and list-of-strings
                strings_raw = r.get("strings", {})
                if isinstance(strings_raw, dict):
                    strings = [
                        RuleString(
                            name=sname,
                            pattern=sdata["pattern"].strip(),
                            flags=sdata.get("flags", []),
                        )
                        for sname, sdata in strings_raw.items()
                    ]
                else:
                    strings = [
                        RuleString(
                            name=s["name"],
                            pattern=s["pattern"].strip(),
                            flags=s.get("flags", []),
                        )
                        for s in strings_raw
                    ]
                rules.append(Rule(
                    id=r["id"],
                    name=r["name"],
                    severity=r.get("severity", "MEDIUM").upper(),
                    confidence=r.get("confidence", "MEDIUM").upper(),
                    description=r.get("description", ""),
                    remediation=r.get("remediation", ""),
                    strings=strings,
                    condition=r.get("condition", "any"),
                    language=r.get("language", file_lang),
                    category=r.get("category", file_category),
                    source_file=str(path),
                ))
        except Exception as e:
            warn(f"Failed to load rule file {path}: {e}")
        return rules

    def load_dir(self, dirpath: str) -> list[Rule]:
        rules = []
        for root, dirs, files in os.walk(dirpath):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for fname in files:
                if fname.endswith((".yaml", ".yml")):
                    rules.extend(self.load_file(os.path.join(root, fname)))
        return rules

    def load_default(self) -> list[Rule]:
        if RULES_DIR.exists():
            return self.load_dir(str(RULES_DIR))
        warn(f"Default rules dir not found: {RULES_DIR}")
        return []

# ─────────────────────────────────────────────
# Condition Evaluator (YARA-style)
# ─────────────────────────────────────────────
def eval_condition(condition: str, matched: dict[str, bool]) -> bool:
    """
    Evaluate YARA-style condition.
    matched = {string_name: True/False}
    condition examples: "all", "any", "s1 and s2", "s1 or (s2 and s3)"
    """
    cond = condition.strip().lower()
    if cond == "all":
        return all(matched.values())
    if cond == "any":
        return any(matched.values())
    # Replace string names with bool values
    expr = condition
    for name, val in matched.items():
        expr = re.sub(r'\b' + re.escape(name) + r'\b', str(val), expr)
    # Safety: only allow boolean logic keywords
    safe = re.sub(r'\b(True|False|and|or|not)\b', '', expr)
    safe = re.sub(r'[\s()]', '', safe)
    if safe:  # leftover non-boolean chars → unsafe
        return False
    try:
        return bool(eval(expr, {"__builtins__": {}}, {}))
    except Exception:
        return False

# ─────────────────────────────────────────────
# Input Handler
# ─────────────────────────────────────────────
class InputHandler:
    def __init__(self):
        self._tmpdir = None

    def resolve(self, target: str) -> str:
        """Return a local directory path for any input type."""
        if target.startswith(("http://", "https://")) and "github" in target or \
           target.startswith("git@"):
            return self._from_git(target)
        if os.path.isfile(target) and (target.endswith(".zip") or
           target.endswith(".tar.gz") or target.endswith(".tar.bz2") or
           target.endswith(".tgz")):
            return self._from_archive(target)
        if os.path.exists(target):
            return target
        err(f"Target not found: {target}")
        sys.exit(1)

    def _from_git(self, url: str) -> str:
        self._tmpdir = tempfile.mkdtemp(prefix="scscan_git_")
        info(f"Cloning {url} ...")
        ret = subprocess.call(
            ["git", "clone", "--depth", "1", url, self._tmpdir],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        if ret != 0:
            err("git clone failed. Make sure git is installed and URL is accessible.")
            sys.exit(1)
        ok(f"Cloned to {self._tmpdir}")
        return self._tmpdir

    def _from_archive(self, path: str) -> str:
        self._tmpdir = tempfile.mkdtemp(prefix="scscan_arc_")
        info(f"Extracting {path} ...")
        try:
            if path.endswith(".zip"):
                with zipfile.ZipFile(path) as z:
                    z.extractall(self._tmpdir)
            else:
                with tarfile.open(path) as t:
                    t.extractall(self._tmpdir)
            ok(f"Extracted to {self._tmpdir}")
        except Exception as e:
            err(f"Extraction failed: {e}")
            sys.exit(1)
        return self._tmpdir

    def cleanup(self):
        if self._tmpdir and os.path.isdir(self._tmpdir):
            shutil.rmtree(self._tmpdir, ignore_errors=True)

# ─────────────────────────────────────────────
# File Collector
# ─────────────────────────────────────────────
def detect_language(filepath: str) -> Optional[str]:
    ext = Path(filepath).suffix.lower()
    # .blade.php
    name = Path(filepath).name.lower()
    if name.endswith(".blade.php"):
        return "php"
    for lang, exts in LANG_EXTENSIONS.items():
        if ext in exts:
            return lang
    # dotfiles like .env have no suffix — match by full filename
    for lang, exts in LANG_EXTENSIONS.items():
        if name in exts:
            return lang
    return None

# ─────────────────────────────────────────────
# App Type Detection
# ─────────────────────────────────────────────
# Indicator files for each app type
_MOBILE_INDICATORS = {
    "AndroidManifest.xml", "build.gradle", "settings.gradle",
    "Info.plist", "Podfile", "Podfile.lock",
    "pubspec.yaml",          # Flutter/Dart
    "react-native.config.js", "metro.config.js",
}
_API_INDICATORS = {
    "swagger.yaml", "swagger.yml", "swagger.json",
    "openapi.yaml", "openapi.yml", "openapi.json",
}
_MOBILE_DIRS = {"android", "ios", "app/src/main"}

def detect_app_type(root: str, files: list[tuple[str, str]]) -> str:
    """
    Auto-detect application type from indicator files and language mix.
    Returns 'web', 'mobile', or 'api'.
    Priority: explicit indicators > language heuristic.
    """
    # Walk root for indicator files (only top 3 levels)
    for dirpath, dirs, fnames in os.walk(root):
        depth = dirpath.replace(root, "").count(os.sep)
        if depth > 3:
            dirs[:] = []
            continue
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        fname_set = {f.lower() for f in fnames}
        dir_set   = {d.lower() for d in dirs}
        if any(f.lower() in {i.lower() for i in _MOBILE_INDICATORS} for f in fnames):
            return "mobile"
        if any(f.lower() in {i.lower() for i in _API_INDICATORS} for f in fnames):
            return "api"
        if any(d in _MOBILE_DIRS for d in dir_set):
            return "mobile"

    # Language heuristic: count mobile vs web languages
    lang_counts: dict[str, int] = defaultdict(int)
    for _, lang in files:
        lang_counts[lang] += 1

    total = sum(lang_counts.values()) or 1
    # If dominant languages are Java/Kotlin (no web markup) → likely mobile backend/api
    pure_backend = sum(lang_counts.get(l, 0) for l in ["java", "go", "ruby"])
    web_langs    = sum(lang_counts.get(l, 0) for l in ["aspx", "php", "template"])
    if web_langs > 0:
        return "web"
    if pure_backend / total > 0.7 and lang_counts.get("javascript", 0) == 0:
        return "api"
    return "web"


def collect_files(root: str, lang_filter: list = None, max_size: int = MAX_FILE_SIZE) -> list[tuple[str, str]]:
    """Returns list of (filepath, language)."""
    result = []
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fname in files:
            fpath = os.path.join(dirpath, fname)
            lang  = detect_language(fpath)
            if lang is None:
                continue
            if lang_filter and lang not in lang_filter:
                continue
            if os.path.getsize(fpath) > max_size:
                warn(f"Skipping large file: {fpath}")
                continue
            result.append((fpath, lang))
    return result

# ─────────────────────────────────────────────
# Code Chunker (for AI mode)
# ─────────────────────────────────────────────
FUNC_PATTERNS = {
    "php":        re.compile(r'^\s*(public|private|protected|static)?\s*function\s+\w+', re.M),
    "python":     re.compile(r'^(def |class )', re.M),
    "javascript": re.compile(r'(function\s+\w+|const\s+\w+\s*=\s*(async\s*)?\(|^\s*\w+\s*\()', re.M),
    "ruby":       re.compile(r'^\s*def\s+\w+', re.M),
    "java":       re.compile(r'(public|private|protected)\s+\w+\s+\w+\s*\(', re.M),
    "go":         re.compile(r'^func\s+', re.M),
    "aspx":       re.compile(r'(protected|public|private)\s+\w[\w<>\[\]]*\s+\w+\s*\(', re.M),
    "csharp":     re.compile(r'(protected|public|private|static)\s+\w[\w<>\[\]]*\s+\w+\s*\(', re.M),
}

def chunk_code(content: str, language: str, max_chars: int = 6000) -> list[str]:
    """Split large code into chunks at function boundaries."""
    if len(content) <= max_chars:
        return [content]
    chunks = []
    pat = FUNC_PATTERNS.get(language)
    if pat:
        boundaries = [m.start() for m in pat.finditer(content)]
        boundaries.append(len(content))
        current = ""
        for i, start in enumerate(boundaries[:-1]):
            end   = boundaries[i + 1]
            chunk = content[start:end]
            if len(current) + len(chunk) <= max_chars:
                current += chunk
            else:
                if current:
                    chunks.append(current)
                current = chunk
        if current:
            chunks.append(current)
    if not chunks:
        # Fallback: split by max_chars with small overlap
        step = max_chars - 200
        for i in range(0, len(content), step):
            chunks.append(content[i:i + max_chars])
    return chunks

# ─────────────────────────────────────────────
# Comment stripping & line-index helpers
# ─────────────────────────────────────────────
def _strip_comments(source: str, language: str) -> str:
    """Remove single-line and block comments to reduce false positives."""
    # C-style block comments /* ... */
    if language in ("csharp", "aspx", "java", "javascript", "go", "php"):
        source = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group().count("\n"), source, flags=re.DOTALL)
    # Single-line // comments
    if language in ("csharp", "aspx", "java", "javascript", "go", "php"):
        source = re.sub(r"//[^\n]*", "", source)
    # Python / Ruby / config # comments
    if language in ("python", "ruby", "config", "template"):
        source = re.sub(r"#[^\n]*", "", source)
    # HTML/XML/ASPX <!-- ... --> comments
    if language in ("aspx", "template"):
        source = re.sub(r"<!--.*?-->", lambda m: "\n" * m.group().count("\n"), source, flags=re.DOTALL)
    return source


def _build_line_index(content: str) -> list[int]:
    """Return a sorted list of byte offsets where each line starts (0-indexed lines)."""
    offsets = [0]
    for m in re.finditer(r"\n", content):
        offsets.append(m.end())
    return offsets


def _offset_to_lineno(line_idx: list[int], offset: int) -> int:
    """Convert a character offset to a 1-based line number."""
    return bisect.bisect_right(line_idx, offset)


# ─────────────────────────────────────────────
# Pattern Engine
# ─────────────────────────────────────────────
class PatternEngine:
    def __init__(self, rules: list[Rule]):
        self.rules = rules
        self._compiled: dict[str, re.Pattern] = {}
        self._by_lang: dict[str, list[Rule]] = defaultdict(list)
        for r in rules:
            self._by_lang[r.language].append(r)

    def _compile(self, pattern: str, flags: list) -> re.Pattern:
        if pattern not in self._compiled:
            rf = 0
            if "IGNORECASE" in flags: rf |= re.IGNORECASE
            if "MULTILINE"  in flags: rf |= re.MULTILINE
            if "DOTALL"     in flags: rf |= re.DOTALL
            self._compiled[pattern] = re.compile(pattern, rf)
        return self._compiled[pattern]

    def scan_file(self, filepath: str, language: str) -> list[Finding]:
        try:
            with open(filepath, encoding="utf-8", errors="replace") as f:
                raw = f.read()
            lines = raw.splitlines()
        except Exception:
            return []

        # Skip binary files — null bytes indicate non-text content
        if '\x00' in raw[:8192]:
            return []

        # Strip comments to reduce FP from commented-out code
        content  = _strip_comments(raw, language)
        # Build line index once — O(log n) offset→lineno for all rules
        line_idx = _build_line_index(content)

        # Only iterate rules applicable to this language
        applicable = (
            self._by_lang.get("generic", []) +
            self._by_lang.get(language, [])
        )

        findings = []

        for rule in applicable:
            matched: dict[str, bool] = {}
            match_positions: dict[str, list[int]] = {}

            for rs in rule.strings:
                pat = self._compile(rs.pattern, rs.flags)
                hits = list(pat.finditer(content))
                matched[rs.name] = bool(hits)
                if hits:
                    match_positions[rs.name] = [
                        _offset_to_lineno(line_idx, m.start())
                        for m in hits
                    ]

            if not eval_condition(rule.condition, matched):
                continue

            # Anchor on primary string (s1) for multi-string rules
            # Secondary strings are context guards, not finding locations
            primary_name = rule.strings[0].name if rule.strings else None
            if primary_name and primary_name in match_positions and len(rule.strings) > 1:
                anchor_lines = match_positions[primary_name]
            else:
                anchor_lines = [ln for pos in match_positions.values() for ln in pos]

            if not anchor_lines:
                continue

            seen_lines: set[int] = set()
            for lineno in sorted(anchor_lines):
                if lineno in seen_lines:
                    continue
                seen_lines.add(lineno)

                start = max(0, lineno - 5)
                end   = min(len(lines), lineno + 4)
                snippet_lines = []
                for i, ln in enumerate(lines[start:end], start=start + 1):
                    marker = ">>" if i == lineno else "  "
                    snippet_lines.append(f"{marker} {i:4d}: {ln}")
                snippet    = "\n".join(snippet_lines)
                match_line = lines[lineno - 1] if lineno <= len(lines) else ""

                findings.append(Finding(
                    rule_id=rule.id,
                    rule_name=rule.name,
                    severity=rule.severity,
                    confidence=rule.confidence,
                    category=rule.category,
                    language=language,
                    filepath=filepath,
                    line=lineno,
                    snippet=snippet,
                    match_line=match_line.strip(),
                    description=rule.description,
                    remediation=rule.remediation,
                    engine="pattern",
                ))

        return findings

    def scan_all(self, files: list[tuple[str, str]], root: str,
                 app_type: str = "web") -> list[Finding]:
        findings = []
        for fpath, lang in files:
            rel = os.path.relpath(fpath, root)
            file_findings = self.scan_file(fpath, lang)
            for f in file_findings:
                f.filepath = rel
                enrich_finding(f, app_type)
            findings.extend(file_findings)
        return findings

# ─────────────────────────────────────────────
# YARA Engine
# ─────────────────────────────────────────────
# Maps language → list of .yar file paths under rules/
YARA_LANG_MAP = {
    "aspx":      ["aspx"],
    "csharp":    ["aspx"],
    "php":       ["php"],
    "generic":   [],
}

class YaraEngine:
    def __init__(self, rules_dir: Path):
        self.rules_dir  = rules_dir
        self._compiled: dict[str, object] = {}   # lang → compiled yara.Rules

    def _get_rules(self, language: str):
        """Return compiled YARA rules for a language (cached)."""
        if language in self._compiled:
            return self._compiled[language]

        subdirs = YARA_LANG_MAP.get(language, [])
        yar_files = {}
        for subdir in subdirs:
            d = self.rules_dir / subdir
            if not d.is_dir():
                continue
            for f in sorted(d.glob("*.yar")):
                yar_files[f.stem] = str(f)

        if not yar_files:
            self._compiled[language] = None
            return None

        try:
            compiled = yara.compile(filepaths=yar_files)
        except Exception as e:
            warn(f"YARA compile error ({language}): {e}")
            self._compiled[language] = None
            return None

        self._compiled[language] = compiled
        return compiled

    def scan_file(self, filepath: str, language: str) -> list[Finding]:
        compiled = self._get_rules(language)
        if compiled is None:
            return []

        try:
            with open(filepath, encoding="utf-8", errors="replace") as f:
                content = f.read()
            lines = content.splitlines()
        except Exception:
            return []

        try:
            matches = compiled.match(data=content)
        except Exception:
            return []

        # Build line index once for all YARA matches on this file
        line_idx = _build_line_index(content)

        findings = []
        for match in matches:
            meta     = match.meta
            severity = meta.get("severity", "MEDIUM").upper()
            rule_id  = meta.get("id",   match.rule)
            name     = meta.get("name", match.rule)
            desc     = meta.get("description", "")
            remed    = meta.get("remediation",  "")
            category = meta.get("category", "")
            conf     = meta.get("confidence", "MEDIUM").upper()

            # Anchor on primary matched string only — reduces FP from secondary strings
            primary_inst = match.strings[0] if match.strings else None
            if primary_inst is not None:
                if hasattr(primary_inst, "instances"):
                    offsets = [i.offset for i in primary_inst.instances]
                else:
                    offsets = [primary_inst[0]]
                seen_lines: set[int] = {_offset_to_lineno(line_idx, o) for o in offsets}
            else:
                seen_lines = {1}

            for lineno in sorted(seen_lines):
                start = max(0, lineno - 5)
                end   = min(len(lines), lineno + 4)
                snippet_lines = []
                for i, ln in enumerate(lines[start:end], start=start + 1):
                    marker = ">>" if i == lineno else "  "
                    snippet_lines.append(f"{marker} {i:4d}: {ln}")
                snippet    = "\n".join(snippet_lines)
                match_line = lines[lineno - 1] if lineno <= len(lines) else ""

                findings.append(Finding(
                    rule_id=rule_id,
                    rule_name=name,
                    severity=severity,
                    confidence=conf,
                    category=category,
                    language=language,
                    filepath=filepath,
                    line=lineno,
                    snippet=snippet,
                    match_line=match_line.strip(),
                    description=desc,
                    remediation=remed,
                    engine="yara",
                ))

        return findings

    def scan_all(self, files: list[tuple[str, str]], root: str,
                 app_type: str = "web") -> list[Finding]:
        findings = []
        for fpath, lang in files:
            rel = os.path.relpath(fpath, root)
            file_findings = self.scan_file(fpath, lang)
            for f in file_findings:
                f.filepath = rel
                enrich_finding(f, app_type)
            findings.extend(file_findings)
        return findings

# ─────────────────────────────────────────────
# Syntax Highlighter
# ─────────────────────────────────────────────
_SH_RULES: dict = {}  # lang → [(compiled_re, css_class), ...]

def _build_sh_rules():
    """Pre-compile regex rules for lightweight syntax highlighting."""
    import re as _re
    def c(p, f=0): return _re.compile(p, f)

    CMT_HASH  = c(r'#[^\n]*')
    CMT_SLASH = c(r'//[^\n]*')
    CMT_BLOCK = c(r'/\*.*?\*/', _re.DOTALL)
    STR_DQ    = c(r'"(?:[^"\\]|\\.)*"')
    STR_SQ    = c(r"'(?:[^'\\]|\\.)*'")
    STR_BT    = c(r'`(?:[^`\\]|\\.)*`')
    NUM       = c(r'\b\d+(?:\.\d+)?\b')

    KW_PHP = c(r'\b(?:echo|print|if|else|elseif|endif|for|foreach|endforeach|while|endwhile|switch|case|default|break|continue|return|function|class|public|private|protected|static|new|include|require|include_once|require_once|namespace|use|extends|implements|interface|abstract|final|try|catch|finally|throw|global|define|array|list|isset|empty|unset|die|exit|var|const|null|true|false|readonly|match|fn)\b', _re.IGNORECASE)
    VAR_PHP = c(r'\$\w+')
    TAG_PHP = c(r'<\?(?:php)?\b|\?>')

    KW_PY = c(r'\b(?:def|class|import|from|return|if|else|elif|for|while|try|except|finally|with|as|pass|break|continue|and|or|not|is|in|lambda|yield|raise|del|assert|global|nonlocal|async|await|True|False|None)\b')
    BI_PY = c(r'\b(?:print|len|range|type|str|int|float|list|dict|set|tuple|open|super|self|cls|object|Exception|ValueError|isinstance|getattr|setattr|hasattr|enumerate|sorted|any|all|abs|min|max|sum|zip|map|filter)\b')

    KW_JS = c(r'\b(?:var|let|const|function|return|if|else|for|while|do|switch|case|break|continue|new|delete|typeof|instanceof|try|catch|finally|throw|class|extends|import|export|from|async|await|of|in|true|false|null|undefined|this|super|yield|void)\b')
    BI_JS = c(r'\b(?:console|require|module|exports|process|window|document|Math|JSON|Object|Array|String|Number|Boolean|Promise|Error|setTimeout|setInterval|fetch)\b')

    KW_RB = c(r'\b(?:def|class|module|end|if|unless|else|elsif|begin|rescue|ensure|raise|return|yield|require|require_relative|include|extend|public|private|protected|true|false|nil|self|super|do|while|for|until|case|when|then|puts|print|and|or|not|next|break)\b')
    KW_JV = c(r'\b(?:public|private|protected|static|final|abstract|class|interface|enum|extends|implements|return|if|else|for|while|do|switch|case|break|continue|new|try|catch|finally|throw|throws|import|package|null|true|false|void|int|long|double|float|boolean|String|char|byte|short|this|super|instanceof)\b')
    KW_GO = c(r'\b(?:func|package|import|var|const|type|struct|interface|return|if|else|for|range|switch|case|break|continue|defer|go|select|chan|map|nil|true|false|make|new|len|cap|append|error|string|int|int64|float64|bool|byte|rune)\b')

    _SH_RULES['php']        = [(CMT_HASH,'sh-cmt'),(CMT_SLASH,'sh-cmt'),(CMT_BLOCK,'sh-cmt'),(STR_DQ,'sh-str'),(STR_SQ,'sh-str'),(NUM,'sh-num'),(TAG_PHP,'sh-tag'),(KW_PHP,'sh-kw'),(VAR_PHP,'sh-var')]
    _SH_RULES['python']     = [(CMT_HASH,'sh-cmt'),(STR_DQ,'sh-str'),(STR_SQ,'sh-str'),(NUM,'sh-num'),(KW_PY,'sh-kw'),(BI_PY,'sh-builtin')]
    _SH_RULES['javascript'] = [(CMT_SLASH,'sh-cmt'),(CMT_BLOCK,'sh-cmt'),(STR_BT,'sh-str'),(STR_DQ,'sh-str'),(STR_SQ,'sh-str'),(NUM,'sh-num'),(KW_JS,'sh-kw'),(BI_JS,'sh-builtin')]
    _SH_RULES['ruby']       = [(CMT_HASH,'sh-cmt'),(STR_DQ,'sh-str'),(STR_SQ,'sh-str'),(NUM,'sh-num'),(KW_RB,'sh-kw')]
    _SH_RULES['java']       = [(CMT_SLASH,'sh-cmt'),(CMT_BLOCK,'sh-cmt'),(STR_DQ,'sh-str'),(NUM,'sh-num'),(KW_JV,'sh-kw')]
    _SH_RULES['go']         = [(CMT_SLASH,'sh-cmt'),(CMT_BLOCK,'sh-cmt'),(STR_DQ,'sh-str'),(STR_BT,'sh-str'),(NUM,'sh-num'),(KW_GO,'sh-kw')]

_build_sh_rules()


def highlight_snippet(snippet: str, language: str) -> str:
    """Convert plain-text code snippet to HTML with syntax highlighting.
    Returns HTML-safe string for use inside <pre><code> via | safe filter.
    """
    from html import escape as _esc

    lang  = (language or 'generic').lower()
    rules = _SH_RULES.get(lang, [])

    def apply_hl(code: str) -> str:
        """Tokenize one line and wrap tokens with span tags."""
        if not rules:
            return _esc(code)
        result, pos, n = [], 0, len(code)
        while pos < n:
            best_s, best_e, best_cls = n, n, None
            for pat, cls in rules:
                m = pat.search(code, pos)
                if m and m.start() < best_s:
                    best_s, best_e, best_cls = m.start(), m.end(), cls
            if best_cls is None:
                result.append(_esc(code[pos:]))
                break
            if best_s > pos:
                result.append(_esc(code[pos:best_s]))
            result.append(f'<span class="{best_cls}">{_esc(code[best_s:best_e])}</span>')
            pos = best_e if best_e > best_s else best_s + 1
        return ''.join(result)

    lines_html = []
    for raw in snippet.split('\n'):
        is_hit = raw.startswith('>>')
        m = re.match(r'^(>>|  ) *(\d+):\s?(.*)', raw, re.DOTALL)
        if m:
            lineno = m.group(2)
            code   = m.group(3)
        else:
            lineno = ''
            code   = raw

        hl   = apply_hl(code)
        ln_h = f'<span class="sh-ln">{_esc(lineno)}</span>' if lineno else ''
        sep  = '<span class="sh-sep">: </span>' if lineno else ''

        if is_hit:
            lines_html.append(
                f'<span class="sh-hit"><span class="sh-arr">&#9658;</span>{ln_h}{sep}{hl}</span>'
            )
        else:
            lines_html.append(
                f'<span class="sh-ctx"><span class="sh-arr"> </span>{ln_h}{sep}{hl}</span>'
            )

    return '\n'.join(lines_html)

# ─────────────────────────────────────────────
# AI Engine
# ─────────────────────────────────────────────
AI_SYSTEM_PROMPT = """You are a senior application security engineer performing
a source code security audit (SAST). Find real, exploitable security vulnerabilities.
Avoid obvious false positives. Only report genuine security issues.
Always return valid JSON and nothing else."""

AI_USER_PROMPT = """Language: {language}
File: {filepath}

Analyze the code below for security vulnerabilities.
For each vulnerability found, return a JSON object with EXACTLY these keys:
  vulnerability  : vulnerability name (e.g. "SQL Injection")
  severity       : CRITICAL / HIGH / MEDIUM / LOW / INFO
  line           : best estimate of vulnerable line number (integer)
  snippet        : the vulnerable line(s) of code
  explanation    : why it is vulnerable (2-3 sentences)
  impact         : what an attacker could do
  remediation    : specific fix for THIS exact code
  confidence     : HIGH / MEDIUM / LOW
  fp_chance      : false positive likelihood: low / medium / high

Return ONLY a JSON array. If no vulnerabilities found, return [].

CODE:
{code}"""

class AIEngine:
    def __init__(self, provider: str, api_key: str, model: str = None):
        self.provider = provider.lower()
        self.api_key  = api_key
        self.model    = model
        self._cache   = self._load_cache()
        self._client  = None

        if self.provider == "claude":
            self.model = model or "claude-haiku-4-5-20251001"
            self._init_claude()
        elif self.provider == "gemini":
            self.model = model or "gemini-1.5-flash"
            self._init_gemini()
        else:
            err(f"Unknown AI provider: {provider}. Use 'claude' or 'gemini'.")
            sys.exit(1)

    def _init_claude(self):
        try:
            import anthropic
            self._client = anthropic.Anthropic(api_key=self.api_key)
        except ImportError:
            err("anthropic SDK not installed. Run: pip3 install anthropic")
            sys.exit(1)

    def _init_gemini(self):
        try:
            import google.generativeai as genai
            genai.configure(api_key=self.api_key)
            self._client = genai.GenerativeModel(self.model)
        except ImportError:
            err("google-generativeai not installed. Run: pip3 install google-generativeai")
            sys.exit(1)

    def _load_cache(self) -> dict:
        if CACHE_FILE.exists():
            try:
                with open(CACHE_FILE) as f:
                    return json.load(f)
            except Exception:
                pass
        return {}

    def _save_cache(self):
        try:
            with open(CACHE_FILE, "w") as f:
                json.dump(self._cache, f)
        except Exception:
            pass

    def _cache_key(self, content: str) -> str:
        return hashlib.sha256(content.encode()).hexdigest()[:16]

    def _call_claude(self, prompt: str) -> str:
        import anthropic
        msg = self._client.messages.create(
            model=self.model,
            max_tokens=2048,
            system=AI_SYSTEM_PROMPT,
            messages=[{"role": "user", "content": prompt}],
        )
        return msg.content[0].text

    def _call_gemini(self, prompt: str) -> str:
        full = AI_SYSTEM_PROMPT + "\n\n" + prompt
        resp = self._client.generate_content(full)
        return resp.text

    def _parse_response(self, text: str) -> list[dict]:
        # Extract JSON array from response
        text = text.strip()
        # Find JSON array bounds
        start = text.find("[")
        end   = text.rfind("]") + 1
        if start == -1 or end == 0:
            return []
        try:
            return json.loads(text[start:end])
        except Exception:
            return []

    def analyze_chunk(self, code: str, filepath: str, language: str) -> list[dict]:
        key = self._cache_key(code)
        if key in self._cache:
            return self._cache[key]

        prompt = AI_USER_PROMPT.format(
            language=language,
            filepath=filepath,
            code=code,
        )
        for attempt in range(2):
            try:
                if self.provider == "claude":
                    raw = self._call_claude(prompt)
                else:
                    raw = self._call_gemini(prompt)
                results = self._parse_response(raw)
                self._cache[key] = results
                self._save_cache()
                return results
            except Exception as e:
                if attempt == 0:
                    warn(f"AI call failed, retrying... ({e})")
                    time.sleep(2)
                else:
                    warn(f"AI call failed after retry: {e}")
        return []

    def scan_file(self, filepath: str, content: str, language: str) -> list[Finding]:
        chunks   = chunk_code(content, language)
        findings = []

        for i, chunk in enumerate(chunks):
            chunk_label = f"{filepath} (chunk {i+1}/{len(chunks)})"
            info(f"  AI scanning {chunk_label} ...")
            raw_findings = self.analyze_chunk(chunk, filepath, language)

            for rf in raw_findings:
                lineno = int(rf.get("line", 1))
                lines  = content.splitlines()
                start  = max(0, lineno - 5)
                end    = min(len(lines), lineno + 4)
                snippet_lines = []
                for idx, ln in enumerate(lines[start:end], start=start + 1):
                    marker = ">>" if idx == lineno else "  "
                    snippet_lines.append(f"{marker} {idx:4d}: {ln}")
                snippet = "\n".join(snippet_lines)

                findings.append(Finding(
                    rule_id=f"ai-{language}-{len(findings)+1:03d}",
                    rule_name=rf.get("vulnerability", "Unknown"),
                    severity=rf.get("severity", "MEDIUM").upper(),
                    confidence=rf.get("confidence", "MEDIUM").upper(),
                    category=rf.get("vulnerability", "General"),
                    language=language,
                    filepath=filepath,
                    line=lineno,
                    snippet=snippet,
                    match_line=rf.get("snippet", ""),
                    description=rf.get("explanation", ""),
                    remediation=rf.get("remediation", ""),
                    engine="ai",
                    ai_confirmed="yes",
                    ai_explanation=rf.get("explanation", ""),
                    ai_impact=rf.get("impact", ""),
                    ai_fix=rf.get("remediation", ""),
                    ai_fp_chance=rf.get("fp_chance", "low"),
                ))
        return findings

    def scan_all(self, files: list[tuple[str, str]], root: str,
                 sev_filter: list = None, app_type: str = "web") -> list[Finding]:
        findings = []
        for fpath, lang in files:
            rel = os.path.relpath(fpath, root)
            try:
                with open(fpath, encoding="utf-8", errors="replace") as f:
                    content = f.read()
            except Exception:
                continue
            file_findings = self.scan_file(rel, content, lang)
            for f in file_findings:
                enrich_finding(f, app_type)
            findings.extend(file_findings)
        return findings

# ─────────────────────────────────────────────
# Result Merger (Both mode)
# ─────────────────────────────────────────────
def merge_findings(pattern_findings: list[Finding],
                   ai_findings: list[Finding]) -> list[Finding]:
    """
    Merge pattern + AI findings.
    If same file + nearby line → mark as "both" (higher credibility).
    """
    merged = []
    used_ai = set()

    for pf in pattern_findings:
        matched = False
        for i, af in enumerate(ai_findings):
            if i in used_ai:
                continue
            if af.filepath != pf.filepath:
                continue
            if abs(af.line - pf.line) <= 5:
                # Same finding confirmed by both
                pf.engine       = "both"
                pf.ai_confirmed = "yes"
                pf.ai_explanation = af.ai_explanation
                pf.ai_impact      = af.ai_impact
                pf.ai_fix         = af.ai_fix
                pf.ai_fp_chance   = "low"
                used_ai.add(i)
                matched = True
                break
        merged.append(pf)

    # Add AI-only findings
    for i, af in enumerate(ai_findings):
        if i not in used_ai:
            af.engine = "ai"
            merged.append(af)

    return merged

# ─────────────────────────────────────────────
# Dependency Audit
# ─────────────────────────────────────────────
def audit_dependencies(root: str) -> list[Finding]:
    """
    Simple dependency audit: detect outdated/vulnerable packages.
    Checks package files and reports if known CVE advisories exist.
    Requires local advisories.json in rules/deps/ (optional).
    """
    advisories_path = RULES_DIR / "deps" / "advisories.json"
    if not advisories_path.exists():
        warn("No advisories.json found — skipping deep dep audit")
        advisories = {}
    else:
        with open(advisories_path) as f:
            advisories = json.load(f)

    findings = []
    dep_file_map = {}
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fname in files:
            fpath = os.path.join(dirpath, fname)
            for lang, dep_files in DEP_FILES.items():
                if fname in dep_files:
                    dep_file_map.setdefault(lang, []).append(fpath)

    for lang, paths in dep_file_map.items():
        for fpath in paths:
            rel = os.path.relpath(fpath, root)
            try:
                with open(fpath) as f:
                    content = f.read()
            except Exception:
                continue
            info(f"  Auditing {rel} ...")

            # Check for packages in advisories
            for pkg, advisory in advisories.items():
                if pkg.lower() in content.lower():
                    findings.append(Finding(
                        rule_id=f"dep-{pkg}-001",
                        rule_name=f"Vulnerable Dependency: {pkg}",
                        severity=advisory.get("severity", "HIGH"),
                        confidence="MEDIUM",
                        category="Dependency",
                        language=lang,
                        filepath=rel,
                        line=1,
                        snippet=f"  Package '{pkg}' found in {rel}",
                        match_line=pkg,
                        description=advisory.get("description", ""),
                        remediation=advisory.get("remediation", f"Update {pkg} to latest version"),
                        engine="pattern",
                    ))
    return findings

# ─────────────────────────────────────────────
# HTML Report (self-contained, embedded template)
# ─────────────────────────────────────────────
HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SCscan Report — {{ meta.target }}</title>
<style>
/* ─── Screen / Dark Theme ──────────────────────────────────────────── */
:root {
  --bg:        #0d1117;
  --bg-card:   #161b22;
  --bg-code:   #161b22;
  --bg-bar:    #21262d;
  --border:    #30363d;
  --text:      #c9d1d9;
  --text-dim:  #8b949e;
  --critical:  #ff4444;
  --high:      #ff8c00;
  --medium:    #e3b341;
  --low:       #58a6ff;
  --info:      #6e7681;
  --green:     #3fb950;
  --purple:    #bc8cff;
  --cyan:      #79c0ff;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body {
  background: var(--bg); color: var(--text);
  font-family: 'Segoe UI', system-ui, sans-serif;
  font-size: 14px; line-height: 1.6;
}
a { color: var(--cyan); }

/* ── Header ── */
.header {
  background: linear-gradient(135deg, #161b22, #0d1117);
  border-bottom: 1px solid var(--border);
  padding: 28px 40px;
}
.header-brand { font-size: 22px; font-weight: 700; color: var(--purple); letter-spacing: 1px; }
.header-sub   { color: var(--text-dim); font-size: 12px; margin-top: 4px; }
.header-meta  { margin-top: 16px; display: flex; gap: 32px; flex-wrap: wrap; }
.meta-item    { font-size: 13px; }
.meta-label   { color: var(--text-dim); }
.meta-value   { color: var(--text); font-weight: 600; }

/* ── Layout ── */
.container { max-width: 1200px; margin: 0 auto; padding: 32px 40px; }

/* ── Summary cards ── */
.summary { display: flex; gap: 16px; flex-wrap: wrap; margin-bottom: 32px; }
.stat-card {
  flex: 1; min-width: 110px;
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: 8px; padding: 16px 20px; text-align: center;
}
.stat-number { font-size: 32px; font-weight: 700; line-height: 1; }
.stat-label  { font-size: 11px; letter-spacing: 1px; text-transform: uppercase; color: var(--text-dim); margin-top: 4px; }
.critical .stat-number { color: var(--critical); }
.high     .stat-number { color: var(--high); }
.medium   .stat-number { color: var(--medium); }
.low      .stat-number { color: var(--low); }
.info-s   .stat-number { color: var(--info); }

/* ── Scan info bar ── */
.scan-info {
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: 8px; padding: 14px 20px; margin-bottom: 32px;
  display: flex; gap: 32px; flex-wrap: wrap; font-size: 13px;
}
.scan-info-item .label { color: var(--text-dim); }
.scan-info-item .value { color: var(--text); font-weight: 600; }

/* ── Section title ── */
.section-title {
  font-size: 16px; font-weight: 700;
  color: var(--purple); margin-bottom: 16px;
  padding-bottom: 8px; border-bottom: 1px solid var(--border);
}

/* ── Finding card ── */
.finding {
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: 8px; margin-bottom: 16px; overflow: hidden;
}
.finding.critical { border-left: 4px solid var(--critical); }
.finding.high     { border-left: 4px solid var(--high); }
.finding.medium   { border-left: 4px solid var(--medium); }
.finding.low      { border-left: 4px solid var(--low); }
.finding.info     { border-left: 4px solid var(--info); }

.finding-header {
  padding: 12px 18px;
  display: flex; align-items: center; gap: 10px; flex-wrap: wrap;
  cursor: pointer; user-select: none;
}
.finding-header:hover { background: rgba(255,255,255,0.02); }

.badge {
  font-size: 10px; font-weight: 700; letter-spacing: 0.8px;
  padding: 3px 9px; border-radius: 4px; text-transform: uppercase;
  white-space: nowrap;
}
.badge.critical       { background: rgba(255,68,68,0.15);   color: var(--critical); }
.badge.high           { background: rgba(255,140,0,0.15);   color: var(--high); }
.badge.medium         { background: rgba(227,179,65,0.15);  color: var(--medium); }
.badge.low            { background: rgba(88,166,255,0.15);  color: var(--low); }
.badge.info           { background: rgba(110,118,129,0.15); color: var(--info); }
.badge.engine-both    { background: rgba(63,185,80,0.15);   color: var(--green); }
.badge.engine-ai      { background: rgba(188,140,255,0.15); color: var(--purple); }
.badge.engine-pattern { background: rgba(121,192,255,0.15); color: var(--cyan); }

.finding-title { font-weight: 600; font-size: 14px; flex: 1; min-width: 0; }
.finding-file  { font-size: 11px; color: var(--text-dim); font-family: monospace; }
.finding-id    { font-size: 10px; color: var(--text-dim); font-family: monospace; }

/* ── Finding body ── */
.finding-body { border-top: 1px solid var(--border); }

/* ── Code viewer ── */
.code-viewer {
  background: var(--bg-code);
  border-bottom: 1px solid var(--border);
}
.code-viewer-bar {
  background: var(--bg-bar);
  border-bottom: 1px solid var(--border);
  padding: 7px 14px;
  display: flex; align-items: center; gap: 10px;
}
.lang-badge {
  font-size: 9px; font-weight: 700; letter-spacing: 1px; text-transform: uppercase;
  background: var(--purple); color: #0d1117;
  padding: 2px 8px; border-radius: 3px; white-space: nowrap;
}
.code-path {
  font-family: 'Consolas','Courier New',monospace;
  font-size: 11px; color: var(--text-dim);
  flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
}
.code-pre {
  margin: 0; padding: 14px 0;
  overflow-x: auto; background: transparent;
}
.code-content {
  display: block; padding: 0 18px;
  font-family: 'JetBrains Mono','Consolas','Fira Code','Courier New',monospace;
  font-size: 12.5px; line-height: 1.75; white-space: pre;
}

/* ── Syntax token colors (dark) ── */
.sh-kw      { color: #ff7b72; font-weight: 600; }
.sh-str     { color: #a5d6ff; }
.sh-cmt     { color: #6e7681; font-style: italic; }
.sh-num     { color: #79c0ff; }
.sh-var     { color: #ffa657; }
.sh-builtin { color: #d2a8ff; }
.sh-tag     { color: #ff7b72; }
/* Line structure */
.sh-ln  { color: #3d444d; min-width: 3ch; display: inline-block; text-align: right; padding-right: 2px; user-select: none; }
.sh-sep { color: #3d444d; user-select: none; }
.sh-arr { display: inline-block; width: 1.4ch; user-select: none; }
.sh-ctx { display: block; }
.sh-hit {
  display: block;
  background: rgba(227,179,65,0.07);
  border-left: 3px solid var(--medium);
  margin-left: -18px; padding-left: 15px;
}
.sh-hit .sh-arr { color: var(--medium); }
.sh-hit .sh-ln  { color: var(--medium); }

/* ── Info section ── */
.info-section { padding: 16px 18px; }
.info-row     { margin-bottom: 14px; }
.info-label {
  font-size: 10px; font-weight: 700; letter-spacing: 0.8px;
  text-transform: uppercase; color: var(--text-dim); margin-bottom: 5px;
}
.info-val { font-size: 13px; color: var(--text); line-height: 1.6; }
.remediation-val {
  font-size: 12px; color: var(--text); line-height: 1.7;
  white-space: pre-wrap; font-family: 'Consolas','Courier New',monospace;
  background: var(--bg); border: 1px solid var(--border);
  border-radius: 4px; padding: 8px 12px; display: block;
}
.info-meta {
  display: flex; gap: 8px; flex-wrap: wrap;
  padding-top: 14px; margin-top: 4px;
  border-top: 1px solid var(--border);
}
.meta-tag {
  font-size: 11px;
  background: var(--bg); border: 1px solid var(--border);
  color: var(--text-dim); padding: 2px 10px; border-radius: 12px;
}

/* ── TOC ── */
.toc-title { margin-top: 24px; }
.toc {
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: 8px; margin-bottom: 32px; overflow: hidden;
}
.toc-row { border-bottom: 1px solid var(--border); }
.toc-row:last-child { border-bottom: none; }
.toc-link {
  display: flex; align-items: center; gap: 12px; flex-wrap: wrap;
  padding: 9px 16px; text-decoration: none; color: var(--text);
  transition: background 0.1s;
}
.toc-link:hover { background: rgba(255,255,255,0.03); }
.toc-file {
  font-family: 'Consolas','Courier New',monospace; font-size: 12px;
  color: var(--cyan); flex: 1; min-width: 0;
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
}
.toc-badges { display: flex; gap: 4px; flex-wrap: wrap; }
.toc-badge {
  font-size: 9px; font-weight: 700; letter-spacing: 0.5px;
  padding: 1px 6px; border-radius: 3px; text-transform: uppercase;
}
.toc-badge.critical { background: rgba(255,68,68,0.15);   color: var(--critical); }
.toc-badge.high     { background: rgba(255,140,0,0.15);   color: var(--high); }
.toc-badge.medium   { background: rgba(227,179,65,0.15);  color: var(--medium); }
.toc-badge.low      { background: rgba(88,166,255,0.15);  color: var(--low); }
.toc-badge.info-b   { background: rgba(110,118,129,0.15); color: var(--info); }
.toc-total { font-size: 10px; color: var(--text-dim); padding: 1px 6px; }

/* ── File group ── */
.file-group { margin-bottom: 32px; }
.file-group-header {
  display: flex; align-items: center; gap: 10px;
  background: var(--bg-bar); border: 1px solid var(--border);
  border-radius: 6px 6px 0 0; padding: 10px 16px; margin-bottom: 0;
  border-bottom: 2px solid var(--purple);
}
.file-group-icon { color: var(--text-dim); font-size: 14px; }
.file-group-name {
  font-family: 'Consolas','Courier New',monospace; font-size: 13px;
  color: var(--cyan); font-weight: 600; flex: 1;
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
}
.file-group-count { font-size: 11px; color: var(--text-dim); white-space: nowrap; }
.toc-back {
  font-size: 10px; color: var(--text-dim); text-decoration: none;
  padding: 2px 6px; border: 1px solid var(--border); border-radius: 3px;
  white-space: nowrap;
}
.toc-back:hover { color: var(--cyan); }
.file-group .finding:first-of-type { border-radius: 0; }
.file-group .finding { border-radius: 0; border-top: none; }
.file-group .finding:last-child { border-radius: 0 0 6px 6px; }

/* ── CVSS score badge ── */
.cvss-score {
  display: inline-block; font-weight: 700; font-size: 13px;
  padding: 1px 9px; border-radius: 5px; margin-right: 10px;
  font-family: 'Courier New', monospace;
}
.cvss-score.cvss-critical { background: #FFE0E0; color: #C00000; }
.cvss-score.cvss-high     { background: #FFF3CD; color: #7D4E00; }
.cvss-score.cvss-medium   { background: #FFF8D0; color: #775500; }
.cvss-score.cvss-low      { background: #D6EAF8; color: #0A4A8A; }
.cvss-score.cvss-info     { background: #F2F3F4; color: #555555; }
.cvss-vector {
  font-family: 'Courier New', monospace; font-size: 11px;
  color: var(--text-dim); word-break: break-all;
}

/* ── OWASP tags ── */
.owasp-tag {
  font-size: 12px; color: var(--text);
  font-weight: 500;
}

/* ── AI box ── */
.ai-box {
  background: rgba(188,140,255,0.05); border: 1px solid rgba(188,140,255,0.2);
  border-radius: 6px; padding: 14px; margin-top: 14px;
}
.ai-box-title {
  color: var(--purple); font-weight: 700; font-size: 11px;
  letter-spacing: 1px; text-transform: uppercase; margin-bottom: 10px;
}
.ai-row { margin-top: 8px; }
.ai-row .ai-lbl { color: var(--text-dim); font-size: 10px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.5px; }
.ai-row .ai-val { color: var(--text); font-size: 12px; margin-top: 3px; }

/* ── Footer ── */
.no-findings { text-align: center; padding: 60px; color: var(--text-dim); font-size: 16px; }
.footer {
  text-align: center; padding: 24px; color: var(--text-dim);
  font-size: 12px; border-top: 1px solid var(--border); margin-top: 40px;
}

/* ─── PDF / Print Layout ────────────────────────────────────────────── */
@page { size: A4; margin: 14mm 14mm 18mm 14mm; }

@media print {
  :root {
    --bg:      #ffffff; --bg-card: #f6f8fa; --bg-code: #f6f8fa;
    --bg-bar:  #eaeef2; --border:  #d0d7de; --text:    #1b1f26;
    --text-dim:#57606a; --critical:#cf222e; --high:    #9a6700;
    --medium:  #7d4e00; --low:     #0550ae; --info:    #57606a;
    --green:   #1a7f37; --purple:  #6e40c9; --cyan:    #0550ae;
  }
  * { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  body { background: #fff !important; color: #1b1f26 !important; font-size: 10px; }
  a { color: #0550ae; } a::after { content: none !important; }

  /* Header */
  .header { background: #f6f8fa !important; border-bottom: 2px solid #d0d7de !important; padding: 12px 18px; }
  .header-brand { color: #6e40c9; font-size: 16px; }
  .header-sub   { font-size: 9px; }
  .header-meta  { gap: 16px; margin-top: 8px; }
  .meta-item    { font-size: 9px; }

  /* Layout */
  .container { max-width: 100%; padding: 0 12px; margin: 0; }

  /* Summary */
  .summary { gap: 6px; margin-bottom: 12px; break-inside: avoid; }
  .stat-card { background: #f6f8fa !important; border: 1px solid #d0d7de !important; border-radius: 4px; padding: 7px 10px; flex: 1; min-width: 0; }
  .stat-number { font-size: 18px; }
  .stat-label  { font-size: 8.5px; }
  .critical .stat-number { color: #cf222e; }
  .high     .stat-number { color: #9a6700; }
  .medium   .stat-number { color: #7d4e00; }
  .low      .stat-number { color: #0550ae; }
  .info-s   .stat-number { color: #57606a; }

  /* Scan info */
  .scan-info { background: #f6f8fa !important; border: 1px solid #d0d7de !important; border-radius: 4px; padding: 7px 12px; margin-bottom: 12px; font-size: 9px; break-inside: avoid; }

  /* Section title */
  .section-title { font-size: 12px; color: #6e40c9; margin-bottom: 8px; }

  /* Finding card */
  .finding { background: #fff !important; border: 1px solid #d0d7de !important; border-radius: 4px; margin-bottom: 8px; break-inside: avoid; page-break-inside: avoid; overflow: visible; }
  .finding.critical { border-left: 4px solid #cf222e !important; }
  .finding.high     { border-left: 4px solid #9a6700 !important; }
  .finding.medium   { border-left: 4px solid #e3b341 !important; }
  .finding.low      { border-left: 4px solid #0550ae !important; }
  .finding.info     { border-left: 4px solid #57606a !important; }

  .finding-header { background: #f6f8fa !important; padding: 7px 12px; cursor: default; gap: 6px; }
  .finding-header:hover { background: #f6f8fa !important; }
  .finding-body { display: block !important; border-top: 1px solid #d0d7de; }

  /* Badges */
  .badge { font-size: 8px; padding: 1px 6px; border-radius: 3px; }
  .badge.critical       { background: #ffebe9; color: #cf222e; border: 1px solid #ffcecb; }
  .badge.high           { background: #fff8c5; color: #9a6700; border: 1px solid #d4a72c; }
  .badge.medium         { background: #fdf4e7; color: #7d4e00; border: 1px solid #d4a72c; }
  .badge.low            { background: #ddf4ff; color: #0550ae; border: 1px solid #54aeff; }
  .badge.info           { background: #f0f1f3; color: #57606a; border: 1px solid #d0d7de; }
  .badge.engine-both    { background: #dafbe1; color: #1a7f37; border: 1px solid #4ac26b; }
  .badge.engine-ai      { background: #fbefff; color: #6e40c9; border: 1px solid #d2a8ff; }
  .badge.engine-pattern { background: #ddf4ff; color: #0550ae; border: 1px solid #54aeff; }
  .finding-title { font-size: 10px; color: #1b1f26; }
  .finding-file  { font-size: 9px; word-break: break-all; }
  .finding-id    { font-size: 8.5px; }

  /* Code viewer */
  .code-viewer { background: #f6f8fa !important; border-bottom: 1px solid #d0d7de !important; break-inside: avoid; }
  .code-viewer-bar { background: #eaeef2 !important; border-bottom: 1px solid #d0d7de !important; padding: 5px 10px; }
  .lang-badge { background: #6e40c9 !important; color: #fff !important; font-size: 7.5px; padding: 1px 5px; }
  .code-path  { font-size: 8.5px; color: #57606a; }
  .code-pre   { padding: 8px 0; overflow-x: visible; background: transparent; }
  .code-content {
    padding: 0 10px;
    font-size: 8px; line-height: 1.6;
    white-space: pre-wrap !important;
    word-break: break-all !important;
    overflow-wrap: break-word !important;
  }

  /* Syntax tokens (light) */
  .sh-kw      { color: #d73a49; font-weight: 600; }
  .sh-str     { color: #032f62; }
  .sh-cmt     { color: #6a737d; font-style: italic; }
  .sh-num     { color: #005cc5; }
  .sh-var     { color: #e36209; }
  .sh-builtin { color: #6f42c1; }
  .sh-tag     { color: #d73a49; }
  .sh-ln  { color: #bdc3ca; min-width: 3ch; }
  .sh-sep { color: #bdc3ca; }
  .sh-arr { width: 1.4ch; }
  .sh-ctx { display: block; }
  .sh-hit { display: block; background: #fffbdd !important; border-left: 3px solid #e3b341 !important; margin-left: -10px; padding-left: 7px; }
  .sh-hit .sh-arr { color: #9a6700; }
  .sh-hit .sh-ln  { color: #9a6700; }

  /* Info section */
  .info-section { padding: 10px 12px; }
  .info-row     { margin-bottom: 9px; }
  .info-label { font-size: 8.5px; color: #57606a; margin-bottom: 3px; }
  .info-val   { font-size: 9.5px; color: #1b1f26; line-height: 1.5; word-break: break-word; }
  .remediation-val {
    font-size: 8px; color: #1b1f26; line-height: 1.5;
    white-space: pre-wrap; word-break: break-all;
    background: #f6f8fa !important; border: 1px solid #d0d7de !important;
    border-radius: 3px; padding: 5px 8px;
  }
  .info-meta  { gap: 5px; padding-top: 8px; margin-top: 4px; border-top: 1px solid #d0d7de; }
  .meta-tag   { font-size: 8.5px; background: #f6f8fa !important; border: 1px solid #d0d7de !important; color: #57606a !important; padding: 1px 7px; border-radius: 10px; }

  /* CVSS */
  .cvss-score { font-size: 9px; padding: 1px 5px; border-radius: 3px; margin-right: 6px; }
  .cvss-vector { font-size: 8px; word-break: break-all; white-space: normal; }
  .owasp-tag { font-size: 9px; }

  /* TOC — hide in PDF (not useful in print) */
  .toc-title, .toc { display: none !important; }

  /* File group header */
  .file-group { margin-bottom: 14px; break-inside: avoid; }
  .file-group-header {
    background: #eaeef2 !important; border: 1px solid #d0d7de !important;
    border-bottom: 2px solid #6e40c9 !important;
    padding: 6px 10px; border-radius: 4px 4px 0 0;
  }
  .file-group-name { font-size: 9.5px; color: #0550ae; }
  .file-group-count { font-size: 8px; color: #57606a; }
  .toc-back { display: none; }

  /* AI box */
  .ai-box { background: #fbefff !important; border: 1px solid #d2a8ff !important; padding: 8px 10px; margin-top: 8px; }
  .ai-box-title { font-size: 8.5px; color: #6e40c9; }
  .ai-row .ai-lbl { font-size: 8px; }
  .ai-row .ai-val { font-size: 9px; }

  /* Footer */
  .footer { border-top: 1px solid #d0d7de; padding: 8px; font-size: 8.5px; margin-top: 12px; }
}
</style>
</head>
<body id="top">

<div class="header">
  <div class="header-brand">SCscan v.1</div>
  <div class="header-sub">SiberCat Static Analysis &nbsp;|&nbsp; by Kcnewbie</div>
  <div class="header-meta">
    <div class="meta-item">
      <span class="meta-label">Target: </span>
      <span class="meta-value">{{ meta.target }}</span>
    </div>
    <div class="meta-item">
      <span class="meta-label">Date: </span>
      <span class="meta-value">{{ meta.date }}</span>
    </div>
    <div class="meta-item">
      <span class="meta-label">Engine: </span>
      <span class="meta-value">{{ meta.engine }}</span>
    </div>
    <div class="meta-item">
      <span class="meta-label">Scan time: </span>
      <span class="meta-value">{{ meta.scan_time }}s</span>
    </div>
  </div>
</div>

<div class="container">

  <div class="summary">
    <div class="stat-card critical"><div class="stat-number">{{ counts.CRITICAL }}</div><div class="stat-label">Critical</div></div>
    <div class="stat-card high"><div class="stat-number">{{ counts.HIGH }}</div><div class="stat-label">High</div></div>
    <div class="stat-card medium"><div class="stat-number">{{ counts.MEDIUM }}</div><div class="stat-label">Medium</div></div>
    <div class="stat-card low"><div class="stat-number">{{ counts.LOW }}</div><div class="stat-label">Low</div></div>
    <div class="stat-card info-s"><div class="stat-number">{{ counts.INFO }}</div><div class="stat-label">Info</div></div>
  </div>

  <div class="scan-info">
    <div class="scan-info-item"><span class="label">Files scanned: </span><span class="value">{{ meta.files_scanned }}</span></div>
    <div class="scan-info-item"><span class="label">Rules loaded: </span><span class="value">{{ meta.rules_loaded }}</span></div>
    <div class="scan-info-item"><span class="label">Total findings: </span><span class="value">{{ meta.total_findings }}</span></div>
    <div class="scan-info-item"><span class="label">App type: </span><span class="value">{{ meta.app_type }} / {{ meta.owasp_label }}</span></div>
    {% if meta.ai_provider %}
    <div class="scan-info-item"><span class="label">AI provider: </span><span class="value">{{ meta.ai_provider }} / {{ meta.ai_model }}</span></div>
    {% endif %}
  </div>

  {% if grouped_files %}

  <!-- ── Table of Contents ── -->
  <div class="section-title toc-title">&#9776; Table of Contents</div>
  <div class="toc">
    {% for filepath, flist in grouped_files %}
    {% set sc = file_sev_counts[filepath] %}
    <div class="toc-row">
      <a class="toc-link" href="#file-{{ loop.index }}">
        <span class="toc-file">{{ filepath }}</span>
        <span class="toc-badges">
          {% if sc.get('CRITICAL', 0) %}<span class="toc-badge critical">{{ sc['CRITICAL'] }} CRIT</span>{% endif %}
          {% if sc.get('HIGH', 0) %}<span class="toc-badge high">{{ sc['HIGH'] }} HIGH</span>{% endif %}
          {% if sc.get('MEDIUM', 0) %}<span class="toc-badge medium">{{ sc['MEDIUM'] }} MED</span>{% endif %}
          {% if sc.get('LOW', 0) %}<span class="toc-badge low">{{ sc['LOW'] }} LOW</span>{% endif %}
          {% if sc.get('INFO', 0) %}<span class="toc-badge info-b">{{ sc['INFO'] }} INFO</span>{% endif %}
          <span class="toc-total">{{ flist | length }} total</span>
        </span>
      </a>
    </div>
    {% endfor %}
  </div>

  <!-- ── Findings grouped by file ── -->
  {% for filepath, flist in grouped_files %}
  <div class="file-group" id="file-{{ loop.index }}">
    <div class="file-group-header">
      <span class="file-group-icon">&#128196;</span>
      <span class="file-group-name">{{ filepath }}</span>
      <span class="file-group-count">{{ flist | length }} finding{% if flist | length != 1 %}s{% endif %}</span>
      <a class="toc-back" href="#top">&#8593; top</a>
    </div>

    {% for f in flist %}
    <div class="finding {{ f.severity | lower }}" id="f-{{ f.rule_id | replace('.','_') }}-{{ loop.index }}">

      <!-- ── Card header ── -->
      <div class="finding-header" onclick="var b=this.nextElementSibling;b.style.display=b.style.display==='none'?'block':'none'">
        <span class="badge {{ f.severity | lower }}">{{ f.severity }}</span>
        <span class="badge engine-{{ f.engine }}">{{ f.engine }}</span>
        <span class="finding-title">{{ f.rule_name }}</span>
        <span class="finding-file">Line {{ f.line }}</span>
        <span class="finding-id">{{ f.rule_id }}</span>
      </div>

      <!-- ── Card body ── -->
      <div class="finding-body">

        <!-- Code viewer -->
        <div class="code-viewer">
          <div class="code-viewer-bar">
            <span class="lang-badge">{{ f.language }}</span>
            <span class="code-path">{{ f.filepath }} &nbsp;·&nbsp; Line {{ f.line }}</span>
          </div>
          <pre class="code-pre"><code class="code-content">{{ f.snippet | highlight(f.language) | safe }}</code></pre>
        </div>

        <!-- Info section -->
        <div class="info-section">
          <div class="info-row">
            <div class="info-label">Description</div>
            <div class="info-val">{{ f.description }}</div>
          </div>
          <div class="info-row">
            <div class="info-label">Remediation</div>
            <div class="info-val remediation-val">{{ f.remediation }}</div>
          </div>

          <!-- CVSS + OWASP classification row -->
          <div class="info-row">
            <div class="info-label">CVSS v3.1</div>
            <div class="info-val">
              <span class="cvss-score cvss-{{ f.severity | lower }}">{{ "%.1f"|format(f.cvss_score) }}</span>
              <span class="cvss-vector">{{ f.cvss_vector }}</span>
            </div>
          </div>
          <div class="info-row">
            <div class="info-label">{{ meta.owasp_label }}</div>
            <div class="info-val owasp-tag">{{ f.owasp }}</div>
          </div>

          <div class="info-meta">
            <span class="meta-tag">{{ f.category }}</span>
            <span class="meta-tag">{{ f.language }}</span>
            <span class="meta-tag">Confidence: {{ f.confidence }}</span>
          </div>

          {% if f.ai_explanation %}
          <div class="ai-box">
            <div class="ai-box-title">&#9733; AI Analysis</div>
            <div class="ai-row"><div class="ai-lbl">Confirmed</div><div class="ai-val">{{ f.ai_confirmed | upper }}</div></div>
            {% if f.ai_impact %}
            <div class="ai-row"><div class="ai-lbl">Impact</div><div class="ai-val">{{ f.ai_impact }}</div></div>
            {% endif %}
            {% if f.ai_fix and f.ai_fix != f.remediation %}
            <div class="ai-row"><div class="ai-lbl">Suggested Fix</div><div class="ai-val">{{ f.ai_fix }}</div></div>
            {% endif %}
            <div class="ai-row"><div class="ai-lbl">False Positive Chance</div><div class="ai-val">{{ f.ai_fp_chance | upper }}</div></div>
          </div>
          {% endif %}

        </div><!-- /info-section -->
      </div><!-- /finding-body -->
    </div><!-- /finding -->
    {% endfor %}

  </div><!-- /file-group -->
  {% endfor %}

  {% else %}
  <div class="no-findings">&#10003; No vulnerabilities found.</div>
  {% endif %}

</div>

<div class="footer">
  SCscan v.1 &nbsp;|&nbsp; SiberCat Static Analysis &nbsp;|&nbsp;
  Author: Kcnewbie &nbsp;|&nbsp; Generated: {{ meta.date }}
</div>

</body>
</html>"""

# ─────────────────────────────────────────────
# Report Generator
# ─────────────────────────────────────────────
class ReportGenerator:
    def generate(self, findings: list[Finding], meta: dict, output: str):
        if not HAS_JINJA:
            err("Jinja2 not installed. Run: pip3 install jinja2")
            sys.exit(1)

        counts = defaultdict(int)
        for f in findings:
            counts[f.severity] += 1
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            counts.setdefault(sev, 0)

        # Group findings by file, sorted by severity within each file
        grouped_by_file: dict = {}
        for f in sorted(findings, key=lambda x: (x.filepath, SEV_ORDER.get(x.severity, 9), x.line)):
            grouped_by_file.setdefault(f.filepath, []).append(f)
        grouped_files = list(grouped_by_file.items())

        # Per-file severity counts for TOC badges
        file_sev_counts = {}
        for fp, flist in grouped_files:
            sc = defaultdict(int)
            for fx in flist:
                sc[fx.severity] += 1
            file_sev_counts[fp] = dict(sc)

        env = Environment(autoescape=False)
        env.filters['highlight'] = highlight_snippet
        tmpl = env.from_string(HTML_TEMPLATE)
        html = tmpl.render(
            findings=findings,
            grouped_files=grouped_files,
            file_sev_counts=file_sev_counts,
            meta=meta,
            counts=dict(counts),
        )
        with open(output, "w", encoding="utf-8") as f:
            f.write(html)
        ok(f"HTML report saved: {output}")
        return html

    def to_pdf(self, html_content: str, output: str):
        try:
            from weasyprint import HTML
            # WeasyPrint is a print renderer — it applies @media print rules
            # automatically and ignores @media screen. The @page and
            # @media print rules in the HTML template control the layout.
            HTML(string=html_content).write_pdf(output)
            ok(f"PDF report saved: {output}")
        except ImportError:
            err("WeasyPrint not installed. Run: pip3 install weasyprint")
        except Exception as e:
            err(f"PDF generation failed: {e}")

    def to_xlsx(self, findings: list, meta: dict, output: str):
        """Export findings to a rich, filterable Excel workbook (3 sheets)."""
        if not HAS_OPENPYXL:
            err("openpyxl not installed. Run: pip3 install openpyxl")
            return
        from openpyxl import Workbook
        from openpyxl.styles import PatternFill, Font, Alignment
        from openpyxl.utils import get_column_letter
        import re as _re

        # Excel rejects control characters U+0000–U+0008, U+000B–U+000C,
        # U+000E–U+001F, U+007F. Tab(\x09), LF(\x0A), CR(\x0D) are allowed.
        _ILLEGAL = _re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]')

        def _clean(val):
            """Strip illegal Excel control characters from string values."""
            if isinstance(val, str):
                return _ILLEGAL.sub('', val)
            return val

        wb = Workbook()

        # ── Palette: (light row bg, text colour) keyed by severity ──────────
        _P = {
            "CRITICAL": ("FFFDDDDD", "FFC00000"),
            "HIGH":     ("FFFFF3CD", "FF7D4E00"),
            "MEDIUM":   ("FFFFF8D0", "FF775500"),
            "LOW":      ("FFD6EAF8", "FF0A4A8A"),
            "INFO":     ("FFF2F3F4", "FF555555"),
        }
        _HDR_BG   = "FF1C1C2E"
        _HDR_FG   = "FFD0A0FF"
        _ALT_BG   = "FFFAFAFA"   # alternating row tint for plain rows

        def hdr_cell(ws, row, col, value, width=None):
            c = ws.cell(row=row, column=col, value=value)
            c.fill = PatternFill("solid", fgColor=_HDR_BG)
            c.font = Font(bold=True, color=_HDR_FG, size=10)
            c.alignment = Alignment(horizontal="center", vertical="center",
                                    wrap_text=True)
            if width:
                ws.column_dimensions[get_column_letter(col)].width = width
            return c

        def sev_fill(sev):
            bg, _ = _P.get(sev, _P["INFO"])
            return PatternFill("solid", fgColor=bg)

        def sev_font(sev, bold=False, size=9, mono=False):
            _, fg = _P.get(sev, _P["INFO"])
            name = "Courier New" if mono else "Calibri"
            return Font(color=fg, size=size, bold=bold, name=name)

        sorted_f = sorted(
            findings,
            key=lambda f: (SEV_ORDER.get(f.severity, 9), f.filepath, f.line)
        )
        counts = defaultdict(int)
        for f in sorted_f:
            counts[f.severity] += 1
        total = len(sorted_f)

        # ════════════════════════════════════════════════════════════════════
        # Sheet 1 — Findings
        # ════════════════════════════════════════════════════════════════════
        ws1 = wb.active
        ws1.title = "Findings"

        COLS = [
            ("#",              4),
            ("Rule ID",        18),
            ("Vulnerability",  36),
            ("Severity",       12),
            ("CVSS Score",     11),
            ("CVSS Vector",    40),
            ("Confidence",     12),
            ("Category",       20),
            (meta.get("owasp_label", "OWASP"), 40),
            ("Language",       12),
            ("File",           42),
            ("Line",            7),
            ("Vulnerable Code", 52),
            ("Description",    60),
            ("Remediation",    60),
            ("Engine",         10),
            ("AI Confirmed",   13),
            ("AI Impact",      40),
            ("AI FP Chance",   13),
        ]
        for ci, (name, w) in enumerate(COLS, 1):
            hdr_cell(ws1, 1, ci, name, w)
        ws1.row_dimensions[1].height = 28
        ws1.freeze_panes = "A2"
        ws1.auto_filter.ref = \
            f"A1:{get_column_letter(len(COLS))}1"

        wrap_top = Alignment(wrap_text=True, vertical="top")
        center_v = Alignment(vertical="center")

        # CVSS score colour fills (independent of row severity colour)
        _CVSS_CLR = {
            "CRITICAL": ("FFFDDDDD", "FFC00000"),
            "HIGH":     ("FFFFF3CD", "FF7D4E00"),
            "MEDIUM":   ("FFFFF8D0", "FF775500"),
            "LOW":      ("FFD6EAF8", "FF0A4A8A"),
            "INFO":     ("FFF2F3F4", "FF555555"),
        }

        for ri, f in enumerate(sorted_f, 2):
            row_data = [
                ri - 1,
                _clean(f.rule_id),
                _clean(f.rule_name),
                _clean(f.severity),
                f.cvss_score,
                _clean(f.cvss_vector),
                _clean(f.confidence),
                _clean(f.category),
                _clean(f.owasp),
                _clean(f.language),
                _clean(f.filepath),
                f.line,
                _clean(f.match_line),
                _clean(f.description.strip()),
                _clean(f.remediation.strip()),
                _clean(f.engine),
                _clean(f.ai_confirmed or ""),
                _clean(f.ai_impact or ""),
                _clean(f.ai_fp_chance or ""),
            ]
            fill = sev_fill(f.severity)
            cvss_bg, cvss_fg = _CVSS_CLR.get(f.severity, _CVSS_CLR["INFO"])
            for ci, val in enumerate(row_data, 1):
                c = ws1.cell(row=ri, column=ci, value=val)
                c.fill = fill
                if ci == 5:              # CVSS Score — bold coloured number
                    c.fill = PatternFill("solid", fgColor=cvss_bg)
                    c.font = Font(size=9, bold=True, color=cvss_fg,
                                  name="Calibri")
                    c.alignment = Alignment(horizontal="center",
                                            vertical="center")
                elif ci == 6:            # CVSS Vector — monospace small
                    c.font = Font(name="Courier New", size=8,
                                  color="FF444444")
                    c.alignment = wrap_top
                elif ci == 9:            # OWASP column
                    c.font = Font(size=9, color="FF0A4A8A", bold=True)
                    c.alignment = wrap_top
                elif ci == 13:           # Vulnerable Code — monospace
                    c.font = Font(name="Courier New", size=8,
                                  color=sev_font(f.severity).color)
                    c.alignment = wrap_top
                elif ci in (14, 15, 18): # Description / Remediation / AI Impact
                    c.font = Font(size=9, color="FF222222")
                    c.alignment = wrap_top
                elif ci == 3:            # Vulnerability name
                    c.font = Font(size=9, bold=True,
                                  color=sev_font(f.severity).color)
                    c.alignment = wrap_top
                else:
                    c.font = sev_font(f.severity)
                    c.alignment = center_v
            ws1.row_dimensions[ri].height = 60

        # ════════════════════════════════════════════════════════════════════
        # Sheet 2 — Summary
        # ════════════════════════════════════════════════════════════════════
        ws2 = wb.create_sheet("Summary")
        ws2.column_dimensions["A"].width = 26
        ws2.column_dimensions["B"].width = 18
        ws2.column_dimensions["C"].width = 14
        ws2.column_dimensions["D"].width = 14

        title_font  = Font(bold=True, size=14, color="FF6E40C9")
        sec_font    = Font(bold=True, size=11, color="FF6E40C9")
        lbl_font    = Font(bold=True, size=10, color="FF444444")
        val_font    = Font(size=10, color="FF1b1f26")

        # ── Title ────────────────────────────────────────────────────────────
        t = ws2.cell(row=1, column=1, value="SCscan Report — Summary")
        t.font = title_font
        t.alignment = Alignment(horizontal="left", vertical="center")
        ws2.row_dimensions[1].height = 28
        ws2.merge_cells("A1:D1")

        # ── Scan metadata ─────────────────────────────────────────────────────
        meta_rows = [
            ("Target",        _clean(str(meta.get("target", "")))),
            ("Scan Date",     _clean(str(meta.get("date",   "")))),
            ("Engine",        _clean(str(meta.get("engine", "")))),
            ("Scan Time",     f"{meta.get('scan_time', '')}s"),
            ("Files Scanned", meta.get("files_scanned", "")),
            ("Rules Loaded",  meta.get("rules_loaded",  "")),
            ("Total Findings",meta.get("total_findings", "")),
        ]
        if meta.get("ai_provider"):
            meta_rows += [
                ("AI Provider", _clean(str(meta["ai_provider"]))),
                ("AI Model",    _clean(str(meta.get("ai_model", "")))),
            ]
        for i, (lbl, val) in enumerate(meta_rows, 3):
            ws2.cell(row=i, column=1, value=lbl).font = lbl_font
            ws2.cell(row=i, column=2, value=str(val)).font = val_font
            ws2.row_dimensions[i].height = 18

        # ── By Severity ───────────────────────────────────────────────────────
        r = len(meta_rows) + 5
        ws2.cell(row=r, column=1, value="Findings by Severity").font = sec_font
        ws2.merge_cells(f"A{r}:D{r}")
        ws2.row_dimensions[r].height = 22
        r += 1
        for col, h in [(1, "Severity"), (2, "Count"), (3, "% of Total")]:
            hdr_cell(ws2, r, col, h)
        ws2.row_dimensions[r].height = 20
        r += 1
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            cnt  = counts.get(sev, 0)
            pct  = f"{cnt/total*100:.1f}%" if total else "0%"
            fill = sev_fill(sev)
            for col, val in [(1, sev), (2, cnt), (3, pct)]:
                c = ws2.cell(row=r, column=col, value=val)
                c.fill = fill
                c.font = sev_font(sev, bold=(col == 1))
                c.alignment = Alignment(horizontal="center" if col > 1 else "left",
                                        vertical="center")
            ws2.row_dimensions[r].height = 18
            r += 1

        # ── By Language ───────────────────────────────────────────────────────
        r += 1
        ws2.cell(row=r, column=1, value="Findings by Language").font = sec_font
        ws2.merge_cells(f"A{r}:D{r}")
        ws2.row_dimensions[r].height = 22
        r += 1
        for col, h in [(1, "Language"), (2, "Count")]:
            hdr_cell(ws2, r, col, h)
        ws2.row_dimensions[r].height = 20
        r += 1
        lang_cnt = defaultdict(int)
        for f in sorted_f:
            lang_cnt[f.language] += 1
        alt = False
        for lang, cnt in sorted(lang_cnt.items(), key=lambda x: -x[1]):
            bg = _ALT_BG if alt else "FFFFFFFF"
            for col, val in [(1, lang), (2, cnt)]:
                c = ws2.cell(row=r, column=col, value=val)
                c.fill = PatternFill("solid", fgColor=bg)
                c.font = val_font
                c.alignment = Alignment(vertical="center",
                                        horizontal="center" if col > 1 else "left")
            ws2.row_dimensions[r].height = 17
            r += 1
            alt = not alt

        # ── By Category ───────────────────────────────────────────────────────
        r += 1
        ws2.cell(row=r, column=1, value="Findings by Category").font = sec_font
        ws2.merge_cells(f"A{r}:D{r}")
        ws2.row_dimensions[r].height = 22
        r += 1
        for col, h in [(1, "Category"), (2, "Count")]:
            hdr_cell(ws2, r, col, h)
        ws2.row_dimensions[r].height = 20
        r += 1
        cat_cnt = defaultdict(int)
        for f in sorted_f:
            cat_cnt[f.category] += 1
        alt = False
        for cat, cnt in sorted(cat_cnt.items(), key=lambda x: -x[1]):
            bg = _ALT_BG if alt else "FFFFFFFF"
            for col, val in [(1, cat), (2, cnt)]:
                c = ws2.cell(row=r, column=col, value=val)
                c.fill = PatternFill("solid", fgColor=bg)
                c.font = val_font
                c.alignment = Alignment(vertical="center",
                                        horizontal="center" if col > 1 else "left")
            ws2.row_dimensions[r].height = 17
            r += 1
            alt = not alt

        # ════════════════════════════════════════════════════════════════════
        # Sheet 3 — Files
        # ════════════════════════════════════════════════════════════════════
        ws3 = wb.create_sheet("Files")
        SEV_COLS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
        FILE_HDRS = [
            ("File",      50),
            ("Language",  14),
            ("CRITICAL",  11),
            ("HIGH",      11),
            ("MEDIUM",    11),
            ("LOW",       11),
            ("INFO",      11),
            ("Total",     10),
        ]
        for ci, (h, w) in enumerate(FILE_HDRS, 1):
            hdr_cell(ws3, 1, ci, h, w)
        ws3.row_dimensions[1].height = 24
        ws3.freeze_panes = "A2"
        ws3.auto_filter.ref = f"A1:{get_column_letter(len(FILE_HDRS))}1"

        file_data: dict = defaultdict(lambda: {"lang": "", "counts": defaultdict(int)})
        for f in sorted_f:
            file_data[f.filepath]["lang"] = f.language
            file_data[f.filepath]["counts"][f.severity] += 1

        for ri, (fpath, fd) in enumerate(
            sorted(file_data.items(),
                   key=lambda x: -sum(x[1]["counts"].values())), 2
        ):
            ftotal = sum(fd["counts"].values())
            bg = _ALT_BG if ri % 2 == 0 else "FFFFFFFF"
            plain_fill = PatternFill("solid", fgColor=bg)
            for ci, val in [(1, _clean(fpath)), (2, _clean(fd["lang"]))]:
                c = ws3.cell(row=ri, column=ci, value=val)
                c.fill = plain_fill
                c.font = Font(size=9)
                c.alignment = Alignment(vertical="center",
                                        wrap_text=(ci == 1))
            for ci, sev in enumerate(SEV_COLS, 3):
                cnt = fd["counts"].get(sev, 0)
                c = ws3.cell(row=ri, column=ci, value=cnt if cnt else None)
                if cnt:
                    c.fill = sev_fill(sev)
                    c.font = sev_font(sev, bold=True)
                else:
                    c.fill = plain_fill
                    c.font = Font(color="FFBBBBBB", size=9)
                c.alignment = Alignment(horizontal="center", vertical="center")
            tc = ws3.cell(row=ri, column=8, value=ftotal)
            tc.fill = plain_fill
            tc.font = Font(bold=True, size=9)
            tc.alignment = Alignment(horizontal="center", vertical="center")
            ws3.row_dimensions[ri].height = 17

        # ── Save ─────────────────────────────────────────────────────────────
        try:
            wb.save(output)
            ok(f"Excel report saved: {output}")
        except Exception as e:
            err(f"Excel export failed: {e}")

    def to_docx(self, findings: list, meta: dict, output: str):
        """Export a Word (.docx) report — cover + exec summary + findings."""
        if not HAS_DOCX:
            err("python-docx not installed. Run: pip install python-docx")
            return
        if not HAS_MATPLOTLIB:
            err("matplotlib not installed. Run: pip install matplotlib")
            return

        import io, re as _re
        import matplotlib; matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        import matplotlib.patches as mpatches
        import numpy as np
        from docx import Document
        from docx.shared import Inches, Pt, Cm, RGBColor
        from docx.enum.text import WD_ALIGN_PARAGRAPH
        from docx.enum.table import WD_TABLE_ALIGNMENT
        from docx.oxml.ns import qn
        from docx.oxml import OxmlElement

        # ── helpers ───────────────────────────────────────────────────────────
        _BAD = _re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]')
        def _c(v): return _BAD.sub('', v) if isinstance(v, str) else str(v or '')

        def _bg(cell, hex6):
            shd = OxmlElement('w:shd')
            shd.set(qn('w:val'), 'clear'); shd.set(qn('w:color'), 'auto')
            shd.set(qn('w:fill'), hex6.lstrip('#'))
            cell._tc.get_or_add_tcPr().append(shd)

        def _pad(cell, t=80, r=120, b=80, l=120):
            tcMar = OxmlElement('w:tcMar')
            for side, v in (('top',t),('right',r),('bottom',b),('left',l)):
                el = OxmlElement(f'w:{side}')
                el.set(qn('w:w'), str(v)); el.set(qn('w:type'), 'dxa')
                tcMar.append(el)
            cell._tc.get_or_add_tcPr().append(tcMar)

        def _border(cell, color='E0E0E0', sz='4'):
            tcB = OxmlElement('w:tcBorders')
            for s in ('top','left','bottom','right'):
                el = OxmlElement(f'w:{s}')
                el.set(qn('w:val'),'single'); el.set(qn('w:sz'),sz)
                el.set(qn('w:space'),'0'); el.set(qn('w:color'), color.lstrip('#'))
                tcB.append(el)
            cell._tc.get_or_add_tcPr().append(tcB)

        def _col_width(table, ci, cm):
            twips = int(cm * 567)          # 1 cm = 567 twips
            for row in table.rows:
                tc = row.cells[ci]._tc
                tcW = OxmlElement('w:tcW')
                tcW.set(qn('w:w'), str(twips)); tcW.set(qn('w:type'), 'dxa')
                tc.get_or_add_tcPr().append(tcW)

        def _run(para, text, pt=10, bold=False, color=None, mono=False, italic=False):
            r = para.add_run(text)
            r.font.size = Pt(pt); r.font.bold = bold; r.font.italic = italic
            if color: r.font.color.rgb = color
            if mono:  r.font.name = 'Courier New'
            return r

        def _para(doc, space_before=0, space_after=0, indent=0):
            p = doc.add_paragraph()
            pf = p.paragraph_format
            pf.space_before = Pt(space_before)
            pf.space_after  = Pt(space_after)
            if indent: pf.left_indent = Cm(indent)
            return p

        def _section_title(doc, text, color_rgb, border_hex='5B21B6'):
            """Underlined section heading — no Word heading style."""
            p = doc.add_paragraph()
            p.paragraph_format.space_before = Pt(14)
            p.paragraph_format.space_after  = Pt(6)
            r = p.add_run(text)
            r.font.size = Pt(13); r.font.bold = True
            r.font.color.rgb = color_rgb
            # bottom border via pPr/pBdr
            pPr  = p._p.get_or_add_pPr()
            pBdr = OxmlElement('w:pBdr')
            bot  = OxmlElement('w:bottom')
            bot.set(qn('w:val'),'single'); bot.set(qn('w:sz'),'6')
            bot.set(qn('w:space'),'4')
            bot.set(qn('w:color'), border_hex.lstrip('#'))
            pBdr.append(bot); pPr.append(pBdr)
            return p

        # ── colours ───────────────────────────────────────────────────────────
        SEV_HEX = {'CRITICAL':'B91C1C','HIGH':'C2710C','MEDIUM':'A16207',
                   'LOW':'1D4ED8','INFO':'4B5563'}
        SEV_LIGHT = {'CRITICAL':'FEF2F2','HIGH':'FFF7ED','MEDIUM':'FEFCE8',
                     'LOW':'EFF6FF','INFO':'F9FAFB'}
        SEV_RGB = {
            'CRITICAL':RGBColor(0xB9,0x1C,0x1C), 'HIGH':RGBColor(0xC2,0x71,0x0C),
            'MEDIUM':RGBColor(0xA1,0x62,0x07),   'LOW':RGBColor(0x1D,0x4E,0xD8),
            'INFO':RGBColor(0x4B,0x55,0x63),
        }
        PUR   = RGBColor(0x5B,0x21,0xB6)
        DARK  = RGBColor(0x1C,0x1C,0x2E)
        WHITE = RGBColor(0xFF,0xFF,0xFF)
        GREY  = RGBColor(0x6B,0x72,0x80)

        # ── data ─────────────────────────────────────────────────────────────
        sev_order = {'CRITICAL':0,'HIGH':1,'MEDIUM':2,'LOW':3,'INFO':4}
        sf = sorted(findings, key=lambda f:(sev_order.get(f.severity,9), f.filepath, f.line))
        cnt = defaultdict(int)
        for f in sf: cnt[f.severity] += 1
        total = len(sf) or 1
        cat_cnt = defaultdict(int)
        for f in sf: cat_cnt[f.category] += 1

        # ── charts ────────────────────────────────────────────────────────────
        def _donut():
            sevs  = [s for s in ['CRITICAL','HIGH','MEDIUM','LOW','INFO'] if cnt.get(s,0)>0]
            vals  = [cnt[s] for s in sevs]
            cols  = ['#'+SEV_HEX[s] for s in sevs]
            fig, ax = plt.subplots(figsize=(3.8,3.4), facecolor='white')
            ax.pie(vals, colors=cols, startangle=90,
                   wedgeprops=dict(width=0.46, edgecolor='white', linewidth=2.5))
            ax.text(0, 0.1, str(len(sf)), ha='center', va='center',
                    fontsize=19, fontweight='bold', color='#1C1C2E', fontfamily='DejaVu Sans')
            ax.text(0,-0.18,'findings', ha='center', va='center',
                    fontsize=8, color='#6B7280')
            patches = [mpatches.Patch(color=c, label=f'{s}  {v}')
                       for s,v,c in zip(sevs,vals,cols)]
            ax.legend(handles=patches, loc='lower center',
                      bbox_to_anchor=(0.5,-0.16), ncol=2, frameon=False, fontsize=7.5)
            ax.set_title('Severity', fontsize=9, fontweight='bold',
                         color='#1C1C2E', pad=6)
            fig.subplots_adjust(bottom=0.2, top=0.92)
            buf = io.BytesIO()
            fig.savefig(buf, format='png', dpi=160, bbox_inches='tight', facecolor='white')
            plt.close(fig); buf.seek(0); return buf

        def _hbar_cat():
            items = sorted(cat_cnt.items(), key=lambda x:-x[1])[:7]
            if not items: return io.BytesIO()
            labels = [x[0].replace('_',' ').title() for x in items]
            vals   = [x[1] for x in items]
            purples = ['#5B21B6','#6D28D9','#7C3AED','#8B5CF6','#A78BFA','#C4B5FD','#DDD6FE']
            fig, ax = plt.subplots(figsize=(4.2,3.0), facecolor='white')
            bars = ax.barh(labels[::-1], vals[::-1], color=purples[:len(vals)],
                           edgecolor='white', linewidth=0.4, height=0.52)
            maxv = max(vals) if vals else 1
            for bar, v in zip(bars, vals[::-1]):
                ax.text(bar.get_width()+maxv*0.03, bar.get_y()+bar.get_height()/2,
                        str(v), va='center', fontsize=8, fontweight='bold', color='#374151')
            ax.set_xlim(0, maxv*1.3)
            ax.set_title('Categories', fontsize=9, fontweight='bold', color='#1C1C2E', pad=6)
            ax.spines['top'].set_visible(False); ax.spines['right'].set_visible(False)
            ax.tick_params(axis='both', labelsize=7.5, colors='#6B7280')
            ax.set_xlabel('', fontsize=0)
            fig.tight_layout(pad=1.0)
            buf = io.BytesIO()
            fig.savefig(buf, format='png', dpi=160, bbox_inches='tight', facecolor='white')
            plt.close(fig); buf.seek(0); return buf

        def _hbar_files():
            fd = defaultdict(lambda: defaultdict(int))
            for f in sf: fd[f.filepath][f.severity] += 1
            top = sorted(fd.items(), key=lambda x:-sum(x[1].values()))[:9]
            if not top: return io.BytesIO()
            labels = [t[0].split('/')[-1][:30] for t in top]
            sevs   = ['CRITICAL','HIGH','MEDIUM','LOW','INFO']
            cols   = ['#B91C1C','#C2710C','#A16207','#1D4ED8','#9CA3AF']
            fig, ax = plt.subplots(figsize=(6.5,3.0), facecolor='white')
            bot = np.zeros(len(top))
            for sv, col in zip(sevs, cols):
                v = np.array([t[1].get(sv,0) for t in top], float)
                if v.sum()==0: continue
                ax.barh(labels[::-1], v[::-1], left=bot[::-1], color=col,
                        edgecolor='white', linewidth=0.4, height=0.52, label=sv)
                bot += v
            ax.set_title('Findings per File', fontsize=9, fontweight='bold', color='#1C1C2E', pad=6)
            ax.legend(loc='lower right', fontsize=7, framealpha=0.9, edgecolor='#E5E7EB')
            ax.spines['top'].set_visible(False); ax.spines['right'].set_visible(False)
            ax.tick_params(axis='both', labelsize=7.5, colors='#6B7280')
            fig.tight_layout(pad=1.0)
            buf = io.BytesIO()
            fig.savefig(buf, format='png', dpi=160, bbox_inches='tight', facecolor='white')
            plt.close(fig); buf.seek(0); return buf

        # ═══════════════════════════════════════════════════════════════════════
        # DOCUMENT
        # ═══════════════════════════════════════════════════════════════════════
        doc = Document()
        for sec in doc.sections:
            sec.page_width=Cm(21); sec.page_height=Cm(29.7)
            sec.top_margin=Cm(2.2); sec.bottom_margin=Cm(2.2)
            sec.left_margin=Cm(2.5); sec.right_margin=Cm(2.5)
        ns = doc.styles['Normal']
        ns.font.name='Calibri'; ns.font.size=Pt(10)
        ns.paragraph_format.space_before=Pt(0); ns.paragraph_format.space_after=Pt(0)

        # ════════════════════════════════════════════════════════════════════
        # PAGE 1 — COVER
        # ════════════════════════════════════════════════════════════════════

        # Dark banner — 1×1 table
        bt = doc.add_table(1,1); bt.alignment = WD_TABLE_ALIGNMENT.CENTER
        bc = bt.cell(0,0)
        _bg(bc, '1C1C2E'); _pad(bc, 320,200,280,200)
        for txt, pt, bold, col in [
            ('SCscan',       34, True,  RGBColor(0x7C,0x3A,0xED)),
            ('Security Assessment Report', 15, False, WHITE),
            ('SiberCat Static Analysis  ·  v1.0.0', 8.5, False, RGBColor(0xA0,0xA0,0xC0)),
        ]:
            p = bc.add_paragraph() if bc.paragraphs else bc.paragraphs[0]
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.space_before=Pt(0); p.paragraph_format.space_after=Pt(3)
            _run(p, txt, pt, bold, col)

        # gap
        _para(doc, space_after=6)

        # ── Scan info — 2-col key/value table ────────────────────────────────
        info_rows = [
            ('Target',        _c(str(meta.get('target','')))[:70]),
            ('Date',          _c(str(meta.get('date','')))),
            ('Engine',        _c(str(meta.get('engine',''))).upper()),
            ('Files scanned', str(meta.get('files_scanned',''))),
            ('Rules loaded',  str(meta.get('rules_loaded',''))),
            ('Scan time',     f"{meta.get('scan_time','')}s"),
        ]
        it = doc.add_table(len(info_rows),2)
        it.alignment = WD_TABLE_ALIGNMENT.LEFT
        _col_width(it, 0, 3.8); _col_width(it, 1, 12.4)
        for ri,(k,v) in enumerate(info_rows):
            kc = it.cell(ri,0); vc = it.cell(ri,1)
            _bg(kc, 'F3F0FF'); _bg(vc, 'FAFAFA' if ri%2==0 else 'FFFFFF')
            _pad(kc,60,100,60,100); _pad(vc,60,100,60,100)
            _border(kc,'E5E7EB'); _border(vc,'E5E7EB')
            kp=kc.paragraphs[0]; kp.paragraph_format.space_before=Pt(0); kp.paragraph_format.space_after=Pt(0)
            _run(kp,k,8.5,True,PUR)
            vp=vc.paragraphs[0]; vp.paragraph_format.space_before=Pt(0); vp.paragraph_format.space_after=Pt(0)
            _run(vp,v,9,False,DARK)

        _para(doc, space_after=8)

        # ── Risk cards: 4-column, 2 rows (number + label) ─────────────────────
        # Use 1 row, stack number+label inside same cell via two paragraphs
        ct = doc.add_table(1,4); ct.alignment = WD_TABLE_ALIGNMENT.CENTER
        _col_width(ct,0,4.0); _col_width(ct,1,4.0)
        _col_width(ct,2,4.0); _col_width(ct,3,4.0)
        for ci, sev in enumerate(['CRITICAL','HIGH','MEDIUM','LOW']):
            cell = ct.cell(0,ci)
            _bg(cell, SEV_HEX[sev]); _pad(cell,140,80,120,80)
            _border(cell, 'FFFFFF', '8')
            np_ = cell.paragraphs[0]
            np_.alignment = WD_ALIGN_PARAGRAPH.CENTER
            np_.paragraph_format.space_before=Pt(0); np_.paragraph_format.space_after=Pt(4)
            _run(np_, str(cnt.get(sev,0)), 28, True, WHITE)
            lp = cell.add_paragraph()
            lp.alignment = WD_ALIGN_PARAGRAPH.CENTER
            lp.paragraph_format.space_before=Pt(0); lp.paragraph_format.space_after=Pt(0)
            _run(lp, sev, 8, True, WHITE)

        doc.add_page_break()

        # ════════════════════════════════════════════════════════════════════
        # PAGE 2 — EXECUTIVE SUMMARY
        # ════════════════════════════════════════════════════════════════════
        _section_title(doc, 'Executive Summary', PUR)

        # Narrative
        crit=cnt.get('CRITICAL',0); high=cnt.get('HIGH',0)
        narr = (f"Static analysis of {meta.get('target','target')} completed in "
                f"{meta.get('scan_time','')}s identified {len(sf)} finding(s) across "
                f"{meta.get('files_scanned',0)} file(s) using {meta.get('rules_loaded',0)} rules.")
        if crit: narr += f" {crit} CRITICAL finding(s) require immediate action."
        if high:  narr += f" {high} HIGH severity finding(s) need remediation within 7 days."
        np3 = _para(doc, space_before=2, space_after=12)
        _run(np3, narr, 10, False, DARK)

        # Charts row: donut + category bar side by side
        d_buf = _donut(); c_buf = _hbar_cat()
        chart_t = doc.add_table(1,2); chart_t.alignment = WD_TABLE_ALIGNMENT.CENTER
        _col_width(chart_t, 0, 8.2); _col_width(chart_t, 1, 8.2)
        for cell, buf, w in [(chart_t.cell(0,0), d_buf, Inches(3.0)),
                              (chart_t.cell(0,1), c_buf, Inches(3.3))]:
            _pad(cell,0,40,0,40)
            p = cell.paragraphs[0]
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.space_before=Pt(0); p.paragraph_format.space_after=Pt(0)
            if buf.getbuffer().nbytes > 0:
                p.add_run().add_picture(buf, width=w)

        _para(doc, space_after=8)

        # File bar — full width
        f_buf = _hbar_files()
        if f_buf.getbuffer().nbytes > 0:
            fp = _para(doc, space_after=10)
            fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
            fp.add_run().add_picture(f_buf, width=Inches(6.3))

        # ── Risk table ────────────────────────────────────────────────────────
        _section_title(doc, 'Risk Summary', PUR)
        SLA = {'CRITICAL':'Immediate action','HIGH':'Within 7 days',
               'MEDIUM':'Within 30 days','LOW':'Best practice','INFO':'Informational'}

        rt = doc.add_table(6,4); rt.alignment = WD_TABLE_ALIGNMENT.LEFT
        _col_width(rt,0,3.5); _col_width(rt,1,2.0); _col_width(rt,2,2.5); _col_width(rt,3,8.5)

        # header
        for ci,(h,al) in enumerate([('Severity',WD_ALIGN_PARAGRAPH.LEFT),('Count',WD_ALIGN_PARAGRAPH.CENTER),
                                     ('%',WD_ALIGN_PARAGRAPH.CENTER),('SLA',WD_ALIGN_PARAGRAPH.LEFT)]):
            cell=rt.cell(0,ci); _bg(cell,'1C1C2E'); _pad(cell,70,110,70,110); _border(cell,'FFFFFF','4')
            p=cell.paragraphs[0]; p.alignment=al
            p.paragraph_format.space_before=Pt(0); p.paragraph_format.space_after=Pt(0)
            _run(p,h,8.5,True,WHITE)

        for ri,sev in enumerate(['CRITICAL','HIGH','MEDIUM','LOW','INFO'],1):
            c=cnt.get(sev,0); pct=f"{c/total*100:.1f}%"
            bg = SEV_HEX[sev] if c>0 else 'F9FAFB'
            tc = WHITE if c>0 else GREY
            for ci,(val,al) in enumerate([
                (sev, WD_ALIGN_PARAGRAPH.LEFT),(str(c),WD_ALIGN_PARAGRAPH.CENTER),
                (pct, WD_ALIGN_PARAGRAPH.CENTER),(SLA[sev],WD_ALIGN_PARAGRAPH.LEFT)
            ]):
                cell=rt.cell(ri,ci); _bg(cell,bg); _pad(cell,70,110,70,110)
                _border(cell,'FFFFFF' if c>0 else 'E5E7EB','4')
                p=cell.paragraphs[0]; p.alignment=al
                p.paragraph_format.space_before=Pt(0); p.paragraph_format.space_after=Pt(0)
                _run(p,val,8.5,ci==0,tc)

        doc.add_page_break()

        # ════════════════════════════════════════════════════════════════════
        # PAGE 3+ — FINDINGS
        # ════════════════════════════════════════════════════════════════════
        _section_title(doc, f'Detailed Findings  ({len(sf)} total)', PUR)

        if not sf:
            _run(_para(doc,space_after=6), 'No findings.', 10, False, GREY)
        else:
            for idx, f in enumerate(sf, 1):
                h6  = SEV_HEX.get(f.severity, '4B5563')
                sev_rgb = SEV_RGB.get(f.severity, GREY)
                lt  = SEV_LIGHT.get(f.severity, 'F9FAFB')

                # [1] Title bar — coloured 1-row 2-col table
                tt = doc.add_table(1,2); tt.alignment = WD_TABLE_ALIGNMENT.LEFT
                _col_width(tt,0,13.0); _col_width(tt,1,3.5)

                lc=tt.cell(0,0); _bg(lc,h6); _pad(lc,90,120,90,120); _border(lc,'FFFFFF','0')
                lp=lc.paragraphs[0]; lp.paragraph_format.space_before=Pt(0); lp.paragraph_format.space_after=Pt(0)
                _run(lp,f'#{idx}  ',9,True,WHITE)
                _run(lp,_c(f.rule_name),9.5,True,WHITE)

                rc=tt.cell(0,1); _bg(rc,h6); _pad(rc,90,120,90,120); _border(rc,'FFFFFF','0')
                rp=rc.paragraphs[0]; rp.alignment=WD_ALIGN_PARAGRAPH.RIGHT
                rp.paragraph_format.space_before=Pt(0); rp.paragraph_format.space_after=Pt(0)
                _run(rp,f.severity,8.5,True,WHITE)

                # [2] Metadata — clean 2-col key/value, no merging
                rows = [
                    ('Rule ID',     _c(f.rule_id)),
                    ('File',        _c(f.filepath)),
                    ('Line',        str(f.line)),
                    ('Category',    _c(f.category).replace('_',' ').title()),
                    ('Confidence',  _c(f.confidence)),
                    ('OWASP',       _c(f.owasp) or '—'),
                ]
                if f.cvss_score:
                    rows.append(('CVSS Score', f'{f.cvss_score:.1f}'))

                mt = doc.add_table(len(rows),2); mt.alignment = WD_TABLE_ALIGNMENT.LEFT
                _col_width(mt,0,3.5); _col_width(mt,1,13.0)
                for ri2,(k,v) in enumerate(rows):
                    kc=mt.cell(ri2,0); vc=mt.cell(ri2,1)
                    _bg(kc,'F3F0FF'); _bg(vc, 'FFFFFF' if ri2%2==0 else 'FAFAFA')
                    _pad(kc,55,100,55,100); _pad(vc,55,100,55,100)
                    _border(kc,'E5E7EB','4'); _border(vc,'E5E7EB','4')
                    kp=kc.paragraphs[0]; kp.paragraph_format.space_before=Pt(0); kp.paragraph_format.space_after=Pt(0)
                    _run(kp,k,8.5,True,PUR)
                    vp=vc.paragraphs[0]; vp.paragraph_format.space_before=Pt(0); vp.paragraph_format.space_after=Pt(0)
                    _run(vp,v,8.5,False,DARK)

                # [3] Vulnerable code line
                if f.match_line.strip():
                    ct2 = doc.add_table(1,1); ct2.alignment=WD_TABLE_ALIGNMENT.LEFT
                    cc=ct2.cell(0,0); _bg(cc,'1E1E2E'); _pad(cc,90,120,90,120); _border(cc,'383858','4')
                    cp2=cc.paragraphs[0]; cp2.paragraph_format.space_before=Pt(0); cp2.paragraph_format.space_after=Pt(0)
                    _run(cp2, _c(f.match_line.strip()), 8.5, False,
                         RGBColor(0xA0,0xD0,0xFF), mono=True)

                # [4] Description
                dp = _para(doc, space_before=6, space_after=2, indent=0)
                _run(dp, 'Description  ', 8.5, True, PUR)
                _run(dp, _c(f.description.strip()), 9, False, DARK)

                # [5] Remediation
                rp2 = _para(doc, space_before=2, space_after=14, indent=0)
                _run(rp2, 'Remediation  ', 8.5, True, RGBColor(0x05,0x6A,0x35))
                _run(rp2, _c(f.remediation.strip()), 9, False, RGBColor(0x14,0x53,0x2D))

                # page break every 2 findings
                if idx % 2 == 0 and idx < len(sf):
                    doc.add_page_break()

        try:
            doc.save(output)
            ok(f"Word report saved: {output}")
        except Exception as e:
            err(f"DOCX export failed: {e}")

# ─────────────────────────────────────────────
# Startup banner
# ─────────────────────────────────────────────
SCSCAN_ASCII = r"""
   ___   ___
  / __| / __| ___  __ _  _ _
  \__ \| (__ (_-< / _` || ' \
  |___/ \___| __/ \__,_||_||_|
"""

def print_banner(target=None, mode=None):
    w = 62
    border = _c(C.CYAN + C.BOLD, "=" * w)
    print()
    print(border)
    for line in SCSCAN_ASCII.splitlines():
        print(_c(C.MAGENTA + C.BOLD, line))
    print(_c(C.DIM, "  SiberCat Static Analysis  |  by Kcnewbie  |  v.1.0.0"))
    print(border)
    if target:
        print()
        print(f"  {_c(C.BOLD,'Target :')} {_c(C.WHITE + C.BOLD, target)}")
        print(f"  {_c(C.BOLD,'Mode   :')} {_c(C.CYAN, mode)}")
        print(f"  {_c(C.BOLD,'Time   :')} {_c(C.DIM, datetime.now().strftime('%Y-%m-%d %H:%M:%S'))}")
    print()

# ─────────────────────────────────────────────
# Dependency check
# ─────────────────────────────────────────────
def check_deps(mode: str, ai_provider: str = None):
    missing = []
    if not HAS_YAML:
        missing.append("pyyaml")
    if not HAS_JINJA:
        missing.append("jinja2")
    if mode in ("ai", "both") and ai_provider == "claude":
        try:
            import anthropic  # noqa
        except ImportError:
            missing.append("anthropic")
    if mode in ("ai", "both") and ai_provider == "gemini":
        try:
            import google.generativeai  # noqa
        except ImportError:
            missing.append("google-generativeai")
    if missing:
        err("Missing required packages:")
        for pkg in missing:
            print(f"    pip3 install {pkg}")
        sys.exit(1)

# ─────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────
def parse_args():
    p = argparse.ArgumentParser(
        prog="scscan",
        description=(
            "SCscan v.1 -- SiberCat Static Analysis\n"
            "Author: Kcnewbie\n\n"
            "SAST tool with Pattern engine (YAML/YARA rules) and/or AI engine."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument("target",
        help="Local path, GitHub URL, or ZIP/TAR archive")

    # Engine
    g = p.add_argument_group("Engine")
    g.add_argument("--mode", choices=["pattern","ai","both"],
        default="pattern",
        help="Analysis engine: pattern, ai, or both (default: pattern)")

    # Rules
    g2 = p.add_argument_group("Rules (Pattern mode)")
    mx = g2.add_mutually_exclusive_group()
    mx.add_argument("--rules", metavar="FILE.yaml",
        help="Single YAML rule file")
    mx.add_argument("--rules-dir", metavar="DIR",
        help="Directory of YAML rule files (recursive)")

    # AI
    g3 = p.add_argument_group("AI (AI/Both mode)")
    g3.add_argument("--ai-provider", choices=["claude","gemini"],
        default=None,
        help="AI provider: claude or gemini (prompted if omitted)")
    g3.add_argument("--ai-key", metavar="KEY",
        help="API key for the selected AI provider (prompted if omitted)")
    g3.add_argument("--ai-model", metavar="MODEL",
        help="Model override (default: claude-haiku-4-5 / gemini-1.5-flash)")

    # Filters
    g4 = p.add_argument_group("Filters")
    g4.add_argument("--lang", metavar="php,python,js",
        help="Comma-separated languages to scan (default: all)")
    g4.add_argument("--severity",
        metavar="CRITICAL,HIGH",
        help="Minimum severity to include in report")

    # Extra
    g5 = p.add_argument_group("Options")
    g5.add_argument("--audit-deps", action="store_true",
        help="Enable dependency vulnerability audit")
    g5.add_argument("--output", metavar="FILE",
        help="Output HTML file (default: scscan_<date>.html)")
    g5.add_argument("--xlsx", action="store_true",
        help="Also export an Excel (.xlsx) report (requires openpyxl)")
    g5.add_argument("--docx", action="store_true",
        help="Also export a Word (.docx) report with Executive Summary (requires python-docx, matplotlib)")
    g5.add_argument("--clear-cache", action="store_true",
        help="Clear AI response cache before scanning")
    g5.add_argument("--max-filesize", metavar="BYTES", type=int,
        default=MAX_FILE_SIZE,
        help=f"Max file size to scan in bytes (default: {MAX_FILE_SIZE}). "
             "Use 0 for unlimited.")
    g5.add_argument("--app-type", choices=["web", "mobile", "api"],
        default=None,
        help="Application type for OWASP classification: web, mobile, or api "
             "(default: auto-detect from codebase)")

    return p.parse_args()

# ─────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────
def _prompt_ai_setup(args):
    """Interactively ask for AI provider and API key when not supplied via CLI.
    Skips all prompts when both --ai-provider and --ai-key are already set."""
    # Fully specified via CLI — nothing to ask
    if args.ai_provider and args.ai_key:
        return

    PROVIDERS = {
        "1": "claude",
        "2": "gemini",
    }
    PROVIDER_INFO = {
        "claude": {
            "label":   "Claude (Anthropic)",
            "models":  "claude-haiku-4-5 (default), claude-sonnet-4-6, claude-opus-4-6",
            "key_hint":"Anthropic API key — starts with  sk-ant-...",
            "key_url": "https://console.anthropic.com/account/keys",
        },
        "gemini": {
            "label":   "Gemini (Google)",
            "models":  "gemini-1.5-flash (default), gemini-1.5-pro, gemini-2.0-flash",
            "key_hint":"Google AI Studio key — starts with  AIza...",
            "key_url": "https://aistudio.google.com/app/apikey",
        },
    }

    # ── Choose provider ──────────────────────────────────────────────
    if not args.ai_provider:
        print()
        print(_c(C.BOLD + C.CYAN, "  Select AI Provider"))
        print(_c(C.DIM,           "  " + "─" * 38))
        for num, prov in PROVIDERS.items():
            info = PROVIDER_INFO[prov]
            print(f"  {_c(C.BOLD, f'[{num}]')} {_c(C.WHITE, info['label'])}")
            print(f"       Models : {_c(C.DIM, info['models'])}")
        print()
        while True:
            try:
                choice = input(_c(C.BOLD, "  Choice [1/2]: ")).strip()
            except (EOFError, KeyboardInterrupt):
                print()
                sys.exit(0)
            if choice in PROVIDERS:
                args.ai_provider = PROVIDERS[choice]
                break
            warn(f"Invalid choice '{choice}'. Enter 1 or 2.")

    # ── Show provider confirmation ────────────────────────────────────
    info = PROVIDER_INFO[args.ai_provider]
    print()
    print(f"  {_c(C.DIM, 'Provider :')} {_c(C.BOLD + C.MAGENTA, info['label'])}")
    print(f"  {_c(C.DIM, 'Models   :')} {_c(C.DIM, info['models'])}")

    # ── Ask for API key ───────────────────────────────────────────────
    if not args.ai_key:
        print()
        print(_c(C.DIM, f"  {info['key_hint']}"))
        print(_c(C.DIM, f"  Get key : {info['key_url']}"))
        print()
        while True:
            try:
                import getpass
                key = getpass.getpass(_c(C.BOLD, f"  {args.ai_provider.capitalize()} API key: ")).strip()
            except (EOFError, KeyboardInterrupt):
                print()
                sys.exit(0)
            if key:
                args.ai_key = key
                break
            warn("API key cannot be empty.")

    # ── Ask for model (optional) ──────────────────────────────────────
    if not args.ai_model:
        default_model = "claude-haiku-4-5" if args.ai_provider == "claude" else "gemini-1.5-flash"
        print()
        try:
            model_in = input(
                _c(C.DIM, f"  Model override (leave blank for '{default_model}'): ")
            ).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            sys.exit(0)
        if model_in:
            args.ai_model = model_in

    print()


def main():
    args = parse_args()

    # Interactive AI setup when mode requires it but args not fully supplied
    if args.mode in ("ai", "both"):
        _prompt_ai_setup(args)

    check_deps(args.mode, args.ai_provider if args.mode != "pattern" else None)

    if args.clear_cache and CACHE_FILE.exists():
        CACHE_FILE.unlink()
        ok("AI cache cleared.")

    print_banner(args.target, args.mode)

    t_start = time.time()
    handler = InputHandler()
    root    = handler.resolve(args.target)

    lang_filter = [l.strip() for l in args.lang.split(",")] if args.lang else None
    sev_filter  = [s.strip().upper() for s in args.severity.split(",")] \
                  if args.severity else None

    # Collect files
    section("Collecting Files")
    max_size = args.max_filesize if args.max_filesize > 0 else float("inf")
    files = collect_files(root, lang_filter, max_size=max_size)
    ok(f"Found {len(files)} source files to scan")
    lang_counts = defaultdict(int)
    for _, l in files:
        lang_counts[l] += 1
    for lang, cnt in sorted(lang_counts.items()):
        info(f"  {lang:<15} {cnt} files")

    # ── Detect / set app type
    if args.app_type:
        app_type = args.app_type
        info(f"App type        : {app_type} (manual)")
    else:
        app_type = detect_app_type(root, files)
        info(f"App type        : {app_type} (auto-detected)")
    OWASP_LABELS = {"web": "OWASP Web 2021", "mobile": "OWASP Mobile 2024", "api": "OWASP API 2023"}
    info(f"OWASP standard  : {OWASP_LABELS[app_type]}")

    all_findings: list[Finding] = []
    rules_loaded = 0

    # ── Pattern engine
    if args.mode in ("pattern", "both"):
        section("Pattern Engine (YAML/YARA Rules)")
        loader = RuleLoader()
        if args.rules:
            rules = loader.load_file(args.rules)
        elif args.rules_dir:
            rules = loader.load_dir(args.rules_dir)
        else:
            rules = loader.load_default()
        rules_loaded = len(rules)
        ok(f"Loaded {rules_loaded} rules")

        engine  = PatternEngine(rules)
        p_findings = engine.scan_all(files, root, app_type)
        ok(f"Pattern engine: {len(p_findings)} findings")

        # ── YARA engine (runs alongside pattern engine)
        y_findings: list[Finding] = []
        if HAS_YARA:
            yara_engine = YaraEngine(RULES_DIR)
            y_findings  = yara_engine.scan_all(files, root, app_type)
            ok(f"YARA engine:    {len(y_findings)} findings")
        else:
            warn("yara-python not installed — YARA rules skipped (pip install yara-python)")

        if args.mode == "pattern":
            # Global dedup: same rule+file+line from both engines → keep one
            seen_keys: set[tuple] = set()
            merged: list = []
            for f in p_findings + y_findings:
                key = (f.rule_id, f.filepath, f.line)
                if key not in seen_keys:
                    seen_keys.add(key)
                    merged.append(f)
            all_findings = merged
    # ── AI engine
    if args.mode in ("ai", "both"):
        section(f"AI Engine ({args.ai_provider} / {args.ai_model or 'default'})")
        ai_engine  = AIEngine(args.ai_provider, args.ai_key, args.ai_model)
        a_findings = ai_engine.scan_all(files, root, sev_filter, app_type)
        ok(f"AI engine: {len(a_findings)} findings")
        if args.mode == "ai":
            all_findings = a_findings

    # ── Merge
    if args.mode == "both":
        section("Merging Results")
        all_findings = merge_findings(p_findings, a_findings)
        confirmed = sum(1 for f in all_findings if f.engine == "both")
        ok(f"Total after merge: {len(all_findings)} findings ({confirmed} confirmed by both)")

    # ── Dependency audit
    if args.audit_deps:
        section("Dependency Audit")
        dep_findings = audit_dependencies(root)
        ok(f"Dependency audit: {len(dep_findings)} findings")
        all_findings.extend(dep_findings)

    # ── Severity filter for final report
    if sev_filter:
        all_findings = [f for f in all_findings
                        if SEV_ORDER.get(f.severity, 9) <= SEV_ORDER.get(sev_filter[0], 9)]

    # ── Summary
    section("Scan Summary")
    counts = defaultdict(int)
    for f in all_findings:
        counts[f.severity] += 1

    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        cnt = counts.get(sev, 0)
        if cnt:
            color = SEV_COLOR.get(sev, "")
            print(f"  {_c(color, f'{sev:<10}')} {cnt}")

    t_elapsed = round(time.time() - t_start, 2)

    # ── Report
    section("Generating Report")
    output = args.output or f"scscan_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"

    meta = {
        "target":         args.target,
        "date":           datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "engine":         args.mode,
        "scan_time":      t_elapsed,
        "files_scanned":  len(files),
        "rules_loaded":   rules_loaded,
        "total_findings": len(all_findings),
        "ai_provider":    args.ai_provider if args.mode != "pattern" else None,
        "ai_model":       args.ai_model,
        "app_type":       app_type,
        "owasp_label":    OWASP_LABELS[app_type],
    }

    gen  = ReportGenerator()
    html = gen.generate(all_findings, meta, output)

    # ── PDF prompt
    print()
    try:
        pdf_answer = input(
            _c(C.BOLD, "  Convert report to PDF? [y/N] ")
        ).strip().lower()
    except (EOFError, KeyboardInterrupt):
        pdf_answer = "n"
        print()
    if pdf_answer in ("y", "yes"):
        pdf_out = output.replace(".html", ".pdf")
        gen.to_pdf(html, pdf_out)

    # ── Excel export
    if args.xlsx:
        xlsx_out = output.replace(".html", ".xlsx")
        gen.to_xlsx(all_findings, meta, xlsx_out)
    else:
        print()
        try:
            xlsx_answer = input(
                _c(C.BOLD, "  Export Excel report (.xlsx)? [y/N] ")
            ).strip().lower()
        except (EOFError, KeyboardInterrupt):
            xlsx_answer = "n"
            print()
        if xlsx_answer in ("y", "yes"):
            xlsx_out = output.replace(".html", ".xlsx")
            gen.to_xlsx(all_findings, meta, xlsx_out)

    # ── Word export
    if args.docx:
        docx_out = output.replace(".html", ".docx")
        gen.to_docx(all_findings, meta, docx_out)
    else:
        print()
        try:
            docx_answer = input(
                _c(C.BOLD, "  Export Word report (.docx)? [y/N] ")
            ).strip().lower()
        except (EOFError, KeyboardInterrupt):
            docx_answer = "n"
            print()
        if docx_answer in ("y", "yes"):
            docx_out = output.replace(".html", ".docx")
            gen.to_docx(all_findings, meta, docx_out)

    # ── Done
    print()
    w = 62
    print(_c(C.CYAN + C.BOLD, "=" * w))
    print(_c(C.GREEN + C.BOLD,
             f"  [+] SCscan complete in {t_elapsed}s — Happy hunting, Kcnewbie!"))
    print(_c(C.CYAN + C.BOLD, "=" * w))
    print()

    handler.cleanup()

if __name__ == "__main__":
    main()
