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
import zipfile, tarfile, tempfile, textwrap, time, argparse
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
MAX_FILE_SIZE = 200_000   # bytes — skip files larger than this

LANG_EXTENSIONS = {
    "php":        [".php", ".php5", ".phtml", ".inc", ".blade.php"],
    "python":     [".py"],
    "javascript": [".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"],
    "ruby":       [".rb", ".erb", ".rake"],
    "java":       [".java"],
    "go":         [".go"],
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
    engine:      str         # "pattern" | "ai" | "both"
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
    return None

def collect_files(root: str, lang_filter: list = None) -> list[tuple[str, str]]:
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
            if os.path.getsize(fpath) > MAX_FILE_SIZE:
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
# Pattern Engine
# ─────────────────────────────────────────────
class PatternEngine:
    def __init__(self, rules: list[Rule]):
        self.rules = rules
        self._compiled: dict[str, re.Pattern] = {}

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
                content = f.read()
            lines = content.splitlines()
        except Exception:
            return []

        findings = []
        rel_path = filepath

        for rule in self.rules:
            # Match rule language
            if rule.language not in ("generic", language):
                continue

            # Check all strings
            matched: dict[str, bool] = {}
            match_positions: dict[str, list[int]] = {}

            for rs in rule.strings:
                pat = self._compile(rs.pattern, rs.flags)
                hits = list(pat.finditer(content))
                matched[rs.name] = bool(hits)
                if hits:
                    # Get line numbers of hits
                    match_positions[rs.name] = [
                        content[:m.start()].count("\n") + 1
                        for m in hits
                    ]

            if not eval_condition(rule.condition, matched):
                continue

            # Determine best line number (first match of any string)
            all_lines = []
            for positions in match_positions.values():
                all_lines.extend(positions)
            if not all_lines:
                continue
            lineno = min(all_lines)

            # Build snippet (context ±4 lines)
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
                filepath=rel_path,
                line=lineno,
                snippet=snippet,
                match_line=match_line.strip(),
                description=rule.description,
                remediation=rule.remediation,
                engine="pattern",
            ))

        return findings

    def scan_all(self, files: list[tuple[str, str]], root: str) -> list[Finding]:
        findings = []
        for fpath, lang in files:
            rel = os.path.relpath(fpath, root)
            file_findings = self.scan_file(fpath, lang)
            for f in file_findings:
                f.filepath = rel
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
                 sev_filter: list = None) -> list[Finding]:
        findings = []
        for fpath, lang in files:
            rel = os.path.relpath(fpath, root)
            try:
                with open(fpath, encoding="utf-8", errors="replace") as f:
                    content = f.read()
            except Exception:
                continue
            file_findings = self.scan_file(rel, content, lang)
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
  .info-meta  { gap: 5px; padding-top: 8px; margin-top: 4px; border-top: 1px solid #d0d7de; }
  .meta-tag   { font-size: 8.5px; background: #f6f8fa !important; border: 1px solid #d0d7de !important; color: #57606a !important; padding: 1px 7px; border-radius: 10px; }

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
<body>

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
    {% if meta.ai_provider %}
    <div class="scan-info-item"><span class="label">AI provider: </span><span class="value">{{ meta.ai_provider }} / {{ meta.ai_model }}</span></div>
    {% endif %}
  </div>

  {% if findings %}
  <div class="section-title">Findings ({{ findings | length }})</div>

  {% for f in findings %}
  <div class="finding {{ f.severity | lower }}">

    <!-- ── Card header ── -->
    <div class="finding-header" onclick="var b=this.nextElementSibling;b.style.display=b.style.display==='none'?'block':'none'">
      <span class="badge {{ f.severity | lower }}">{{ f.severity }}</span>
      <span class="badge engine-{{ f.engine }}">{{ f.engine }}</span>
      <span class="finding-title">{{ f.rule_name }}</span>
      <span class="finding-file">{{ f.filepath }}:{{ f.line }}</span>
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
          <div class="info-val">{{ f.remediation }}</div>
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

        # Sort findings by severity
        sorted_findings = sorted(
            findings,
            key=lambda f: (SEV_ORDER.get(f.severity, 9), f.filepath, f.line)
        )

        env = Environment(autoescape=False)
        env.filters['highlight'] = highlight_snippet
        tmpl = env.from_string(HTML_TEMPLATE)
        html = tmpl.render(
            findings=sorted_findings,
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
            ("#",             4),
            ("Rule ID",       18),
            ("Vulnerability", 36),
            ("Severity",      12),
            ("Confidence",    12),
            ("Category",      20),
            ("Language",      12),
            ("File",          42),
            ("Line",           7),
            ("Vulnerable Code", 52),
            ("Description",   60),
            ("Remediation",   60),
            ("Engine",        10),
            ("AI Confirmed",  13),
            ("AI Impact",     40),
            ("AI FP Chance",  13),
        ]
        for ci, (name, w) in enumerate(COLS, 1):
            hdr_cell(ws1, 1, ci, name, w)
        ws1.row_dimensions[1].height = 28
        ws1.freeze_panes = "A2"
        ws1.auto_filter.ref = \
            f"A1:{get_column_letter(len(COLS))}1"

        wrap_top = Alignment(wrap_text=True, vertical="top")
        center_v = Alignment(vertical="center")

        for ri, f in enumerate(sorted_f, 2):
            row_data = [
                ri - 1,
                _clean(f.rule_id),
                _clean(f.rule_name),
                _clean(f.severity),
                _clean(f.confidence),
                _clean(f.category),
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
            for ci, val in enumerate(row_data, 1):
                c = ws1.cell(row=ri, column=ci, value=val)
                c.fill = fill
                if ci in (10,):          # Vulnerable Code — monospace
                    c.font = Font(name="Courier New", size=8,
                                  color=sev_font(f.severity).color)
                    c.alignment = wrap_top
                elif ci in (11, 12, 15): # Description / Remediation / AI Impact
                    c.font = Font(size=9, color="FF222222")
                    c.alignment = wrap_top
                elif ci == 3:            # Vulnerability name — slightly larger
                    c.font = Font(size=9, bold=True,
                                  color=sev_font(f.severity).color)
                    c.alignment = wrap_top
                else:
                    c.font = sev_font(f.severity)
                    c.alignment = center_v
            ws1.row_dimensions[ri].height = 55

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
    g5.add_argument("--clear-cache", action="store_true",
        help="Clear AI response cache before scanning")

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
    files = collect_files(root, lang_filter)
    ok(f"Found {len(files)} source files to scan")
    lang_counts = defaultdict(int)
    for _, l in files:
        lang_counts[l] += 1
    for lang, cnt in sorted(lang_counts.items()):
        info(f"  {lang:<15} {cnt} files")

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
        p_findings = engine.scan_all(files, root)
        ok(f"Pattern engine: {len(p_findings)} findings")
        if args.mode == "pattern":
            all_findings = p_findings

    # ── AI engine
    if args.mode in ("ai", "both"):
        section(f"AI Engine ({args.ai_provider} / {args.ai_model or 'default'})")
        ai_engine  = AIEngine(args.ai_provider, args.ai_key, args.ai_model)
        a_findings = ai_engine.scan_all(files, root, sev_filter)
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
