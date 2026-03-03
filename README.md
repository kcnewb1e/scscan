# SCscan — SiberCat Static Analysis (SAST)

A lightweight, offline-first SAST tool that finds security vulnerabilities through two complementary engines:

| Engine | How it works | Cost |
|---|---|---|
| **Pattern** | YAML regex rules — fast, offline, deterministic | Free |
| **AI** | Contextual analysis via Claude or Gemini | API credits |
| **Both** | Runs both engines, cross-validates results | API credits |

Supports **PHP, Python, JavaScript/TypeScript, Ruby, Java, Go, C# / ASP.NET** with 200+ built-in rules covering OWASP Top 10 Web (2021), OWASP API Security Top 10 (2023), and WSTG.

Output formats: **HTML** (interactive, filterable), **PDF** (print-ready), **Excel/XLSX**, **Word/DOCX**.

---

## Requirements

- Python **3.10+**
- `git` — only if scanning remote GitHub repositories

---

## Installation

### 1. Clone

```bash
git clone https://github.com/kcnewb1e/scscan.git
cd scscan
```

### 2. Create a virtual environment

**Linux / macOS**
```bash
python3 -m venv venv
source venv/bin/activate
```

**Windows (CMD)**
```cmd
python -m venv venv
venv\Scripts\activate.bat
```

**Windows (PowerShell)**
```powershell
python -m venv venv
venv\Scripts\Activate.ps1
```

> Your prompt changes to `(venv)` when the environment is active. Run `deactivate` to exit.

### 3. Install dependencies

**Option A — Full install (all features)**
```bash
pip install -r requirements.txt
```

**Option B — Minimal (pattern engine only, no AI, no PDF/DOCX)**
```bash
pip install pyyaml jinja2
```

**Option C — Pick only what you need**

| Package | Used for |
|---|---|
| `pyyaml` | Pattern engine — rule loading (required) |
| `jinja2` | HTML report generation (required) |
| `weasyprint` | PDF export |
| `openpyxl` | Excel (.xlsx) export |
| `python-docx` | Word (.docx) export |
| `anthropic` | AI mode with Claude |
| `google-generativeai` | AI mode with Gemini |

> You need `anthropic` **or** `google-generativeai`, not both.

> WeasyPrint requires system libraries. See the [WeasyPrint installation guide](https://doc.courtbouillon.org/weasyprint/stable/first_steps.html#installation) if `pip install weasyprint` fails.

### 4. Verify

```bash
python3 scscan.py --help
```

---

## Quick Start

### Scan a local project (pattern mode)
```bash
python3 scscan.py /path/to/project
```

### Scan with AI analysis
```bash
python3 scscan.py /path/to/project --mode ai
```
SCscan will prompt for provider (Claude / Gemini) and API key.

### Run both engines
```bash
python3 scscan.py /path/to/project --mode both
```

### Scan a GitHub repository
```bash
python3 scscan.py https://github.com/user/repo
```

### Scan a ZIP or tar.gz archive
```bash
python3 scscan.py archive.zip
```

### Scan only specific languages
```bash
python3 scscan.py /path/to/project --lang php,python
```

### Export all report formats automatically
```bash
python3 scscan.py /path/to/project --xlsx --docx
```

---

## Output

After each scan, SCscan saves an **HTML report** and prompts for optional exports:

```
  [+] HTML report saved: scscan_20260302_120000.html

  Convert report to PDF?  [y/N]
  Export Excel report (.xlsx)?  [y/N]
  Export Word report (.docx)?  [y/N]
```

Use `--xlsx` / `--docx` flags to skip the prompts and always export:

```bash
python3 scscan.py /path/to/project --xlsx --docx
```

### Excel workbook sheets

| Sheet | Contents |
|---|---|
| **Findings** | One row per finding — severity, file, line, vulnerable code, description, remediation. Auto-filter on every column. |
| **Summary** | Scan metadata + counts by Severity, Language, and Category |
| **Files** | One row per affected file with CRITICAL / HIGH / MEDIUM / LOW / INFO / Total breakdown |

---

## All Options

```
usage: scscan.py TARGET [options]

positional:
  TARGET                  Local path, GitHub URL, or ZIP/TAR archive

Engine:
  --mode {pattern,ai,both}
                          Analysis engine to use (default: pattern)

Rules (Pattern mode):
  --rules FILE.yaml       Load a single YAML rule file
  --rules-dir DIR         Load all YAML rule files from a directory (recursive)

AI (AI/Both mode):
  --ai-provider {claude,gemini}
                          AI provider (prompted interactively if omitted)
  --ai-key KEY            API key (prompted interactively if omitted)
  --ai-model MODEL        Override the default model

Filters:
  --lang php,python,...   Comma-separated list of languages to scan (default: all)
  --severity CRITICAL,HIGH
                          Only report findings at or above this severity

Output:
  --output FILE           HTML report filename (default: auto-generated timestamp)
  --xlsx                  Export Excel report (.xlsx) without prompting
  --docx                  Export Word report (.docx) without prompting
  --app-type {web,mobile,api}
                          Application type context for AI analysis (default: web)

Misc:
  --audit-deps            Enable dependency vulnerability audit
  --max-filesize BYTES    Skip files larger than this size in bytes (0 = unlimited,
                          default: 500000)
  --clear-cache           Clear the AI response cache
```

---

## Supported Languages & Rule Coverage

| Language | Rules | Categories |
|---|---|---|
| PHP | 50+ | SQLi, XSS, CMDi, LFI/RFI, File Upload, XXE, SSTI, Deserialization, Eval/Backdoor, Session, Access Control, Crypto, Misconfig |
| ASP.NET / C# | 60+ | SQLi, XSS, CMDi, LDAP/XPath Injection, XXE, Path Traversal, SSRF, File Upload, Deserialization, CSRF, JWT, TLS/SSL, Cookie Security, Log Injection, Auth, Crypto, Misconfig, Security Headers, Info Disclosure |
| Python | 18 | SQLi, CMDi, SSTI (Jinja2/Mako), Pickle, SSRF, Access Control, XXE, Crypto, Secrets |
| JavaScript | 16 | DOM XSS, Eval, SQLi (Node), CMDi, SSRF, Prototype Pollution, JWT, Access Control, Crypto |
| Java | 16 | SQLi, CMDi, LDAP/XPath Injection, XXE, ObjectInputStream, XMLDecoder, Jackson, Crypto |
| Go | 7 | SQLi (fmt.Sprintf), CMDi, SSRF, SSTI (text/template), Crypto (math/rand) |
| Ruby | 8 | ActiveRecord SQLi, CMDi, eval, Marshal.load, SSRF, Crypto |
| Generic | 56 | Secrets/API keys, Weak crypto, Auth (JWT alg:none), OWASP API Security Top 10, Security headers, XXE, SSTI, Open redirect, Access control, Logging, Misconfig |

---

## Rule Format

Rules are plain YAML files. Each file contains a `rules:` list — add your own rules to any `.yaml` file inside `rules/` and they are loaded automatically.

```yaml
rules:
  - id: php-sqli-001
    name: SQL Injection via String Concatenation
    severity: CRITICAL        # CRITICAL / HIGH / MEDIUM / LOW / INFO
    confidence: HIGH          # HIGH / MEDIUM / LOW
    category: injection
    language: php             # php / python / javascript / ruby / java / go / aspx / csharp / generic
    description: >
      User-supplied input is concatenated directly into a SQL query string,
      allowing an attacker to read, modify, or delete arbitrary database data.
      [OWASP A03:2021 | WSTG-INPV-05]
    remediation: >
      Use PDO or MySQLi prepared statements with parameterized queries.
      Never concatenate user input into SQL strings.
    strings:
      s1:
        pattern: |-
          (mysql_query|mysqli_query)\s*\(
        flags: [IGNORECASE]
      s2:
        pattern: |-
          \$_(GET|POST|REQUEST|COOKIE)\s*\[
        flags: [IGNORECASE]
    condition: "s1 and s2"
```

### Fields

| Field | Required | Description |
|---|---|---|
| `id` | Yes | Unique rule identifier, e.g. `php-sqli-001` |
| `name` | Yes | Human-readable rule name |
| `severity` | Yes | `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` / `INFO` |
| `confidence` | Yes | `HIGH` / `MEDIUM` / `LOW` |
| `category` | Yes | Vulnerability category, e.g. `injection`, `xss`, `crypto` |
| `language` | Yes | Target language (or `generic` for cross-language rules) |
| `description` | Yes | What the vulnerability is and its impact |
| `remediation` | Yes | How to fix it |
| `strings` | Yes | Named regex patterns (dict of `name → {pattern, flags}`) |
| `condition` | Yes | Boolean logic over string names |

### Pattern flags

| Flag | Effect |
|---|---|
| `IGNORECASE` | Case-insensitive match |
| `MULTILINE` | `^`/`$` match line boundaries |
| `DOTALL` | `.` matches newlines |

### Condition syntax

```
"s1 and s2"           — both must match
"s1 or s2"            — either must match
"s1 and not s2"       — s1 matches, s2 does not
"(s1 or s2) and s3"   — grouping with parentheses
"any"                 — at least one string matches
"all"                 — every string matches
```

---

## Directory Structure

```
scscan/
├── scscan.py               Main scanner
├── requirements.txt        Python dependencies
├── README.md
└── rules/
    ├── generic/            Cross-language rules (secrets, headers, auth, ...)
    ├── php/                PHP-specific rules
    ├── python/             Python-specific rules
    ├── javascript/         JavaScript/TypeScript rules
    ├── java/               Java rules
    ├── go/                 Go rules
    ├── ruby/               Ruby rules
    └── aspx/               ASP.NET / C# rules
```

---

## API Keys

| Provider | Where to get |
|---|---|
| Claude (Anthropic) | [console.anthropic.com/account/keys](https://console.anthropic.com/account/keys) — key starts with `sk-ant-` |
| Gemini (Google) | [aistudio.google.com/app/apikey](https://aistudio.google.com/app/apikey) — key starts with `AIza` |

Pass the key via `--ai-key` or enter it interactively at runtime (input is hidden via `getpass`).

**Never commit API keys to version control.**

---

## Adding Custom Rules

1. Create a new `.yaml` file anywhere inside the `rules/` directory (or a subdirectory).
2. Write your rules following the format above.
3. Run SCscan — the rules are picked up automatically.

There is no registration step. If the YAML is valid and placed inside `rules/`, it will be loaded.

---

## Authors

**Kcnewbie** — tool design, rule authoring, AI integration

---

## License

MIT
