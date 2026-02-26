# SCscan — SiberCat Static Analysis

A lightweight SAST (Static Application Security Testing) tool with two analysis engines:

- **Pattern engine** — YAML/YARA-style regex rules, offline, zero API cost
- **AI engine** — context-aware analysis via Claude (Anthropic) or Gemini (Google)
- **Both mode** — runs both engines and cross-validates results

Supports **PHP, Python, JavaScript/TypeScript, Ruby, Java, Go** and generic rules covering OWASP Top 10 Web (2021), OWASP API Security Top 10 (2023), and WSTG.

Output formats: **HTML** (interactive), **PDF** (print-ready), **Excel/XLSX** (filterable).

---

## Requirements

- Python **3.10** or newer
- `git` (only if scanning remote GitHub repositories)
- `pip` + `venv` (standard with Python)

> WeasyPrint (PDF export) requires system libraries. See [WeasyPrint docs](https://doc.courtbouillon.org/weasyprint/stable/first_steps.html#installation) if the install fails on your OS.

---

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/kcnewb1e/scscan.git
cd scscan
```

### 2. Create and activate a virtual environment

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

> Your prompt will change to `(venv)` when the virtual environment is active.
> Run `deactivate` to leave the venv when you are done.

---

### 3. Install dependencies

#### Option A — Full install (all features)

```bash
pip install pyyaml jinja2 weasyprint openpyxl anthropic google-generativeai
```

#### Option B — Minimal install (pattern mode only, no AI, no PDF)

```bash
pip install pyyaml jinja2
```

#### Option C — Install from requirements.txt

```bash
pip install -r requirements.txt
```

#### Package reference

| Package | Required for | Install command |
|---|---|---|
| `pyyaml` | Pattern engine (rule loading) | `pip install pyyaml` |
| `jinja2` | HTML report generation | `pip install jinja2` |
| `weasyprint` | PDF export | `pip install weasyprint` |
| `openpyxl` | Excel (.xlsx) export | `pip install openpyxl` |
| `anthropic` | AI mode with Claude | `pip install anthropic` |
| `google-generativeai` | AI mode with Gemini | `pip install google-generativeai` |

> You only need `anthropic` **or** `google-generativeai`, not both.

---

### 4. Verify installation

```bash
python3 scscan.py --help
```

You should see the SCscan banner and available options.

---

## Quick Start

### Scan a local directory (pattern mode)

```bash
python3 scscan.py /path/to/your/project
```

### Scan with AI analysis (prompted setup)

```bash
python3 scscan.py /path/to/your/project --mode ai
```

SCscan will ask you to choose a provider (Claude / Gemini) and enter your API key.

### Scan with both engines

```bash
python3 scscan.py /path/to/your/project --mode both
```

### Scan a GitHub repository

```bash
python3 scscan.py https://github.com/user/repo --mode pattern
```

### Scan a ZIP or tar.gz archive

```bash
python3 scscan.py archive.zip --mode pattern
```

---

## Output

After each scan, SCscan saves an **HTML report** and prompts for optional exports:

```
  [+] HTML report saved: scscan_20260226_153605.html

  Convert report to PDF? [y/N]
  Export Excel report (.xlsx)? [y/N]
```

Use `--xlsx` flag to skip the prompt and always export Excel:

```bash
python3 scscan.py /path/to/project --mode pattern --xlsx
```

The Excel workbook contains **3 sheets**:

| Sheet | Contents |
|---|---|
| **Findings** | One row per finding — severity, file, line, vulnerable code, description, remediation. Auto-filter on every column. |
| **Summary** | Scan metadata + counts by Severity / Language / Category |
| **Files** | One row per affected file with CRITICAL/HIGH/MEDIUM/LOW/INFO/Total breakdown |

---

## Options

```
usage: scscan TARGET [options]

positional:
  TARGET                Local path, GitHub URL, or ZIP/TAR archive

Engine:
  --mode {pattern,ai,both}   Analysis engine (default: pattern)

Rules (Pattern mode):
  --rules FILE.yaml          Single YAML rule file
  --rules-dir DIR            Directory of YAML rule files (recursive)

AI (AI/Both mode):
  --ai-provider {claude,gemini}   AI provider (prompted if omitted)
  --ai-key KEY                    API key (prompted if omitted)
  --ai-model MODEL                Model override

Filters:
  --lang php,python,js       Languages to scan (default: all)
  --severity CRITICAL,HIGH   Minimum severity to include

Options:
  --output FILE              Output HTML filename
  --xlsx                     Also export Excel report
  --audit-deps               Enable dependency vulnerability audit
  --clear-cache              Clear AI response cache
```

---

## Supported Languages & Rule Coverage

| Language | Rules | Coverage |
|---|---|---|
| PHP | 34 rules | SQLi, XSS, CMDi, LFI, File Upload, XXE, SSTI (Twig/Smarty/Blade), Session, Access Control, Eval, Deserialization, Crypto, Misconfig |
| Python | 18 rules | SQLi, CMDi, SSTI (Jinja2/Mako), Pickle, SSRF, Access Control, XXE, Crypto, Secrets |
| JavaScript | 16 rules | DOM XSS, Eval, SQLi (Node), CMDi, SSRF, Prototype Pollution, JWT, Access Control, Crypto |
| Java | 16 rules | SQLi, CMDi, LDAP/XPath Injection, XXE, ObjectInputStream, XMLDecoder, Jackson, Crypto (DES/ECB/Random) |
| Go | 7 rules | SQLi (fmt.Sprintf), CMDi, SSRF, SSTI (text/template), Crypto (math/rand) |
| Ruby | 8 rules | ActiveRecord SQLi, CMDi, eval, Marshal.load, SSRF, Crypto |
| Generic | 56 rules | Secrets/API keys, Weak crypto, Auth (JWT alg:none), OWASP API Security Top 10, Security headers, XXE, SSTI, Open redirect, Access control, Logging, Misconfig |

---

## Rule Format

Rules use a YAML format inspired by YARA. Each rule file has a `rules:` list:

```yaml
rules:
  - id: php-sqli-001
    name: SQL Injection via String Concatenation
    severity: CRITICAL        # CRITICAL / HIGH / MEDIUM / LOW / INFO
    confidence: HIGH          # HIGH / MEDIUM / LOW
    category: injection
    language: php             # php / python / javascript / ruby / java / go / generic
    description: >
      Description of the vulnerability and its impact.
      [OWASP A03:2021 | WSTG-INPV-05]
    remediation: >
      How to fix the vulnerability with code examples.
    strings:
      s1:
        pattern: |-
          (mysql_query|mysqli_query)\s*\(
        flags: []
      s2:
        pattern: |-
          \$_(GET|POST|REQUEST|COOKIE)\s*\[
        flags: [IGNORECASE]
    condition: "s1 and s2"    # YARA-style: s1 and s2 / s1 or s2 / not s1 / all / any
```

**Pattern flags:** `IGNORECASE`, `MULTILINE`, `DOTALL`

**Condition operators:** `and`, `or`, `not`, `all`, `any`, parentheses

Add custom rules to any `.yaml` file in the `rules/` directory — they are loaded automatically.

---

## API Keys

| Provider | Where to get the key |
|---|---|
| Claude (Anthropic) | https://console.anthropic.com/account/keys — key starts with `sk-ant-` |
| Gemini (Google) | https://aistudio.google.com/app/apikey — key starts with `AIza` |

API keys can be passed via CLI (`--ai-key`) or entered interactively at runtime (hidden input via `getpass`). **Never commit API keys to version control.**

---

## Authors

- **Kcnewbie** — tool design, rules, AI integration

---

## License

MIT
