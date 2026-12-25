# PromptShield

Local cybersecurity and privacy tool suite for artificial intelligence workflows.

[![PyPI](https://img.shields.io/pypi/v/promptshield-core.svg)](https://pypi.org/project/promptshield-core/)
[![Tests](https://img.shields.io/badge/tests-129%20passing-brightgreen)](tests/)
[![Python](https://img.shields.io/badge/python-3.8%2B-blue)](https://www.python.org/)
[![Licence](https://img.shields.io/badge/licence-Commercial%20%2F%20Open%20Core-cyan)](https://lorthris.gumroad.com/l/promptshield-suite)
[![Interactive Sandbox](https://img.shields.io/badge/demo-live%20sandbox-emerald)](https://lorthris.github.io/promptshield/)
[![Coupon](https://img.shields.io/badge/launch%20coupon-20%25%20off%20(LAUNCH20)-orange)](https://lorthris.gumroad.com/l/promptshield-suite)

## Purpose

Artificial intelligence models can record data that users transmit in prompts. This tool suite gives full-stack protection:
1. **PromptShield Pro:** Detects and masks credentials, passwords, database URIs, and identity numbers before data leaves your computer.
2. **PromptShield Guard:** Analyses incoming user prompts in less than 0.2 milliseconds to block prompt injections, persona jailbreaks, and system prompt extraction.

All calculations run locally on your device with zero telemetry and zero network calls.

---

## Live Interactive Sandbox

Test both engines directly in your browser:

👉 **[lorthris.github.io/promptshield](https://lorthris.github.io/promptshield/)**

---

## Architecture and Core Modules

```
PromptShield/
├── promptshield/
│   ├── detector.py      # 11 secret signatures, Luhn CC, ATO TFN, Medicare, Shannon entropy
│   ├── redactor.py      # Deterministic pseudonym substitution and restore mapping
│   ├── guard.py         # Prompt injection, jailbreak, and leak defense engine
│   ├── clipboard.py     # Clipboard sanitiser for Windows and macOS
│   └── cli.py           # Unified command-line interface
├── docs/                # Live interactive web application (GitHub Pages)
└── tests/               # 129 automated unit tests
```

---

## Quick Install

Install directly from PyPI:
```bash
pip install promptshield-core
```
Git installs and the pre-commit hooks build from source and need Python 3.9 or newer; the released wheel runs on 3.8. To install the latest commit from GitHub:
```bash
pip install git+https://github.com/lorthris/promptshield.git
```
Or run directly from the cloned repository without installation:
```bash
python -m promptshield.cli --help
```

---

## Commands

### 1. Scan Files for Sensitive Credentials
```bash
python -m promptshield.cli scan path/to/file.txt
python -m promptshield.cli scan path/to/file.txt --json
python -m promptshield.cli scan README.md src/
```
`scan` and `guard` take any number of paths, and `scan` also takes folders. With several paths, `--json` prints one object keyed by file path. The exit code is 0 when clean, 1 for a finding and 2 when the command could not do its job, such as a path that is missing or cannot be read. A complete block of public material (certificate, certificate request, CRL, public key, PKCS7 or DH parameters) with a DER body in base64 is checked for known signatures only, without the entropy heuristic. A folder scan reads `.env.example` too, because a real key pasted there gets committed, and it skips a dangling link. `redact`, `restore` and `clip` also exit 2 when a session or the clipboard cannot be read or updated. `restore` exits 2 for a session that does not exist in the current folder. `--style redacted` cannot be restored, so it takes no `--session`. Run one command at a time on a session; parallel use of one session is not supported.

### 2. Mask Secrets with Deterministic Pseudonyms
```bash
python -m promptshield.cli redact dirty.log --out clean.log --session incident42
```

### 3. Restore Live Secrets in Model Output
```bash
python -m promptshield.cli restore ai_reply.txt --session incident42 --out final.txt
```

### 4. Guard LLMs Against Prompt Injections and Jailbreaks
```bash
python -m promptshield.cli guard user_prompt.txt
python -m promptshield.cli guard user_prompt.txt --sanitise --out clean_prompt.txt
python -m promptshield.cli guard user_prompt.txt --json
python -m promptshield.cli guard system.txt user_prompt.txt
```
`--sanitise` and `--out` write one text, so they take only one path.

### 5. Sanitise System Clipboard
```bash
python -m promptshield.cli clip
```
`clip` works on Windows and macOS. Elsewhere it exits 2, because X11 drops the clipboard when the program ends. On Linux with `xclip`, use this pipe, which writes only after reading and redacting succeeded:
```bash
text=$(xclip -o -selection clipboard) && clean=$(printf '%s' "$text" | promptshield redact) && printf '%s' "$clean" | xclip -selection clipboard
```

### 6. Install Automated Git Pre-Commit Hook
```bash
python -m promptshield.cli install-hook
```
The hook calls the `promptshield` command, so install the package first; without it the hook blocks every commit. The hook does not scan binary and UTF-16 files in a diff.

### 7. GitHub Actions CI/CD Integration
```yaml
# .github/workflows/security.yml
- uses: actions/checkout@v7
- name: PromptShield Security Scanner
  uses: lorthris/promptshield@v1
```

---

## Commercial Licences

Commercial developer packages are available on Gumroad with perpetual rights and free updates.

🎉 **Launch Special:** Use code **`LAUNCH20`** at checkout for **20% off** any tool or bundle.

| Package | Purpose | Price (USD) | Link |
| :--- | :--- | :--- | :--- |
| **PromptShield Pro** | Outbound secret & PII sanitiser, Git hook, clipboard sanitiser | \$19 | [Buy Pro Edition](https://lorthris.gumroad.com/l/promptshield-pro) |
| **PromptShield Guard** | Inbound prompt injection, jailbreak & leak firewall | \$19 | [Buy Guard Edition](https://lorthris.gumroad.com/l/promptshield-guard) |
| **Complete AI Security Suite** | Both full packages (Save \$9) | \$29 | [Buy Complete Suite](https://lorthris.gumroad.com/l/promptshield-suite) |

---

## Repository project map

Open `docs/project_map/index.html` from a repository checkout.
The [map directory](https://github.com/lorthris/promptshield/tree/master/docs/project_map)
contains the offline map, [compact command reference](https://github.com/lorthris/promptshield/blob/master/docs/project_map/INDEX.md)
and [complete text catalogue](https://github.com/lorthris/promptshield/blob/master/docs/project_map/CATALOGUE.md).
Run `python scripts/project_map.py q <path-or-words>` from the repository root.
Use the same launcher with `tests <path>` and `impact <path>` before a change.
Use `brief` for the command card.
The manifest records metadata for tracked and intended paths.
Use `python scripts/project_map.py workspace --write` to refresh the separate
local metadata view, including ignored and untracked paths, without reading file contents.

---

## Testing

Run the automated test suite with pytest:

```bash
python -m pytest tests/
```

Or run via unittest discovery:

```bash
python -B -m unittest discover -s tests -p "test_*.py"
```
