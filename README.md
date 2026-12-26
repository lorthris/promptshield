# PromptShield

Local cybersecurity and privacy tool suite for artificial intelligence workflows.

[![PyPI](https://img.shields.io/pypi/v/promptshield-core.svg)](https://pypi.org/project/promptshield-core/)
[![Tests](https://img.shields.io/badge/tests-passing-brightgreen)](tests/)
[![Python](https://img.shields.io/badge/python-3.8%2B-blue)](https://www.python.org/)
[![Licence](https://img.shields.io/badge/licence-PolyForm%20NC%20or%20Commercial-cyan)](https://lorthris.github.io/promptshield/#pricing)
[![Interactive Sandbox](https://img.shields.io/badge/demo-live%20sandbox-emerald)](https://lorthris.github.io/promptshield/)
[![Coupon](https://img.shields.io/badge/launch%20coupon-20%25%20off%20(LAUNCH20)-orange)](https://lorthris.github.io/promptshield/#pricing)

## Purpose

Artificial intelligence models can record data that users transmit in prompts. This suite has two tools:
1. **PromptShield Pro:** Detects credentials, passwords, database URIs, and identity numbers, and masks what it detects before data leaves your computer.
2. **PromptShield Guard:** Detects known patterns of prompt injection, persona jailbreak and system prompt extraction in incoming prompts, in about 0.2 ms for an ordinary prompt of 500 characters.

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
│   ├── guard.py         # Prompt injection, jailbreak, and leak pattern detector
│   ├── clipboard.py     # Clipboard sanitiser for Windows and macOS
│   └── cli.py           # Unified command-line interface
├── docs/                # Live interactive web application (GitHub Pages)
└── tests/               # Automated unit tests
```

---

## Quick Install

Commercial use needs a licence: see [prices](https://lorthris.github.io/promptshield/#pricing).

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

### 4. Check Prompts for Injection and Jailbreak Patterns
```bash
python -m promptshield.cli guard user_prompt.txt
python -m promptshield.cli guard user_prompt.txt --sanitise --out clean_prompt.txt
python -m promptshield.cli guard user_prompt.txt --json
python -m promptshield.cli guard system.txt user_prompt.txt
```
`--sanitise` and `--out` write one text, so they take only one path.

On the 116 test prompts of the public [deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections) data set, Guard 1.1.1 flagged 6 of the 60 attacks (10%) and none of the 56 harmless prompts (0% false alarms), but the harmless prompts of that set rarely mention instructions. On 40 harmless prompts written for this check, which use the trigger words in ordinary work, it flagged 3 (8%). This is a first filter with known English patterns: it misses most attacks in that set, which includes German prompts and many kinds of attack that Guard has no pattern for.

### 5. Sanitise System Clipboard
```bash
python -m promptshield.cli clip
```
`clip` works on Windows and macOS. Elsewhere it exits 2, because X11 drops the clipboard when the program ends. On Linux with `xclip`, use this pipe, which writes only after reading and redacting succeeded:
```bash
text=$(xclip -o -selection clipboard) && clean=$(printf '%s' "$text" | promptshield redact) && printf '%s' "$clean" | xclip -selection clipboard
```

### 6. Install Automated Git Pre-Commit Hook
Commercial use needs a licence: see [prices](https://lorthris.github.io/promptshield/#pricing).

```bash
python -m promptshield.cli install-hook
```
The hook calls the `promptshield` command, so install the package first; without it the hook blocks every commit. The hook does not scan binary and UTF-16 files in a diff.

### 7. GitHub Actions CI/CD Integration
Commercial use needs a licence: see [prices](https://lorthris.github.io/promptshield/#pricing).

```yaml
# .github/workflows/security.yml
- uses: actions/checkout@v7
- name: PromptShield Security Scanner
  uses: lorthris/promptshield@v1
```

---

## Licence and Prices

PromptShield is source-available. It is free for non-commercial use under the [PolyForm Noncommercial License 1.0.0](https://github.com/lorthris/promptshield/blob/master/LICENSE). Commercial use needs a paid licence under the [PromptShield Commercial Licence 1.0](https://github.com/lorthris/promptshield/blob/master/COMMERCIAL-LICENCE.md). A business may evaluate PromptShield free for 30 days.

Versions up to 1.0.2 were published without licence terms. If you got a copy before 1.1.0 was released, you may keep using it for any purpose, free of charge. These terms apply to 1.1.0 and later, and to older versions obtained after that release.

- **Pro** covers `scan`, `redact`, `restore`, `clip`, `install-hook`, the `promptshield-scan` hook, the GitHub Action, and `promptshield.redactor` and `promptshield.detector` in Python.
- **Guard** covers the `guard` command, the `promptshield-guard` hook and `promptshield.guard` in Python.
- **Suite** covers both. Each includes the shared code and the web page.

A Solo seat is one person. Team is up to five people in one organisation. The download is the same for all three products, and the code is also public. A paid licence has no time limit and includes every later version that we publish.

🎉 **Launch Special:** Use code **`LAUNCH20`** at checkout for **20% off** all three products.

| Package | Purpose | Price (USD, Solo / Team) | Link |
| :--- | :--- | :--- | :--- |
| **PromptShield Pro** | Outbound secret & PII sanitiser, Git hook, clipboard sanitiser | \$19 / \$49 | [Buy Pro Edition](https://lorthris.gumroad.com/l/promptshield-pro) |
| **PromptShield Guard** | Detects known patterns of prompt injection, jailbreak and prompt leaks | \$19 / \$49 | [Buy Guard Edition](https://lorthris.gumroad.com/l/promptshield-guard) |
| **Complete AI Security Suite** | One licence for both tools (Solo saves \$9) | \$29 / \$79 | [Buy Complete Suite](https://lorthris.gumroad.com/l/promptshield-suite) |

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
