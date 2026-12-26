# Gumroad Product Listing Details

Copy and paste these exact fields into your Gumroad or Lemon Squeezy product setup.

## Basic Information

- **Product Name:** PromptShield Pro - Local Secret & PII Sanitiser for AI
- **Subtitle:** Prevent API keys, passwords, and sensitive identity data from leaking into LLMs.
- **Price:** $19 USD Solo, $49 Team (no time limit, later published versions included)
- **Category:** Developer Tools / Software
- **Format:** Digital Download (.zip)

## Product Description (Copy to Gumroad)

Pasting error logs, stack traces, and configuration files into ChatGPT, Claude, or Gemini risks exposing private keys, connection strings, and user PII.

Free for non-commercial use; commercial use needs a paid licence. A Pro licence covers `scan`, `redact`, `restore`, `clip`, `install-hook`, the `promptshield-scan` hook, the GitHub Action, and `promptshield.redactor` and `promptshield.detector` in Python. Solo is one person; Team is up to five people in one organisation. The download is the same for all PromptShield products, and the code is also public.

PromptShield is a local, zero-telemetry tool suite designed for developers and engineering teams. It detects sensitive credentials and masks them with consistent pseudonyms before your data leaves your computer.

### Key Capabilities

1. **Deterministic Pseudonyms**
Identical secrets receive identical tokens throughout the prompt. The LLM keeps the structure of the prompt without seeing the credentials that are detected.

2. **Two-Way Session Rehydration**
Restore masked tokens in LLM output locally. Send redacted prompts to Claude or GPT, then run `promptshield restore` to swap back real values on your machine.

3. **11 Secret Signatures & Shannon Entropy**
Detects OpenAI, Anthropic, Gemini, AWS, Stripe, Slack, and GitHub keys, database connection strings, RSA private keys, JWTs, and high-entropy generated strings.

4. **Australian & International Identity Rules**
Native validation for Australian Tax File Numbers (ATO Modulus 11), Medicare numbers, Australian mobiles, international credit cards (Luhn check), and private IP blocks.

5. **Git Pre-Commit Hook**
Stops a commit in which it detects a secret, before it reaches GitHub or GitLab. The hook does not scan binary and UTF-16 files in a diff.

6. **Clipboard Sanitiser**
Sanitise whatever is on your clipboard with one command before pasting into web browsers (Windows and macOS; on Linux, use the documented `xclip` pipe).

7. **Offline Web Sandbox**
Single-page application included for browser-based inspection with zero internet requirement.

### What You Receive

- Full Python CLI source code (zero external dependencies).
- Standalone offline web application.
- Automated pre-commit hook installer.
- Quickstart documentation and usage examples.
- Perpetual commercial licence under the PromptShield Commercial Licence 1.0.
