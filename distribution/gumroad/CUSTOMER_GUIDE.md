# PromptShield Customer Guide

Welcome to PromptShield Pro. This guide covers setup and daily operation.

## System Requirements

- Python 3.8 or newer (Windows, macOS, or Linux).
- Any standard modern web browser (for the offline sandbox).
- No external packages required. Standard library only.

## Step 1: Unpack and Verify

1. Extract the `PromptShield-Pro` ZIP file to your chosen directory.
2. Open a terminal or PowerShell prompt in that directory.
3. Test execution:
   ```bash
   python -m promptshield.cli --help
   ```

## Step 2: Everyday Usage

### 1. Sanitising Piped Input
Pipe terminal logs directly into PromptShield:
```bash
cat error.log | python -m promptshield.cli redact > clean_prompt.txt
```

### 2. Sanitising with Rehydration
Save a session mapping so you can unmask the AI response later:
```bash
python -m promptshield.cli redact server.log --session bug42 --out safe.txt
```
Paste `safe.txt` into your AI assistant. When the assistant replies, copy its reply to `ai_reply.txt` and run:
```bash
python -m promptshield.cli restore ai_reply.txt --session bug42 --out final_code.py
```
All pseudonyms swap back to your real credentials locally.

### 3. Protecting Git Commits
Install the pre-commit hook into any git repository:
```bash
cd /path/to/your/git/repo
python -m promptshield.cli install-hook
```
The hook calls the `promptshield` command, so install the package first; without it the hook blocks every commit.
A commit whose staged text changes hold a detected key or credential is stopped. The hook does not scan binary and UTF-16 files in a diff.

### 4. Sanitising System Clipboard
On Windows and macOS, copy any text, then run:
```bash
python -m promptshield.cli clip
```
Your clipboard now holds the sanitised version.

On Linux, `clip` does not work. With `xclip` and the package installed, use this pipe, which writes only after reading and redacting succeeded:
```bash
text=$(xclip -o -selection clipboard) && clean=$(printf '%s' "$text" | promptshield redact) && printf '%s' "$clean" | xclip -selection clipboard
```
