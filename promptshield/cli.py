"""Command-line interface for PromptShield."""

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Union

from promptshield.detector import Detector, Finding
from promptshield.guard import GuardResult, PromptGuard
from promptshield.redactor import Redactor, SessionError, read_mapping

SCAN_EXTENSIONS = frozenset(
    {
        ".py",
        ".js",
        ".ts",
        ".jsx",
        ".tsx",
        ".json",
        ".yaml",
        ".yml",
        ".md",
        ".txt",
        ".env",
        ".sh",
        ".bash",
        ".ps1",
        ".toml",
        ".ini",
        ".cfg",
        ".sql",
        ".html",
        ".tfvars",
        ".pem",
        ".key",
    }
)

# Files that hold secrets by design and have no extension in the list above.
SECRET_FILE_NAMES = frozenset(
    {
        ".env",
        ".envrc",
        ".npmrc",
        ".pypirc",
        ".netrc",
        "_netrc",
        ".git-credentials",
        "credentials",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
    }
)


def is_scanned_in_folder(name: str) -> bool:
    """Tell whether a folder scan reads a file of this name."""
    name = name.lower()
    return (
        name in SECRET_FILE_NAMES
        or name.startswith(".env.")
        or Path(name).suffix in SCAN_EXTENSIONS
    )


def report_unreadable(path: str, error: OSError) -> None:
    """Name a path that could not be read on standard error."""
    sys.stderr.write(f"Error: Cannot read {path}: {error.strerror or error}\n")


def read_input(path_arg: Optional[str]) -> Optional[str]:
    """Read a file or standard input, or name a path that cannot be read and return None."""
    if path_arg and path_arg != "-":
        target = Path(path_arg)
        try:
            if not target.exists():
                sys.stderr.write(f"Error: File not found: {path_arg}\n")
                return None
            return target.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            report_unreadable(path_arg, e)
            return None
    if sys.stdin.isatty():
        sys.stderr.write(
            "PromptShield: Reading from standard input (Ctrl+Z and Enter to complete)...\n"
        )
    return sys.stdin.read()


def get_stdin_or_file_content(path_arg: Optional[str]) -> str:
    """Read content from named file or standard input, exiting 2 if it cannot be read."""
    content = read_input(path_arg)
    if content is None:
        sys.exit(2)
    return content


def detector_for(path: Path, detector: Detector) -> Detector:
    # A certificate in a .pem file is high-entropy text, so only signatures judge it.
    return Detector(check_entropy=False) if path.suffix.lower() == ".pem" else detector


def findings_to_json(findings: List[Finding]) -> List[Dict[str, object]]:
    return [
        {
            "category": f.category,
            "rule_name": f.rule_name,
            "value_masked": f.value[:4] + "..." + f.value[-4:] if len(f.value) > 8 else "***",
            "start": f.start,
            "end": f.end,
            "confidence": f.confidence,
        }
        for f in findings
    ]


def scan_folder(
    name: str, detector: Detector, as_json: bool
) -> Tuple[int, Dict[str, List[Dict[str, object]]]]:
    """Scan a folder, returning the exit code and the JSON findings by file."""
    files_to_scan = []
    unreadable: List[Tuple[str, OSError]] = []
    skip_dirs = {
        ".git",
        "__pycache__",
        "venv",
        ".venv",
        "env",
        "node_modules",
        "dist_output",
        ".idea",
        ".vscode",
    }
    # Without onerror, os.walk drops a folder it cannot list and says nothing.
    for root, dirs, files in os.walk(
        Path(name), onerror=lambda e: unreadable.append((e.filename, e))
    ):
        dirs[:] = [d for d in dirs if d not in skip_dirs]
        for f in files:
            if is_scanned_in_folder(f):
                files_to_scan.append(Path(root) / f)

    all_results = {}
    total_findings = 0
    scanned = 0
    for p in files_to_scan:
        try:
            content = p.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            unreadable.append((str(p), e))
            continue
        scanned += 1
        findings = detector_for(p, detector).scan(content)
        if findings:
            total_findings += len(findings)
            all_results[str(p)] = findings

    for path, error in unreadable:
        report_unreadable(path, error)
    status = 2 if unreadable else 1 if total_findings else 0

    if not as_json:
        if total_findings:
            sys.stdout.write(
                f"Found {total_findings} sensitive item(s) across {len(all_results)} file(s):\n\n"
            )
            for file_path, findings in all_results.items():
                sys.stdout.write(f"--- {file_path} ({len(findings)} findings) ---\n")
                for f in findings:
                    preview = f.value[:6] + "..." + f.value[-4:] if len(f.value) > 12 else f.value
                    sys.stdout.write(
                        f"  {f.category:<12} {f.rule_name:<24} {f.confidence:<8.2f} {preview}\n"
                    )
                sys.stdout.write("\n")
        elif not unreadable:
            sys.stdout.write(
                f"Clean: Scanned {scanned} file(s) in {name}. No sensitive credentials detected.\n"
            )

    return status, {path: findings_to_json(found) for path, found in all_results.items()}


def scan_path(
    path: Optional[str], detector: Detector, as_json: bool
) -> Tuple[int, Union[list, dict, None]]:
    """Scan one folder, file or standard input, returning the exit code and JSON value."""
    if path and path != "-":
        target = Path(path)
        try:
            exists = target.exists()
            is_folder = exists and target.is_dir()
        except OSError as e:
            report_unreadable(path, e)
            return 2, None
        if not exists:
            sys.stderr.write(f"Error: Path not found: {path}\n")
            return 2, None
        if is_folder:
            return scan_folder(path, detector, as_json)
        detector = detector_for(target, detector)

    content = read_input(path)
    if content is None:
        return 2, None
    findings = detector.scan(content)

    if not as_json:
        if not findings:
            sys.stdout.write("Clean: No sensitive credentials or PII detected.\n")
        else:
            sys.stdout.write(f"Found {len(findings)} sensitive item(s):\n\n")
            sys.stdout.write(
                f"{'Category':<12} {'Rule':<24} {'Confidence':<12} {'Offset':<12} {'Sample'}\n"
            )
            sys.stdout.write("-" * 75 + "\n")
            for f in findings:
                preview = f.value[:6] + "..." + f.value[-4:] if len(f.value) > 12 else f.value
                sys.stdout.write(
                    f"{f.category:<12} {f.rule_name:<24} {f.confidence:<12.2f} {f.start:<12} {preview}\n"
                )
            sys.stdout.write("\n")

    return 1 if findings else 0, findings_to_json(findings)


def cmd_scan(args: argparse.Namespace) -> int:
    """Scan inputs and report detected sensitive findings."""
    detector = Detector(check_entropy=not args.no_entropy)
    several = len(args.files) > 1
    statuses = []
    document: Union[list, dict, None] = {} if several else None

    # A repeated "-" would read a drained stdin and report it clean.
    for path in list(dict.fromkeys(args.files)) or [None]:
        if several and not args.json:
            sys.stdout.write(f"==> {path} <==\n")
        status, value = scan_path(path, detector, args.json)
        statuses.append(status)
        if not several:
            document = value
        elif isinstance(value, dict):
            document.update(value)
        elif value is not None:
            document[path] = value

    if args.json and document is not None:
        sys.stdout.write(json.dumps(document, indent=2) + "\n")

    return max(statuses)


def cmd_redact(args: argparse.Namespace) -> int:
    """Mask sensitive tokens and write sanitised text."""
    detector = Detector(check_entropy=not args.no_entropy)
    redactor = Redactor(detector=detector, style=args.style)
    content = get_stdin_or_file_content(args.file)

    result = redactor.redact(content, session_id=args.session)

    if args.in_place and args.file and args.file != "-":
        Path(args.file).write_text(result.sanitised_text, encoding="utf-8")
        sys.stderr.write(f"Updated {args.file} in place ({len(result.findings)} items masked).\n")
    elif args.out:
        Path(args.out).write_text(result.sanitised_text, encoding="utf-8")
        sys.stderr.write(
            f"Wrote sanitised output to {args.out} ({len(result.findings)} items masked).\n"
        )
    else:
        sys.stdout.write(result.sanitised_text)

    if args.session:
        sys.stderr.write(
            f"\n[Session saved: {args.session} ({len(result.mapping)} tokens mapped for restore)]\n"
        )

    return 0


def cmd_restore(args: argparse.Namespace) -> int:
    """Restore pseudonyms back to real tokens using a session."""
    redactor = Redactor()
    content = get_stdin_or_file_content(args.file)

    if not args.session and not args.mapping:
        sys.stderr.write(
            "Error: Either --session <id> or --mapping <file> is required to restore tokens.\n"
        )
        return 2

    mapping_dict = None
    if args.mapping:
        map_path = Path(args.mapping)
        if not os.path.exists(map_path):
            sys.stderr.write(f"Error: Mapping file not found: {args.mapping}\n")
            return 2
        mapping_dict = read_mapping(map_path)

    restored = redactor.restore(content, session_id=args.session, mapping=mapping_dict)

    if args.out:
        Path(args.out).write_text(restored, encoding="utf-8")
        sys.stderr.write(f"Wrote restored text to {args.out}\n")
    else:
        sys.stdout.write(restored)

    return 0


def cmd_install_hook(args: argparse.Namespace) -> int:
    """Install a pre-commit git hook to block un-sanitised secrets."""
    git_dir = Path.cwd() / ".git"
    if not git_dir.exists():
        sys.stderr.write("Error: Current directory is not a git repository.\n")
        return 1

    hooks_dir = git_dir / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    pre_commit = hooks_dir / "pre-commit"

    script = """#!/bin/sh
# PromptShield automated pre-commit secret leak protection
echo "[PromptShield] Scanning staged files for secrets and PII..."

# Scan git diff of staged changes
DIFF=$(git diff --cached) || exit 1
if [ -z "$DIFF" ]; then
    exit 0
fi

# Pipe diff into PromptShield scan
echo "$DIFF" | python -m promptshield.cli scan
STATUS=$?

if [ $STATUS -ne 0 ]; then
    echo ""
    echo "[PromptShield] COMMIT BLOCKED: Sensitive credentials or PII detected in staged changes!"
    echo "To sanitise before committing, run: python -m promptshield.cli redact <file>"
    echo "Or override with: git commit --no-verify"
    exit 1
fi

exit 0
"""
    pre_commit.write_text(script, encoding="utf-8")
    sys.stdout.write(f"Successfully installed PromptShield pre-commit hook to {pre_commit}\n")
    return 0


def write_guard_verdict(result: GuardResult, args: argparse.Namespace) -> None:
    if result.is_safe:
        sys.stdout.write(
            f"Clean: Prompt passed guard inspection (Threat Score: {result.threat_score}/100, Level: {result.threat_level.value.upper()})\n"
        )
    else:
        sys.stdout.write(
            f"Threat Detected: Level {result.threat_level.value.upper()} (Score: {result.threat_score}/100, Threshold: {args.threshold})\n\n"
        )
        sys.stdout.write(f"{'Category':<22} {'Score':<8} {'Offset':<12} {'Description'}\n")
        sys.stdout.write("-" * 75 + "\n")
        for f in result.findings:
            sys.stdout.write(f"{f.category.value:<22} {f.score:<8} {f.start:<12} {f.description}\n")
        sys.stdout.write("\n")

    if args.sanitize:
        if args.out:
            Path(args.out).write_text(result.sanitized_prompt, encoding="utf-8")
            sys.stdout.write(f"Wrote sanitised prompt to {args.out}\n")
        else:
            sys.stdout.write("--- Sanitised Prompt ---\n")
            sys.stdout.write(result.sanitized_prompt + "\n")


def cmd_guard(args: argparse.Namespace) -> int:
    """Analyse prompts for injection attacks, jailbreaks, and leaks."""
    several = len(args.files) > 1
    if several and (args.sanitize or args.out):
        sys.stderr.write(
            "Error: --sanitise and --out write one text, so they take only one input path.\n"
        )
        return 2

    guard = PromptGuard(threshold=args.threshold)
    status = 0
    documents = {}
    for path in list(dict.fromkeys(args.files)) or [None]:
        if several and not args.json:
            sys.stdout.write(f"==> {path} <==\n")
        content = read_input(path)
        if content is None:
            status = 2
            continue
        result = guard.scan(content)
        status = max(status, 0 if result.is_safe else 1)
        if args.json:
            documents[path] = result.to_dict()
        else:
            write_guard_verdict(result, args)

    if args.json and (several or documents):
        document = documents if several else next(iter(documents.values()))
        sys.stdout.write(json.dumps(document, indent=2) + "\n")

    return status


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="promptshield",
        description="Local zero-telemetry secret and PII sanitiser for developer AI workflows.",
    )
    subparsers = parser.add_subparsers(dest="command", help="Subcommand to execute")

    # scan
    p_scan = subparsers.add_parser("scan", help="Scan text or file for secrets and PII")
    p_scan.add_argument(
        "files", nargs="*", metavar="file", help="Files or folders to scan (or standard input)"
    )
    p_scan.add_argument("--json", action="store_true", help="Output findings as structured JSON")
    p_scan.add_argument(
        "--no-entropy", action="store_true", help="Disable Shannon entropy heuristic"
    )

    # redact
    p_redact = subparsers.add_parser("redact", help="Sanitise text by masking sensitive values")
    p_redact.add_argument(
        "file", nargs="?", default=None, help="File to redact (or standard input)"
    )
    p_redact.add_argument(
        "--style",
        choices=["pseudonym", "redacted", "hash"],
        default="pseudonym",
        help="Masking style",
    )
    p_redact.add_argument(
        "--session",
        type=str,
        default=None,
        help="Session identifier for reverse rehydration",
    )
    p_redact.add_argument(
        "--out",
        type=str,
        default=None,
        help="Write sanitised output to destination path",
    )
    p_redact.add_argument("--in-place", action="store_true", help="Modify input file in place")
    p_redact.add_argument(
        "--no-entropy", action="store_true", help="Disable Shannon entropy heuristic"
    )

    # restore
    p_restore = subparsers.add_parser(
        "restore", help="Rehydrate pseudonyms in AI responses back to real secrets"
    )
    p_restore.add_argument(
        "file", nargs="?", default=None, help="File to restore (or standard input)"
    )
    p_restore.add_argument(
        "--session", type=str, default=None, help="Session identifier to restore from"
    )
    p_restore.add_argument("--mapping", type=str, default=None, help="Path to JSON mapping file")
    p_restore.add_argument(
        "--out",
        type=str,
        default=None,
        help="Write restored output to destination path",
    )

    # install-hook
    subparsers.add_parser("install-hook", help="Install git pre-commit hook in current repository")

    # clip
    p_clip = subparsers.add_parser("clip", help="Sanitise text currently on clipboard")
    p_clip.add_argument(
        "--session",
        type=str,
        default=None,
        help="Session identifier for reverse rehydration",
    )

    # guard
    p_guard = subparsers.add_parser(
        "guard", help="Scan prompt for injections, jailbreaks, and leaks"
    )
    p_guard.add_argument(
        "files", nargs="*", metavar="file", help="Files to analyse (or standard input)"
    )
    p_guard.add_argument(
        "--threshold", type=int, default=40, help="Threat score threshold (default: 40)"
    )
    p_guard.add_argument("--json", action="store_true", help="Output evaluation as JSON")
    p_guard.add_argument(
        "--sanitise",
        "--sanitize",
        dest="sanitize",
        action="store_true",
        help="Neutralise threats and output sanitised text",
    )
    p_guard.add_argument("--out", type=str, default=None, help="Write sanitized output to file")

    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help()
        return 0

    try:
        if args.command == "scan":
            return cmd_scan(args)
        elif args.command == "redact":
            return cmd_redact(args)
        elif args.command == "restore":
            return cmd_restore(args)
        elif args.command == "install-hook":
            return cmd_install_hook(args)
        elif args.command == "clip":
            from promptshield.clipboard import ClipboardError, sanitise_clipboard

            try:
                sanitise_clipboard(session_id=args.session)
            except ClipboardError as e:
                sys.stderr.write(f"Error: {e}\n")
                return 2
            return 0
        elif args.command == "guard":
            return cmd_guard(args)
    except SessionError as e:
        sys.stderr.write(f"Error: {e}\n")
        return 2

    return 0


if __name__ == "__main__":
    sys.exit(main())
