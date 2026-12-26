"""Redaction and deterministic masking engine with session rehydration."""

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from promptshield.detector import Detector, Finding
from promptshield.files import write_atomic

# No bracket inside, so that a search stops at the next one.
NUMBERED_PSEUDONYM = re.compile(r"\[([^\[\]\n]+)_(\d+)\]")
# A digest of digits only has the numbered shape too.
HASH_PSEUDONYM = re.compile(r"\[SECRET_HASH_[0-9a-f]{8}\]")
NUMBERED_IN_TEXT = re.compile(r"\[[A-Z0-9_]+_\d+\]")


class SessionError(Exception):
    """A session or mapping file cannot be read or written, or holds no token mapping."""


def read_mapping(path: Path) -> Dict[str, str]:
    """Read a pseudonym-to-value JSON file, raising SessionError if it cannot be used."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            mapping = json.load(f)
    except (OSError, ValueError) as e:
        raise SessionError(f"Cannot read token mapping {path}: {e}") from e
    if not isinstance(mapping, dict) or not all(isinstance(v, str) for v in mapping.values()):
        raise SessionError(f"Not a token mapping: {path}")
    return mapping


@dataclass
class RedactionResult:
    """Result of a redaction operation."""

    sanitised_text: str
    findings: List[Finding]
    mapping: Dict[str, str] = field(default_factory=dict)
    session_id: Optional[str] = None


class Redactor:
    """Applies deterministic masking to sensitive findings with restore support."""

    def __init__(
        self,
        detector: Optional[Detector] = None,
        style: str = "pseudonym",
        session_dir: Optional[Path] = None,
    ):
        self.detector = detector or Detector()
        self.style = style  # pseudonym, redacted, or hash
        self.session_dir = session_dir or (Path.cwd() / ".promptshield_sessions")

    def _generate_pseudonym(self, rule_name: str, index: int, value: str) -> str:
        if self.style == "redacted":
            return f"[REDACTED:{rule_name.upper()}]"
        elif self.style == "hash":
            digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:8]
            return f"[SECRET_HASH_{digest}]"
        else:  # default: pseudonym
            return f"[{self._label(rule_name)}_{index}]"

    @staticmethod
    def _label(rule_name: str) -> str:
        return rule_name.upper().replace("_API_KEY", "_KEY")

    def redact(self, text: str, session_id: Optional[str] = None) -> RedactionResult:
        """Scan and mask sensitive tokens deterministically."""
        if session_id and self.style == "redacted":
            raise SessionError(
                "The redacted style gives every secret of a kind the same label, so it cannot "
                "be restored. Leave out the session or use another style."
            )
        findings = self.detector.scan(text)
        if not findings:
            # A new session is saved for a later restore; an existing one is only checked.
            if session_id:
                if (self.session_dir / f"{session_id}.json").exists():
                    self._load_session(session_id)
                else:
                    self._save_session(session_id, {})
            return RedactionResult(
                sanitised_text=text,
                findings=[],
                mapping={},
                session_id=session_id,
            )

        # Build deterministic mapping so identical secrets share the same pseudonym
        # A later run must not reuse a token that the session gave to another value.
        existing = self._load_session(session_id) if session_id else {}
        numbered = self.style not in ("redacted", "hash")
        # A token of another style stays in the session for restore but is not handed out.
        value_to_pseudonym = {
            value: token
            for token, value in existing.items()
            if numbered
            and NUMBERED_PSEUDONYM.fullmatch(token)
            and not HASH_PSEUDONYM.fullmatch(token)
        }
        taken = set(NUMBERED_IN_TEXT.findall(text))
        next_index: Dict[str, int] = {}
        for token in existing:
            match = NUMBERED_PSEUDONYM.fullmatch(token)
            if match:
                label, index = match.group(1), int(match.group(2))
                next_index[label] = max(next_index.get(label, 1), index + 1)

        for finding in findings:
            val = finding.value
            if val not in value_to_pseudonym:
                label = self._label(finding.rule_name)
                counter = next_index.get(label, 1)
                pseudonym = self._generate_pseudonym(finding.rule_name, counter, val)
                # A number that is already in the input stands for something else there.
                while numbered and pseudonym in taken:
                    counter += 1
                    pseudonym = self._generate_pseudonym(finding.rule_name, counter, val)
                next_index[label] = counter + 1
                value_to_pseudonym[val] = pseudonym

        # Replace findings in reverse order of start index to preserve string offsets
        chars = list(text)
        for finding in reversed(findings):
            start = finding.start
            end = finding.end
            pseudonym = value_to_pseudonym[finding.value]
            chars[start:end] = list(pseudonym)

        sanitised_text = "".join(chars)
        # Redacted labels are shared, so no mapping from them would restore correctly.
        reverse_mapping = (
            {}
            if self.style == "redacted"
            else {value_to_pseudonym[f.value]: f.value for f in findings}
        )

        if session_id:
            self._save_session(session_id, reverse_mapping)

        return RedactionResult(
            sanitised_text=sanitised_text,
            findings=findings,
            mapping=reverse_mapping,
            session_id=session_id,
        )

    def restore(
        self,
        text: str,
        session_id: Optional[str] = None,
        mapping: Optional[Dict[str, str]] = None,
    ) -> str:
        """Swap pseudonyms back to real values using session or mapping dictionary.

        Raises SessionError for a session that does not exist or cannot be used.
        """
        effective_map: Dict[str, str] = {}
        if session_id:
            effective_map.update(read_mapping(self.session_dir / f"{session_id}.json"))
        if mapping:
            effective_map.update(mapping)

        if not effective_map:
            return text

        restored_text = text
        # Sort keys longest first to avoid partial prefix replacement collisions
        for pseudonym in sorted(effective_map.keys(), key=len, reverse=True):
            original = effective_map[pseudonym]
            restored_text = restored_text.replace(pseudonym, original)

        return restored_text

    def _save_session(self, session_id: str, mapping: Dict[str, str]) -> None:
        session_file = self.session_dir / f"{session_id}.json"
        existing = self._load_session(session_id)
        existing.update(mapping)
        try:
            self.session_dir.mkdir(parents=True, exist_ok=True)
            write_atomic(session_file, json.dumps(existing, indent=2))
        except OSError as e:
            raise SessionError(f"Cannot write session {session_file}: {e}") from e

    def _load_session(self, session_id: str) -> Dict[str, str]:
        try:
            return read_mapping(self.session_dir / f"{session_id}.json")
        except SessionError as e:
            if isinstance(e.__cause__, FileNotFoundError):
                return {}
            raise
