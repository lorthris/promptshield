"""PromptShield - Local secret and PII sanitiser for developer AI workflows."""

__version__ = "1.1.0"
__author__ = "PromptShield"

from promptshield.clipboard import ClipboardError
from promptshield.detector import Detector, Finding
from promptshield.guard import GuardResult, PromptGuard, ThreatCategory, ThreatLevel
from promptshield.redactor import RedactionResult, Redactor, SessionError

__all__ = [
    "ClipboardError",
    "Detector",
    "Finding",
    "GuardResult",
    "PromptGuard",
    "RedactionResult",
    "Redactor",
    "SessionError",
    "ThreatCategory",
    "ThreatLevel",
]
