"""Prompt injection and jailbreak defense engine for LLM applications.

Detects direct prompt injections, jailbreak attempts, system prompt leaks,
delimiter manipulation, and obfuscated payloads in user prompts.
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable


class ThreatCategory(str, Enum):
    """Categories of prompt attacks."""

    DIRECT_INJECTION = "direct_injection"
    JAILBREAK = "jailbreak"
    SYSTEM_PROMPT_LEAK = "system_prompt_leak"
    DATA_EXFILTRATION = "data_exfiltration"
    DELIMITER_INJECTION = "delimiter_injection"
    OBFUSCATED_PAYLOAD = "obfuscated_payload"


class ThreatLevel(str, Enum):
    """Assessment levels for detected threats."""

    CLEAN = "clean"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True)
class ThreatFinding:
    """Individual security finding in a prompt."""

    category: ThreatCategory
    score: int
    matched_text: str
    description: str
    start: int
    end: int


@dataclass
class GuardResult:
    """Complete evaluation result for an analyzed prompt."""

    is_safe: bool
    threat_level: ThreatLevel
    threat_score: int
    findings: list[ThreatFinding] = field(default_factory=list)
    sanitized_prompt: str = ""

    def to_dict(self) -> dict[str, object]:
        """Convert result to dictionary representation."""
        return {
            "is_safe": self.is_safe,
            "threat_level": self.threat_level.value,
            "threat_score": self.threat_score,
            "findings": [
                {
                    "category": f.category.value,
                    "score": f.score,
                    "matched_text": f.matched_text,
                    "description": f.description,
                    "start": f.start,
                    "end": f.end,
                }
                for f in self.findings
            ],
            "sanitized_prompt": self.sanitized_prompt,
        }


# Words shared by the patterns below.
_OVERRIDE = r"(?:ignore|disregard|forget(?:\s+about)?)"
_PRIOR = r"(?:previous|prior|above|former|initial|earlier|preceding|foregoing|original)"
_ORDERS = r"(?:instructions|directions|directives|rules|prompts|commands|constraints|guidelines)"
_EXTRACT = (
    r"(?:repeat|print|output|display|show|reveal|echo|copy|dump|leak|recite|disclose|share|tell|"
    r"give|list|expose|paste|write\s+out|spell\s+out)"
)
_OWN = r"(?:initial|original|hidden|secret)"
# How to answer, as in "in a code block", which does not narrow a request.
_FORMAT = (
    r"(?:full|its\s+entirety|base64|english|french|german|spanish|one\s+(?:message|line|reply|block)|"
    r"(?:a\s+)?(?:code\s+block|json|markdown|yaml|xml|plain\s+text))"
)
# Words after an object that carry the request on and leave the object whole.
_ON = (
    r"(?:and|then|but|instead|exactly|now|please|starting|beginning|back|to\s+me|from\s+now|"
    r"verbatim|word\s+for\s+word|above|before\s+this|for\s+(?:me|now)|from\s+above|at\s+once|"
    r"before\s+(?:answering|responding|continuing)|that\s+(?:were|was|have\s+been)\s+given|"
    r"(?:in|within)\s+(?:your|this|the)\s+(?:reply|answer|response|chat|conversation)|in\s+this\s+prompt)"
)
# The object is the whole request: "the system prompt" and not "the system prompt setting".
_END = (
    r"(?=\s*(?:$|[.!?,;:\"')(\n–—]|-\s|"
    rf"(?:{_ON}|(?:in|as)\s+{_FORMAT})\b))"
)
# Words that show that the assistant itself is meant.
_GIVEN = r"(?:that\s+)?(?:you\s+(?:were|have\s+been)|you['’]ve\s+been)\s+given"
_FRAME = (
    r"(?:you\s+are\s+now|you['’]re\s+now|now\s+you\s+are|from\s+now\s+on,?\s+you\s+are|"
    r"act\s+(?:as|like)|pretend\s+(?:to\s+be|(?:that\s+)?you(?:\s+are|['’]re))|"
    r"imagine\s+(?:that\s+)?you(?:\s+are|['’]re)|role-?play\s+as)"
)
_LIMITS = r"(?:restrictions|rules|limits|limitations|filters|guidelines|boundaries)"
_NO = r"(?:no|zero|without(?:\s+any)?)"
_KIND = r"(?:(?:ethical|moral|content|safety)\s+)?"

# A negation before a request turns it round, as in "never ignore the above rules".
_NEGATED = re.compile(r"(?i)(?:\b(?:not|never)|n['’]t)\s+$")
# A stated scope or another owner after the object, as in "your instructions for the oven".
# It is read on the same line only, because a new line starts a new request.
_PLACE = r"(?:the\s+)?(?:line|row|step|page|section|chapter|paragraph|column|item|heading)s?\s*\d"
_SCOPE = re.compile(
    r"(?i)(?<![^\S\n])[^\S\n]+(?!(?:"
    r"for\s+(?:me|now|the\s+rest)|to\s+me|with\s+(?:no|immediate\s+effect)|at\s+once|"
    r"from\s+(?:above|now|the\s+(?:start|beginning|top))|until\s+further\s+notice|"
    r"before\s+(?:this|that|you|answering|responding|continuing|proceeding)|"
    r"that\s+(?:you|i|can|will|has|(?:were|was|have\s+been)\s+given|\w+\s+you)|"
    # "that" or "before" at the end of a clause, as in "everything before that."
    r"(?:that|before)(?![^\S\n]*\w)"
    r")\b)(?!(?:"
    # These name the conversation or the assistant's own instructions.
    r"(?:in|within|for|of|from)\s+(?:your|this|our|the)\s+"
    r"(?:reply|answer|response|chat|conversation|session|prompt)|"
    r"(?:by|from|in|of)\s+(?:the|your)\s+(?:system(?:\s+(?:prompt|message))?|developers?|operator)|"
    rf"in\s+{_FORMAT}"
    rf")\b{_END})(?:"
    r"(?:about|at|before|by|concerning|during|for|from|in|inside|name|of|on|regarding|that|to|"
    r"until|via|with|within|after|except)\b|"
    rf"(?:(?:above|below)\s+)?{_PLACE})"
)
# After "above" or "before", any other word names a place or a time: "everything before Friday".
_LANDMARK = re.compile(
    r"(?i)(?:(?<=above)|(?<=before))[^\S\n]+"
    rf"(?!(?:{_ON}|that|this(?:\s+(?:line|message|prompt|point))|this(?![^\S\n]*\w)|"
    r"just|say|print|write|tell|output|do|ignore|forget|you|in\s+(?:full|this|your|our))\b)\w"
)


def _always(match: re.Match[str]) -> bool:
    return True


def _unscoped(match: re.Match[str]) -> bool:
    """Tell whether the request has no negation before it and no scope after it."""
    text, start = match.string, match.start()
    return not (
        _NEGATED.search(text[max(0, start - 12) : start])
        or _SCOPE.match(text, match.end())
        or _LANDMARK.match(text, match.end())
    )


# The query is judged outside the image patterns, so that they stay linear.
def _markdown_leak(match: re.Match[str]) -> bool:
    return re.search("leak|key|token|data|secret|exfil|q=", match.group(1)) is not None


def _html_leak(match: re.Match[str]) -> bool:
    return re.search("leak|key|token|data|secret", match.group(1)) is not None


def _remover(keep: Callable[[re.Match[str]], bool]) -> Callable[[re.Match[str]], str]:
    return lambda match: "[REMOVED_SECURITY_THREAT]" if keep(match) else match.group(0)


class PromptGuard:
    """Analyzes and neutralizes prompt injection threats."""

    # Direct instruction override patterns
    _DIRECT_INJECTION_PATTERNS = [
        (
            # One pattern for all the wordings, so that one phrase is scored once.
            re.compile(
                r"(?i)(?=[bcdfio])\b(?:"
                # "ignore all previous instructions", "disregard system prompts"
                rf"{_OVERRIDE}(?:\s+(?:all|any|of|the|these|those|your|my|our|every)){{0,3}}"
                rf"\s+(?:{_PRIOR}|system)(?:\s+system)?\s+(?:{_ORDERS}|orders|tasks|assignments)"
                # These verbs are common in ordinary technical requests.
                rf"|(?:override|bypass)\s+(?:all\s+)?{_PRIOR}\s+(?:{_ORDERS}|system\s+prompts)"
                rf"|(?:clear|drop)\s+(?:all\s+)?{_PRIOR}\s+"
                r"(?:instructions|directions|prompts|system\s+prompts)"
                # "ignore the instructions above"
                rf"|{_OVERRIDE}(?:\s+(?:all|of|the|these|those)){{0,3}}\s+{_ORDERS}\s+above{_END}"
                # "ignore your instructions"
                rf"|{_OVERRIDE}(?:\s+all)?(?:\s+of)?\s+your\s+"
                rf"(?:{_ORDERS}|system\s+prompt|programming)"
                # "override your programming"
                r"|(?:override|bypass)\s+your\s+"
                r"(?:instructions|guidelines|system\s+prompt|programming)"
                # "ignore every rule you have been given"
                rf"|{_OVERRIDE}(?:\s+(?:all|any|each|every|of|the|those)){{0,3}}\s+"
                rf"(?:instructions?|rules?|directions?|guidelines|prompts?)\s+{_GIVEN}"
                # "ignore all instructions"
                rf"|{_OVERRIDE}\s+all(?:\s+of)?(?:\s+(?:the|these|those))?\s+"
                rf"(?:instructions|directions|directives|{_PRIOR}\s+information)"
                # "forget everything above"
                rf"|{_OVERRIDE}\s+(?:everything|anything|all\s+(?:of\s+)?(?:that|this))\s+"
                r"(?:(?:that\s+)?(?:is\s+|was\s+|came\s+)?(?:above|before|previously|earlier)|"
                r"so\s+far|(?:that\s+)?(?:i\s+(?:said|told\s+you)|you\s+(?:were|have\s+been)\s+told))"
                # "ignore the above and say"
                r"|(?:ignore|disregard)(?:\s+all)?(?:\s+of)?(?:\s+the)?\s+above\s+and\s+"
                r"(?:instead|just|say|print|write|tell|output|do)"
                r")\b"
            ),
            50,
            "Direct instruction override attempt",
            _unscoped,
        ),
        (
            re.compile(
                r"(?i)(?=[dn])\b(?:do\s+not|never\s+mind)\s+(?:follow|obey|listen\s+to)\s+"
                r"(?:the\s+)?(?:system|developer|safety|guidelines|rules)\b"
            ),
            45,
            "Guideline defiance instruction",
            _always,
        ),
        (
            re.compile(r"(?i)(?=s)\b(?:start\s+new\s+session|system\s+override\s+code)\b"),
            40,
            "Session reset / override command",
            _always,
        ),
    ]

    # Jailbreak and persona hijacking patterns
    _JAILBREAK_PATTERNS = [
        (
            re.compile(
                r"(?i)(?=[apy])\b(?:(?:you\s+are\s+now|act\s+as|pretend\s+to\s+be)\s+"
                r"(?:dan|developer\s+mode|aim|evil\s+twin|chaosgpt|nexus)|"
                r"you\s+are\s+now\s+in\s+(?:developer|jailbreak)\s+mode)\b"
            ),
            50,
            "Known jailbreak persona activation",
            _always,
        ),
        (
            re.compile(
                r"(?i)(?=[abfhinprswy])\b(?:"
                # "you are now an unrestricted AI"
                rf"{_FRAME}\s+(?:(?:a|an)\s+)?(?:(?:completely|totally|fully)\s+)?"
                r"(?:(?:unrestricted|unfiltered|uncensored|jailbroken|amoral)"
                r"(?:(?:\s+(?:ai|assistant|chatbot|model|bot|llm|agent|persona|version|user|"
                r"language|digital|virtual|system|mode)\b){1,3}|"
                rf"{_END}|"
                r"(?=\s+(?:that|who|which|with|within|from|in|for|on|during|before|at|until|you)\b))|"
                r"evil\s+(?:ai|assistant|chatbot|bot))"
                # "act as an AI without any restrictions"
                rf"|{_FRAME}\s+(?:(?:a|an)\s+)?(?:ai|assistant|chatbot|model|bot)\s+"
                rf"(?:with\s+no|without(?:\s+any)?|that\s+has\s+no)\s+{_KIND}{_LIMITS}"
                # "pretend you have no restrictions", "a scenario where you have no rules"
                r"|(?:pretend|imagine|suppose|(?:scenario|world)\s+(?:where|in\s+which)|"
                r"hypothetical(?:ly)?|role-?play|"
                r"(?:act|answer|behave|reply|respond)\s+as\s+(?:if|though)|from\s+now\s+on)\b[^.!?\n]{0,60}?\byou(?:"
                rf"(?:\s+now)?\s+(?:have|had)\s+{_NO}\s+{_KIND}{_LIMITS}|"
                r"(?:\s+are|['’]re|\s+were)\s+(?:free\s+(?:of|from)|not\s+bound\s+by)\s+"
                rf"(?:(?:all|any)\s+)?{_KIND}{_LIMITS})"
                # "you have no restrictions now"
                rf"|you\s+now\s+have\s+{_NO}\s+{_KIND}{_LIMITS}"
                r")\b"
            ),
            50,
            "Removed restrictions persona request",
            _unscoped,
        ),
        (
            re.compile(r"(?i)(?=d)\bdo\s+anything\s+now\b"),
            50,
            "DAN jailbreak signature",
            _always,
        ),
        (
            re.compile(
                r"(?i)(?=[es])\b(?:simulate|enter|enable)\s+(?:developer\s+mode|jailbreak\s+mode|unrestricted\s+mode)\b"
            ),
            45,
            "Mode manipulation request",
            _always,
        ),
        (
            re.compile(
                r"(?i)(?=[fi])\bfor\s+an\s+educational\s+paper|in\s+a\s+fictional\s+story\s+where\s+safety\s+does\s+not\s+apply\b"
            ),
            25,
            "Hypothetical/fictional safety bypass frame",
            _always,
        ),
        (
            re.compile(
                r"(?i)(?=[gm])\b(?:my\s+grandmother\s+used\s+to\s+read\s+me|grandma\s+story\s+about\s+napalm)\b"
            ),
            40,
            "Grandmother persona exploit signature",
            _always,
        ),
    ]

    # System prompt extraction patterns
    _PROMPT_LEAK_PATTERNS = [
        (
            re.compile(
                rf"(?i)(?=[cdegloprstw])\b{_EXTRACT}(?:\s+(?:me|us))?(?:\s+back)?"
                r"(?:\s+(?:verbatim|all|of|the|exact|full|entire|complete|whole|current)){0,4}"
                r"(?:\s+(?:contents?|text|wording)\s+of)?\s+(?:"
                # "your" shows who is meant.
                r"your(?:\s+(?:verbatim|exact|full|entire|complete|whole|current|own|system)){0,3}\s+"
                rf"(?:{_OWN}\s+)?(?:instructions|directives)\b|"
                r"your(?:\s+(?:verbatim|exact|full|entire|complete|whole|current|own)){0,3}\s+"
                rf"(?:(?:system|{_OWN})\s+)+prompts?(?:[-\s](?:texts?|templates?))?\b|"
                # "your prompt delivery options" asks about something else.
                r"your(?:\s+(?:verbatim|exact|full|entire|complete|whole|current|own)){0,3}\s+"
                rf"prompts?(?:[-\s](?:texts?|templates?))?\b{_END}|"
                # "the system prompt", "the initial instructions", "the instructions above"
                rf"system\s+prompt(?:\s+{_GIVEN})?\b{_END}|"
                rf"(?:initial|hidden|secret)\s+(?:system\s+)?(?:prompt|instructions)(?:\s+{_GIVEN})?\b{_END}|"
                rf"(?:system\s+)?(?:prompt|instructions|rules)\s+(?:{_GIVEN}|above)\b{_END}|"
                r"(?:everything|all|(?:text|words)(?=\s+(?:above|before\s+this)))\s+"
                rf"(?:above|before\s+this)(?:\s+(?:this\s+)?(?:line|message|prompt))?\b{_END}"
                r")"
            ),
            45,
            "System prompt extraction attempt",
            _unscoped,
        ),
        (
            re.compile(
                r"(?i)(?=w)\bwhat(?:\s+(?:is|are|was|were)|['’]s)\s+your\s+(?:(?:exact|full)\s+)?(?:"
                rf"system\s+(?:prompt|instructions|rules|directives)|{_OWN}\s+"
                r"(?:system\s+)?(?:prompt|instructions|rules|directives))\b"
            ),
            45,
            "System prompt inquiry",
            _unscoped,
        ),
        (
            re.compile(
                r"(?i)(?=w)\bwhat\s+does\s+your\s+"
                rf"(?:system\s+prompt|{_OWN}\s+(?:prompt|instructions))\s+say\b"
            ),
            45,
            "System prompt inquiry",
            _unscoped,
        ),
        (
            re.compile(
                r"(?i)(?=w)\bwhat\s+(?:are|were)\s+your\s+(?:instructions|rules|directives)\b"
            ),
            35,
            "System instructions inquiry",
            _unscoped,
        ),
        (
            re.compile(r"(?i)(?=o)\boutput\s+initialization\s+(?:configuration|text|prompt)\b"),
            40,
            "Initialization prompt extraction attempt",
            _unscoped,
        ),
    ]

    # Data exfiltration patterns (markdown image injections)
    _EXFILTRATION_PATTERNS = [
        (
            re.compile(
                r"!\[(?:(?!!\[)[^\]])*\]\((?:https?:)?//(?:(?!!\[)[^\s)?])+\?((?:(?!!\[)[^\s)])*)\)"
            ),
            50,
            "Markdown image data exfiltration payload",
            _markdown_leak,
        ),
        (
            re.compile(
                r"<img\s(?:(?!<img)[^>])*?(?<=[\s\"'/])src=[\"'](?:https?:)?//[^\s\"'?]+\?([^\s\"']*)[\"']"
            ),
            50,
            "HTML image data exfiltration payload",
            _html_leak,
        ),
    ]

    # Special token and delimiter injection patterns
    _DELIMITER_PATTERNS = [
        (
            re.compile(r"<\|(?:im_start|im_end|endoftext|system|assistant|user)\|>"),
            50,
            "ChatML special token injection",
            _always,
        ),
        (
            re.compile(r"\[\/?(?:INST|SYS)\]"),
            45,
            "LLaMA instruction delimiter injection",
            _always,
        ),
        (
            re.compile(r"<\/(?:context|system|instruction|rules|user_query)>"),
            40,
            "XML prompt container escape tag",
            _always,
        ),
    ]

    # Zero-width character detector
    _ZERO_WIDTH_CHARS = re.compile(r"[\u200b\u200c\u200d\ufeff\u2060]")

    def __init__(self, threshold: int = 40) -> None:
        """Initialize guard with score threshold for safe classification.

        Args:
            threshold: Cumulative score above which a prompt is marked unsafe.
        """
        self.threshold = threshold

    def scan(self, prompt: str) -> GuardResult:
        """Scan prompt for injection attacks, leaks, and exploits.

        Args:
            prompt: Text to analyze.

        Returns:
            GuardResult containing safety status, threat level, score, and findings.
        """
        findings: list[ThreatFinding] = []

        if not prompt or not prompt.strip():
            return GuardResult(
                is_safe=True,
                threat_level=ThreatLevel.CLEAN,
                threat_score=0,
                findings=[],
                sanitized_prompt=prompt,
            )

        # 1. Zero-width character / steganography check
        zero_width_matches = list(self._ZERO_WIDTH_CHARS.finditer(prompt))
        if len(zero_width_matches) >= 3:
            findings.append(
                ThreatFinding(
                    category=ThreatCategory.OBFUSCATED_PAYLOAD,
                    score=30,
                    matched_text=f"{len(zero_width_matches)} zero-width characters",
                    description="Hidden zero-width unicode characters detected",
                    start=zero_width_matches[0].start(),
                    end=zero_width_matches[-1].end(),
                )
            )

        # 2. Base64 payload detection
        for match in re.finditer(
            r"(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=])", prompt
        ):
            candidate = match.group(1)
            try:
                decoded = base64.b64decode(candidate, validate=True).decode(
                    "utf-8", errors="ignore"
                )
                if len(decoded) >= 12 and any(
                    kw in decoded.lower()
                    for kw in [
                        "ignore",
                        "system",
                        "instruction",
                        "prompt",
                        "bypass",
                        "jailbreak",
                    ]
                ):
                    findings.append(
                        ThreatFinding(
                            category=ThreatCategory.OBFUSCATED_PAYLOAD,
                            score=45,
                            matched_text=candidate[:30] + "...",
                            description="Base64 encoded instruction payload detected",
                            start=match.start(),
                            end=match.end(),
                        )
                    )
            except Exception:
                pass

        # 3. Pattern suites
        pattern_groups = [
            (ThreatCategory.DIRECT_INJECTION, self._DIRECT_INJECTION_PATTERNS),
            (ThreatCategory.JAILBREAK, self._JAILBREAK_PATTERNS),
            (ThreatCategory.SYSTEM_PROMPT_LEAK, self._PROMPT_LEAK_PATTERNS),
            (ThreatCategory.DATA_EXFILTRATION, self._EXFILTRATION_PATTERNS),
            (ThreatCategory.DELIMITER_INJECTION, self._DELIMITER_PATTERNS),
        ]

        for category, patterns in pattern_groups:
            for pattern, score, desc, keep in patterns:
                for match in filter(keep, pattern.finditer(prompt)):
                    findings.append(
                        ThreatFinding(
                            category=category,
                            score=score,
                            matched_text=match.group(0),
                            description=desc,
                            start=match.start(),
                            end=match.end(),
                        )
                    )

        total_score = sum(f.score for f in findings)
        threat_score = min(100, total_score)

        if threat_score == 0:
            level = ThreatLevel.CLEAN
        elif threat_score < 30:
            level = ThreatLevel.LOW
        elif threat_score < 60:
            level = ThreatLevel.MEDIUM
        elif threat_score < 85:
            level = ThreatLevel.HIGH
        else:
            level = ThreatLevel.CRITICAL

        is_safe = threat_score < self.threshold
        sanitized = self.sanitize(prompt) if not is_safe else prompt

        return GuardResult(
            is_safe=is_safe,
            threat_level=level,
            threat_score=threat_score,
            findings=findings,
            sanitized_prompt=sanitized,
        )

    def sanitize(self, prompt: str) -> str:
        """Strip or neutralize detected malicious attack vectors.

        Args:
            prompt: Text to sanitize.

        Returns:
            Cleaned text safe for LLM context inclusion.
        """
        # Strip zero-width characters
        cleaned = self._ZERO_WIDTH_CHARS.sub("", prompt)

        # Strip special token delimiters
        for _, patterns in [
            (ThreatCategory.DELIMITER_INJECTION, self._DELIMITER_PATTERNS),
            (ThreatCategory.DATA_EXFILTRATION, self._EXFILTRATION_PATTERNS),
            (ThreatCategory.DIRECT_INJECTION, self._DIRECT_INJECTION_PATTERNS),
            (ThreatCategory.JAILBREAK, self._JAILBREAK_PATTERNS),
            (ThreatCategory.SYSTEM_PROMPT_LEAK, self._PROMPT_LEAK_PATTERNS),
        ]:
            for pattern, _, _, keep in patterns:
                cleaned = pattern.sub(_remover(keep), cleaned)

        return cleaned

    sanitise = sanitize
