"""Detection engine for credentials, tokens, PII, and high-entropy secrets."""

import math
import re
from dataclasses import dataclass
from typing import List


@dataclass(frozen=True)
class Finding:
    """Represents a sensitive item found in text."""

    category: str
    rule_name: str
    value: str
    start: int
    end: int
    confidence: float


def calculate_shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy for a given text token.

    Higher values show higher randomness, common in generated secrets.
    """
    if not data:
        return 0.0
    entropy = 0.0
    length = len(data)
    frequencies = {}
    for char in data:
        frequencies[char] = frequencies.get(char, 0) + 1
    for count in frequencies.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return entropy


def luhn_checksum_valid(card_number_str: str) -> bool:
    """Validate a numeric string with the Luhn algorithm."""
    digits = [int(c) for c in card_number_str if c.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    checksum = 0
    reverse_digits = digits[::-1]
    for i, digit in enumerate(reverse_digits):
        if i % 2 == 1:
            doubled = digit * 2
            checksum += doubled - 9 if doubled > 9 else doubled
        else:
            checksum += digit
    return checksum % 10 == 0


def australian_tfn_valid(tfn_str: str) -> bool:
    """Validate Australian Tax File Number using the ATO modulus 11 algorithm."""
    digits = [int(c) for c in tfn_str if c.isdigit()]
    if len(digits) == 8:
        weights = [10, 7, 8, 4, 6, 3, 5, 1]
    elif len(digits) == 9:
        weights = [1, 4, 3, 7, 5, 8, 6, 9, 10]
    else:
        return False
    total = sum(d * w for d, w in zip(digits, weights))
    return total % 11 == 0


def australian_medicare_valid(number: str) -> bool:
    """Validate the check digit, the ninth, of an Australian Medicare card number."""
    digits = [int(c) for c in number if c.isdigit()]
    if len(digits) not in (10, 11) or not 2 <= digits[0] <= 6 or digits[9] == 0:
        return False
    total = sum(d * w for d, w in zip(digits, (1, 3, 7, 9, 1, 3, 7, 9)))
    return total % 10 == digits[8]


class Detector:
    """Scans text for sensitive patterns, PII, and high-entropy tokens."""

    PATTERNS = [
        # First, so that no other match inside a key leaves the rest of it uncovered.
        (
            "CREDENTIAL",
            "private_key",
            # The whole block when the next marker is its own END line, else the header.
            # The bounded suffix keeps a long run of words from being rescanned.
            re.compile(
                r"-----BEGIN ((?:[A-Z0-9]+ )*PRIVATE KEY[^-]{0,64})-----"
                r"(?:(?:(?!-----(?:BEGIN|END) )[\s\S])*-----END \1-----)?"
            ),
            0.99,
        ),
        (
            "CREDENTIAL",
            "anthropic_api_key",
            re.compile(r"\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{32,100}\b"),
            0.98,
        ),
        (
            "CREDENTIAL",
            "openai_api_key",
            re.compile(r"\bsk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{32,100}\b"),
            0.98,
        ),
        (
            "CREDENTIAL",
            "google_gemini_api_key",
            re.compile(r"\bAIzaSy[A-Za-z0-9_-]{33}\b"),
            0.98,
        ),
        (
            "CREDENTIAL",
            "aws_access_key_id",
            re.compile(r"\b(?:AKIA|ABIA|ACCA|ASIA)[A-Z0-9]{16}\b"),
            0.95,
        ),
        (
            "CREDENTIAL",
            "github_token",
            re.compile(
                r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{82}\b"
            ),
            0.98,
        ),
        (
            "CREDENTIAL",
            "slack_token",
            re.compile(r"\bxox[baprs]-[0-9]{10,13}-[0-9]{10,13}[A-Za-z0-9-]*\b"),
            0.95,
        ),
        (
            "CREDENTIAL",
            "stripe_api_key",
            re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{24,99}\b"),
            0.98,
        ),
        (
            "CREDENTIAL",
            "sendgrid_api_key",
            re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b"),
            0.98,
        ),
        (
            "CREDENTIAL",
            "jwt_token",
            re.compile(r"\beyJ[A-Za-z0-9-_=]+\.eyJ[A-Za-z0-9-_=]+\.[A-Za-z0-9-_.+/=]+\b"),
            0.90,
        ),
        (
            "CREDENTIAL",
            "database_connection_uri",
            re.compile(
                r"\b(?:postgres|postgresql|mysql|mongodb|redis|amqp)://[^\s:]+:[^\s@]+@[^\s/:]+(?::\d+)?/[^\s]*\b"
            ),
            0.95,
        ),
        (
            "PII",
            "email_address",
            # Bounded, so that the time stays linear. Mail systems make senders of over 64 characters.
            re.compile(r"\b[A-Za-z0-9._%+-]{1,254}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,}\b"),
            0.85,
        ),
        (
            "PII",
            "australian_mobile",
            re.compile(r"\b(?:\+?61\s?4|04)\d{2}[\s.-]?\d{3}[\s.-]?\d{3}\b"),
            0.85,
        ),
        (
            "NETWORK",
            "private_ipv4",
            re.compile(
                r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b"
            ),
            0.80,
        ),
    ]

    CANDIDATE_CC = re.compile(r"\b(?:\d[ -]?){13,19}\b")
    CANDIDATE_TFN = re.compile(r"\b\d{3}[\s-]?\d{3}[\s-]?\d{2,3}\b")
    # One in twenty ten-digit numbers passes the check digit, so a bare one needs the word before it.
    CANDIDATE_MEDICARE = re.compile(
        r"(?:\b(\d{4}[ -]\d{5}[ -]\d(?:[ /-]?\d)?)|medicare\D{0,30}(\d{10,11}))\b",
        re.IGNORECASE,
    )
    HIGH_ENTROPY_TOKEN = re.compile(r"\b[A-Za-z0-9+/_-]{24,}\b")
    # Blocks of public material, whose base64 would read as a secret.
    PUBLIC_BLOCK = re.compile(
        r"-----BEGIN ((?:TRUSTED |X509 )?CERTIFICATE|(?:NEW )?CERTIFICATE REQUEST|X509 CRL"
        r"|(?:RSA )?PUBLIC KEY|PKCS7|DH PARAMETERS)-----"
        r"((?:(?!-----(?:BEGIN|END) )[A-Za-z0-9+/=\s-])*)-----END \1-----"
    )

    def __init__(self, check_entropy: bool = True, entropy_threshold: float = 4.2):
        self.check_entropy = check_entropy
        self.entropy_threshold = entropy_threshold

    @staticmethod
    def _blank_public_block(match: "re.Match[str]") -> str:
        """Blank a block whose body is DER in base64, each line with or without a diff mark."""
        lines = (line.strip() for line in match.group(2).splitlines())
        body = "".join(line[1:].strip() if line[:1] in ("+", "-") else line for line in lines)
        # DER starts with a sequence, which base64 writes as "M"; a bare secret is judged.
        if re.fullmatch(r"M[A-Za-z0-9+/=]*", body):
            return " " * len(match.group(0))
        return match.group(0)

    def scan(self, text: str) -> List[Finding]:
        """Scan input text and return all detected sensitive findings."""
        if not text:
            return []

        findings: List[Finding] = []
        covered_spans = []

        def span_overlaps(start: int, end: int) -> bool:
            return any(not (end <= s or start >= e) for s, e in covered_spans)

        # 1. Regex pattern scans
        for category, rule_name, pattern, conf in self.PATTERNS:
            for match in pattern.finditer(text):
                start, end = match.span()
                if not span_overlaps(start, end):
                    findings.append(
                        Finding(
                            category=category,
                            rule_name=rule_name,
                            value=match.group(0),
                            start=start,
                            end=end,
                            confidence=conf,
                        )
                    )
                    covered_spans.append((start, end))

        # 2. Credit card validation with Luhn check
        for match in self.CANDIDATE_CC.finditer(text):
            raw = match.group(0)
            digits_only = re.sub(r"\D", "", raw)
            if 13 <= len(digits_only) <= 19 and luhn_checksum_valid(digits_only):
                start, end = match.span()
                if not span_overlaps(start, end):
                    findings.append(
                        Finding(
                            category="PII",
                            rule_name="credit_card_number",
                            value=raw,
                            start=start,
                            end=end,
                            confidence=0.95,
                        )
                    )
                    covered_spans.append((start, end))

        # 3. Australian Medicare card number check
        for match in self.CANDIDATE_MEDICARE.finditer(text):
            start, end = match.span(match.lastindex)
            if australian_medicare_valid(text[start:end]) and not span_overlaps(start, end):
                findings.append(
                    Finding(
                        category="PII",
                        rule_name="australian_medicare",
                        value=text[start:end],
                        start=start,
                        end=end,
                        confidence=0.90,
                    )
                )
                covered_spans.append((start, end))

        # 4. Australian Tax File Number check
        for match in self.CANDIDATE_TFN.finditer(text):
            raw = match.group(0)
            digits_only = re.sub(r"\D", "", raw)
            if len(digits_only) in (8, 9) and australian_tfn_valid(digits_only):
                start, end = match.span()
                if not span_overlaps(start, end):
                    findings.append(
                        Finding(
                            category="PII",
                            rule_name="australian_tfn",
                            value=raw,
                            start=start,
                            end=end,
                            confidence=0.90,
                        )
                    )
                    covered_spans.append((start, end))

        # 5. High-entropy token detection (catches custom tokens and passwords)
        if self.check_entropy:
            # Spaces keep the offsets and part a token from the marker it touches.
            searched = self.PUBLIC_BLOCK.sub(self._blank_public_block, text)
            for match in self.HIGH_ENTROPY_TOKEN.finditer(searched):
                token = match.group(0)
                start, end = match.span()
                if span_overlaps(start, end):
                    continue
                entropy = calculate_shannon_entropy(token)
                if entropy >= self.entropy_threshold:
                    findings.append(
                        Finding(
                            category="CREDENTIAL",
                            rule_name="high_entropy_secret",
                            value=token,
                            start=start,
                            end=end,
                            confidence=round(min(1.0, 0.70 + (entropy - 4.0) * 0.15), 2),
                        )
                    )
                    covered_spans.append((start, end))

        findings.sort(key=lambda f: f.start)
        return findings
