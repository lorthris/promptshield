"""Unit tests for the detector engine."""

import base64
import time
import unittest

from promptshield.detector import (
    Detector,
    australian_medicare_valid,
    australian_tfn_valid,
    calculate_shannon_entropy,
    luhn_checksum_valid,
)


class TestDetector(unittest.TestCase):
    def setUp(self):
        self.detector = Detector()

    def test_every_private_key_label(self):
        # Assembled here so that no key header stands in the repository.
        for label in ("", "ENCRYPTED ", "RSA ", "OPENSSH ", "PGP ", "ANY NEW "):
            with self.subTest(label=label):
                header = "-----BEGIN " + label + "PRIVATE KEY-----"
                rules = [f.rule_name for f in self.detector.scan(header)]
                self.assertEqual(rules, ["private_key"])

    def test_a_private_key_block_is_one_finding(self):
        # Assembled here so that no key header stands in the repository.
        begin = "-----BEGIN " + "RSA PRIVATE KEY-----"
        end = "-----END " + "RSA PRIVATE KEY-----"
        aws = "AKIA" + "IOSFODNN7EXAMPLE"
        # Encrypted keys carry headers with dashes, and base64 can hold another signature.
        block = f"{begin}\nProc-Type: 4,ENCRYPTED\n\nMIIEowIB+{aws}/x\nshort=\n{end}"
        findings = Detector(check_entropy=False).scan(f"a\n{block}\nb")
        self.assertEqual([(f.rule_name, f.value) for f in findings], [("private_key", block)])
        # A header without its END line is still found, and takes no later block with it.
        findings = self.detector.scan(f"{begin}\ntext\n{block}")
        self.assertEqual([f.value for f in findings], [begin, block])

    def test_entropy_is_skipped_only_inside_a_certificate(self):
        body = base64.b64encode(b"\x30\x82" + bytes(range(256))).decode("ascii")
        certificate = f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n"
        self.assertEqual(self.detector.scan(certificate), [])
        self.assertTrue(self.detector.scan(certificate + body))
        # An unclosed certificate, or other text between the markers, hides nothing.
        self.assertTrue(self.detector.scan(f"-----BEGIN CERTIFICATE-----\n{body}\n"))
        self.assertTrue(self.detector.scan(certificate.replace(body, f"key: {body}")))

    def test_public_blocks_pass_with_and_without_diff_marks(self):
        der = base64.b64encode(b"\x30\x82\x01\x22" + bytes(range(256))).decode("ascii")
        lines = [der[i : i + 64] for i in range(0, len(der), 64)]
        labels = (
            "CERTIFICATE",
            "TRUSTED CERTIFICATE",
            "X509 CERTIFICATE",
            "CERTIFICATE REQUEST",
            "NEW CERTIFICATE REQUEST",
            "X509 CRL",
            "PUBLIC KEY",
            "RSA PUBLIC KEY",
            "PKCS7",
            "DH PARAMETERS",
        )
        for label in labels:
            block = [f"-----BEGIN {label}-----", *lines, f"-----END {label}-----"]
            for mark, indent in (("", ""), ("", "    "), ("+", ""), ("-", ""), (" ", "  ")):
                with self.subTest(label=label, mark=mark, indent=indent):
                    text = "\n".join(mark + indent + line for line in block)
                    self.assertEqual(self.detector.scan(text), [])
        # A rotation shows removed and added lines between unchanged markers.
        rotated = [f" {block[0]}", f"-{lines[0]}", f"+{lines[0]}", f" {block[-1]}"]
        self.assertEqual(self.detector.scan("\n".join(rotated)), [])

    def test_a_token_at_a_public_block_is_judged(self):
        der = base64.b64encode(b"\x30\x82" + bytes(range(96))).decode("ascii")
        begin, end = "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----"
        mixed = "q7Rk2ZpX9vLm" + "4TnB8wYc3HdF" + "6sJg1AeU5oKi0NzQ"
        block = f"{begin}\n{der}\n{end}"
        for text in (block + mixed, mixed + block, f"{begin}\n{mixed}\n{end}"):
            with self.subTest(text=text[:20]):
                findings = self.detector.scan(text)
                self.assertEqual([f.value for f in findings], [mixed])
                self.assertEqual(findings[0].start, text.index(mixed))

    def test_private_key_ends_only_at_its_own_label(self):
        # Assembled here so that no key header stands in the repository.
        rsa = "-----BEGIN " + "RSA PRIVATE KEY-----"
        ec_end = "-----END " + "EC PRIVATE KEY-----"
        rsa_end = "-----END " + "RSA PRIVATE KEY-----"
        for tail in (ec_end, f"{ec_end}\nnotes\n{rsa_end}"):
            with self.subTest(tail=tail):
                findings = self.detector.scan(f"{rsa}\nunrelated notes\n{tail}")
                self.assertEqual(findings[0].value, rsa)

    def test_private_key_pattern_stays_linear(self):
        pattern = next(p for _, name, p, _ in Detector.PATTERNS if name == "private_key")
        for hostile in (
            "-----BEGIN " + "PRIVATE KEY " * 60000,
            ("-----BEGIN " + "RSA PRIVATE KEY-----\n") * 20000,
        ):
            with self.subTest(size=len(hostile)):
                started = time.perf_counter()
                pattern.findall(hostile)
                self.assertLess(time.perf_counter() - started, 5)

    def test_detect_openai_api_key(self):
        text = "export OPENAI_API_KEY=sk-proj-abc123def456ghi789jkl012mno345pqr678stu901vwx"
        findings = self.detector.scan(text)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_name, "openai_api_key")
        self.assertEqual(findings[0].category, "CREDENTIAL")

    def test_detect_anthropic_api_key(self):
        text = "client = Anthropic(api_key='sk-ant-api03-abcdef1234567890123456789012345678901234')"
        findings = self.detector.scan(text)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_name, "anthropic_api_key")

    def test_detect_google_gemini_key(self):
        text = "GEMINI_KEY = 'AIzaSyA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q'"
        findings = self.detector.scan(text)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_name, "google_gemini_api_key")

    def test_detect_aws_access_key(self):
        text = "aws_access_key_id = AKIAIOSFODNN7EXAMPLE"
        findings = self.detector.scan(text)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_name, "aws_access_key_id")

    def test_detect_github_token(self):
        text = "git clone https://ghp_0123456789abcdefghijklmnopqrstuvwxyz@github.com/repo"
        findings = self.detector.scan(text)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_name, "github_token")

    def test_detect_stripe_key(self):
        text = "stripe.api_key = 'sk_test_51ABC123DEF456GHI789JKL012MNO345PQR678'"
        findings = self.detector.scan(text)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_name, "stripe_api_key")

    def test_detect_database_uri(self):
        text = "DATABASE_URL=postgres://dbuser:s3cr3t_p@ssw0rd@db.example.internal:5432/production"
        findings = self.detector.scan(text)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_name, "database_connection_uri")

    def test_detect_email_and_mobile(self):
        text = "Contact James at user@example.com or mobile 0412 345 678 for details."
        findings = self.detector.scan(text)
        rule_names = {f.rule_name for f in findings}
        self.assertIn("email_address", rule_names)
        self.assertIn("australian_mobile", rule_names)

    def test_luhn_credit_card(self):
        valid_card = "4532 0151 1283 0366"
        self.assertTrue(luhn_checksum_valid(valid_card))
        invalid_card = "4532 0151 1283 0367"
        self.assertFalse(luhn_checksum_valid(invalid_card))

        findings = self.detector.scan(f"Payment card: {valid_card}")
        self.assertTrue(any(f.rule_name == "credit_card_number" for f in findings))

    def test_australian_medicare_validation(self):
        # The last two are published examples of the PBS and of HL7 Australia.
        for number in ("2123 45670 1", "2543 77833 1", "32788511952"):
            self.assertTrue(australian_medicare_valid(number), number)
        for number in ("2123 45671 1", "2123 45670 0", "1123 45677 1", "2123 45670"):
            self.assertFalse(australian_medicare_valid(number), number)

    def test_scan_finds_medicare_numbers(self):
        for text, value in (
            ("Card 2123 45670 1, valid to 2028", "2123 45670 1"),
            ("card: 2123-45670-1/2", "2123-45670-1/2"),
            ("medicare_number = 2123456701", "2123456701"),
            ("Medicare card number is 21234567012.", "21234567012"),
        ):
            findings = self.detector.scan(text)
            self.assertEqual(
                [(f.rule_name, f.value) for f in findings], [("australian_medicare", value)], text
            )

    def test_scan_leaves_a_bare_ten_digit_number(self):
        self.assertEqual(self.detector.scan("order 2123456701 shipped"), [])

    def test_australian_tfn_validation(self):
        valid_tfn = "123 456 782"
        self.assertTrue(australian_tfn_valid(valid_tfn))
        invalid_tfn = "123 456 789"
        self.assertFalse(australian_tfn_valid(invalid_tfn))

        findings = self.detector.scan(f"Tax file number: {valid_tfn}")
        self.assertTrue(any(f.rule_name == "australian_tfn" for f in findings))

    def test_shannon_entropy(self):
        low_entropy = "AAAAAAAAAAAAAAAAAAAAAAAA"
        high_entropy = "u8X$9vL#2pQ@1zW&7mK!5yT*"
        self.assertLess(calculate_shannon_entropy(low_entropy), 1.0)
        self.assertGreater(calculate_shannon_entropy(high_entropy), 4.2)


if __name__ == "__main__":
    unittest.main()
