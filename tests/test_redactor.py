"""Unit tests for the redactor engine and rehydration."""

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from promptshield.redactor import Redactor, SessionError


class TestRedactor(unittest.TestCase):
    def test_unusable_session_raises(self):
        (self.temp_dir / "bad.json").write_text("{", encoding="utf-8")
        with self.assertRaises(SessionError):
            self.redactor.restore("text", session_id="bad")
        with self.assertRaises(SessionError):
            self.redactor.redact("ghp_" + "0123456789abcdefghijklmnopqrstuvwxyz", session_id="bad")

    def test_session_without_findings_is_saved_and_checked(self):
        self.redactor.redact("public notes", session_id="quiet")
        self.assertTrue((self.temp_dir / "quiet.json").exists())
        (self.temp_dir / "bad.json").write_text("{", encoding="utf-8")
        with self.assertRaises(SessionError):
            self.redactor.redact("public notes", session_id="bad")

    def test_a_reused_session_keeps_every_token_apart(self):
        first, second = "ghp_" + "a1" * 18, "ghp_" + "b2" * 18
        one = self.redactor.redact(first, session_id="s")
        two = self.redactor.redact(second, session_id="s")
        again = self.redactor.redact(f"{second} {first}", session_id="s")
        self.assertEqual(self.redactor.restore(one.sanitised_text, session_id="s"), first)
        self.assertEqual(self.redactor.restore(two.sanitised_text, session_id="s"), second)
        self.assertEqual(again.sanitised_text, f"{two.sanitised_text} {one.sanitised_text}")
        self.assertEqual(len(again.mapping), 2)

    def test_a_known_value_takes_the_requested_style(self):
        first, second = "ghp_" + "a1" * 18, "ghp_" + "b2" * 18
        hashing = Redactor(style="hash", session_dir=self.temp_dir)
        numbered = self.redactor.redact(first, session_id="s")
        hashed = hashing.redact(first, session_id="s")
        self.assertRegex(hashed.sanitised_text, r"^\[SECRET_HASH_[0-9a-f]{8}\]$")
        other = hashing.redact(second, session_id="s")
        again = self.redactor.redact(second, session_id="s")
        self.assertRegex(again.sanitised_text, r"^\[GITHUB_TOKEN_\d+\]$")
        for result, value in ((numbered, first), (hashed, first), (other, second), (again, second)):
            self.assertEqual(self.redactor.restore(result.sanitised_text, session_id="s"), value)

    def test_a_token_in_the_input_is_not_given_to_a_new_value(self):
        text = "[EMAIL_ADDRESS_1] and bob@example.com"
        result = self.redactor.redact(text, session_id="s")
        self.assertEqual(result.sanitised_text, "[EMAIL_ADDRESS_1] and [EMAIL_ADDRESS_2]")
        self.assertEqual(self.redactor.restore(result.sanitised_text, session_id="s"), text)

    def test_a_run_without_findings_leaves_the_session_file(self):
        self.redactor.redact("ghp_" + "a1" * 18, session_id="s")
        session = self.temp_dir / "s.json"
        os.utime(session, (1000000000, 1000000000))
        self.redactor.redact("public notes", session_id="s")
        self.assertEqual(session.stat().st_mtime, 1000000000)

    def test_a_saved_session_restores_every_pseudonym_form(self):
        saved = {
            "[GITHUB_TOKEN_1]": "ghp_" + "a1" * 18,
            "[SECRET_HASH_0123abcd]": "hashed value",
            "[My Rule v2_3]": "value of a custom detector",
        }
        (self.temp_dir / "old.json").write_text(json.dumps(saved), encoding="utf-8")
        new = "ghp_" + "b2" * 18
        result = self.redactor.redact(new, session_id="old")
        self.assertEqual(result.sanitised_text, "[GITHUB_TOKEN_2]")
        text = " ".join([*saved, result.sanitised_text])
        restored = self.redactor.restore(text, session_id="old")
        self.assertEqual(restored, " ".join([*saved.values(), new]))

    def test_redacted_style_offers_no_restore(self):
        redactor = Redactor(style="redacted", session_dir=self.temp_dir)
        text = "ghp_" + "a1" * 18 + " ghp_" + "b2" * 18
        self.assertEqual(redactor.redact(text).mapping, {})
        for content in (text, "public notes"):
            with self.assertRaisesRegex(SessionError, "cannot be restored"):
                redactor.redact(content, session_id="s")
        self.assertFalse((self.temp_dir / "s.json").exists())

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp())
        self.redactor = Redactor(session_dir=self.temp_dir)

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_deterministic_pseudonym_consistency(self):
        key = "sk-proj-abc123def456ghi789jkl012mno345pqr678stu901vwx"
        text = f"First call: {key}. Second call: {key}."
        result = self.redactor.redact(text)

        # Both occurrences should have identical pseudonym [OPENAI_KEY_1]
        self.assertEqual(result.sanitised_text.count("[OPENAI_KEY_1]"), 2)
        self.assertNotIn(key, result.sanitised_text)

    def test_multiple_distinct_secrets(self):
        key1 = "sk-proj-abc123def456ghi789jkl012mno345pqr678stu901vwx"
        key2 = "sk-proj-zzz999yyy888xxx777www666vvv555uuu444ttt333sss"
        text = f"Primary: {key1}\nBackup: {key2}"
        result = self.redactor.redact(text)

        self.assertIn("[OPENAI_KEY_1]", result.sanitised_text)
        self.assertIn("[OPENAI_KEY_2]", result.sanitised_text)

    def test_round_trip_rehydration(self):
        key = "sk-ant-api03-abcdef1234567890123456789012345678901234"
        email = "developer@company.internal"
        text = f"Config for {email}: api_key = '{key}'"

        result = self.redactor.redact(text, session_id="test_session")
        self.assertNotIn(key, result.sanitised_text)
        self.assertNotIn(email, result.sanitised_text)

        # Rehydrate using session
        restored = self.redactor.restore(result.sanitised_text, session_id="test_session")
        self.assertEqual(restored, text)

    def test_redaction_styles(self):
        key = "AIzaSyA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q"

        # Style: redacted
        r_redacted = Redactor(style="redacted", session_dir=self.temp_dir)
        res1 = r_redacted.redact(key)
        self.assertEqual(res1.sanitised_text, "[REDACTED:GOOGLE_GEMINI_API_KEY]")

        # Style: hash
        r_hash = Redactor(style="hash", session_dir=self.temp_dir)
        res2 = r_hash.redact(key)
        self.assertTrue(res2.sanitised_text.startswith("[SECRET_HASH_"))


if __name__ == "__main__":
    unittest.main()
