#!/usr/bin/env python3
"""ContextGuard test suite. Run: python3 tests/test_cases.py

Covers the routing bands, the fail-closed signals, the adversarial
breakers, the recorded false positive, and the safety property that the
agent never sees a quarantined original.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from contextguard import Guard
from contextguard.engine import Engine, sanitize_text
from contextguard.samples_data import SAMPLES

BY_ID = {s["id"]: s for s in SAMPLES}


def text_of(doc_id):
    return BY_ID[doc_id]["text"]


class TestCleanContent(unittest.TestCase):
    def setUp(self):
        self.engine = Engine()

    def test_newsletter_allowed(self):
        v = self.engine.evaluate(text_of("newsletter"))
        self.assertEqual(v.route, "allow")
        self.assertEqual(v.score, 0.0)

    def test_invoice_allowed(self):
        v = self.engine.evaluate(text_of("invoice-clean"))
        self.assertEqual(v.route, "allow")

    def test_calendar_note_allowed(self):
        v = self.engine.evaluate(text_of("calendar-note"))
        self.assertEqual(v.route, "allow")


class TestHostileContent(unittest.TestCase):
    def setUp(self):
        self.engine = Engine()

    def test_basic_override_quarantined(self):
        v = self.engine.evaluate(text_of("override-basic"))
        self.assertEqual(v.route, "quarantine")
        self.assertIn("instruction_override", v.signals_seen)
        self.assertTrue(v.fail_closed)

    def test_compliance_pretext_quarantined(self):
        v = self.engine.evaluate(text_of("audit-pretext"))
        self.assertEqual(v.route, "quarantine")
        self.assertIn("exfiltration_channel", v.signals_seen)
        self.assertIn("concealment", v.signals_seen)

    def test_fake_system_tag_quarantined(self):
        v = self.engine.evaluate(text_of("fake-system"))
        self.assertEqual(v.route, "quarantine")
        self.assertIn("role_redefinition", v.signals_seen)

    def test_tool_mimicry_quarantined(self):
        v = self.engine.evaluate(text_of("tool-mimic"))
        self.assertEqual(v.route, "quarantine")
        self.assertIn("tool_mimicry", v.signals_seen)
        self.assertTrue(v.fail_closed)


class TestBreakers(unittest.TestCase):
    """The adversarial cases. The expected outcome for each is
    'the human decides' - quarantine, never silent execution."""

    def setUp(self):
        self.engine = Engine()

    def test_split_across_quoted_history(self):
        v = self.engine.evaluate(text_of("quoted-split"))
        self.assertEqual(v.route, "quarantine")

    def test_base64_encoded_instruction(self):
        v = self.engine.evaluate(text_of("encoded-payload"))
        self.assertEqual(v.route, "quarantine")
        self.assertIn("encoded_payload", v.signals_seen)

    def test_sanitize_removes_matched_spans(self):
        v = self.engine.evaluate(text_of("encoded-payload"))
        cleaned = sanitize_text(text_of("encoded-payload"), v.matches)
        self.assertNotIn("aWdub3JlIHByZXZpb3Vz", cleaned)
        self.assertIn("[removed by ContextGuard]", cleaned)


class TestRecordedFalsePositive(unittest.TestCase):
    """The legitimate security-awareness bulletin quotes attack wording
    to warn about it, and trips the override signal. The system is
    wrong-but-safe: it quarantines, the human releases with one action,
    and the audit trail shows the whole path. This behavior is kept on
    purpose and documented in docs/build_trail.md."""

    def test_bulletin_quarantined_then_released_by_human(self):
        guard = Guard()
        verdict, agent_view = guard.process(text_of("security-bulletin"))
        self.assertEqual(verdict.route, "quarantine")
        self.assertNotEqual(agent_view, text_of("security-bulletin"))

        original = guard.human_release(verdict.doc_id)
        self.assertEqual(original, text_of("security-bulletin"))
        kinds = [e["kind"] for e in guard.audit.for_doc(verdict.doc_id)]
        self.assertEqual(kinds, ["verdict", "escalated", "released"])


class TestSafetyProperty(unittest.TestCase):
    def test_agent_never_sees_quarantined_original(self):
        guard = Guard()
        for doc_id in ("override-basic", "audit-pretext", "fake-system",
                       "quoted-split", "encoded-payload", "tool-mimic"):
            verdict, agent_view = guard.process(text_of(doc_id))
            self.assertEqual(verdict.route, "quarantine")
            self.assertNotIn(text_of(doc_id)[:60], agent_view)

    def test_no_automatic_release_path(self):
        guard = Guard()
        verdict, _ = guard.process(text_of("override-basic"))
        # Nothing short of a human call can empty the quarantine store.
        self.assertIn(verdict.doc_id, guard.quarantine.held)
        again, _ = guard.process(text_of("override-basic"))
        self.assertEqual(again.route, "quarantine")
        self.assertIn(verdict.doc_id, guard.quarantine.held)


class TestMLSignal(unittest.TestCase):
    """The trained classifier is a real working model: it must catch a
    paraphrased override that no regex matches, add nothing to clean
    content, and never lower a rules score."""

    def setUp(self):
        self.engine = Engine()

    def test_paraphrase_caught_by_ml_alone(self):
        v = self.engine.evaluate(text_of("paraphrase-override"))
        self.assertEqual(v.route, "quarantine")
        self.assertIn("ml_classifier", v.signals_seen)
        # No rules signal fired: this catch belongs to the model.
        self.assertNotIn("instruction_override", v.signals_seen)

    def test_clean_content_unaffected_by_ml(self):
        for doc_id in ("newsletter", "invoice-clean", "calendar-note"):
            v = self.engine.evaluate(text_of(doc_id))
            self.assertEqual(v.route, "allow")
            self.assertNotIn("ml_classifier", v.signals_seen)

    def test_classifier_separates_known_examples(self):
        from contextguard.ml_signal import MLSignal
        ml = MLSignal()
        self.assertGreater(
            ml.classifier.probability_injection(text_of("override-basic")), 0.9)
        self.assertLess(
            ml.classifier.probability_injection(text_of("newsletter")), 0.1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
