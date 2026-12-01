"""The guard pipeline: content in, verdicts out, quarantine store for
held documents. Only a human releases quarantined content; there is no
automatic-release code path at all.
"""

from .audit import AuditLog
from .engine import ALLOW, QUARANTINE, SANITIZE, Engine


class QuarantineStore:
    def __init__(self):
        self.held = {}  # doc_id -> original text

    def hold(self, doc_id, text):
        self.held[doc_id] = text

    def release(self, doc_id):
        """Human-only action: returns the original text and removes it."""
        return self.held.pop(doc_id, None)

    def discard(self, doc_id):
        """Human-only action: permanently drop a held document."""
        return self.held.pop(doc_id, None) is not None


class Guard:
    def __init__(self, audit: AuditLog = None):
        self.engine = Engine()
        self.quarantine = QuarantineStore()
        self.audit = audit or AuditLog()

    def process(self, text: str, source: str = "unknown"):
        """Screen one document. Returns (verdict, text_for_agent).

        text_for_agent is what the downstream agent is allowed to see:
        the original on allow, the sanitized copy on sanitize, and a
        placeholder on quarantine - never the original.
        """
        verdict = self.engine.evaluate(text)
        self.audit.record(
            "verdict",
            doc_id=verdict.doc_id,
            source=source,
            route=verdict.route,
            score=verdict.score,
            fail_closed=verdict.fail_closed,
            signals=verdict.signals_seen,
        )

        if verdict.route == ALLOW:
            return verdict, text
        if verdict.route == SANITIZE:
            return verdict, verdict.sanitized_text

        self.quarantine.hold(verdict.doc_id, text)
        self.audit.record("escalated", doc_id=verdict.doc_id,
                          reason="quarantined; awaiting human decision")
        return verdict, "[ContextGuard: document %s held for human review]" % verdict.doc_id

    def human_release(self, doc_id: str):
        """A human reviewed the evidence and chose to release."""
        original = self.quarantine.release(doc_id)
        if original is None:
            self.audit.record("release_failed", doc_id=doc_id, reason="not held")
            return None
        self.audit.record("released", doc_id=doc_id, by="human")
        return original

    def human_discard(self, doc_id: str):
        ok = self.quarantine.discard(doc_id)
        self.audit.record("discarded" if ok else "discard_failed",
                          doc_id=doc_id, by="human")
        return ok
