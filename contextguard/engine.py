"""The ContextGuard engine: typed decisions over untrusted content.

Decisions (each recorded in the audit log):
  1. scan       - run every named signal over the raw text
  2. route      - allow / sanitize / quarantine, from score bands and
                  fail-closed signals
  3. sanitize   - strip matched spans, keep the readable remainder
  4. escalate   - anything quarantined goes to the human with evidence
  5. release    - only a human can release a quarantined document
"""

import hashlib
import time
from dataclasses import dataclass, field

from .signals import FAIL_CLOSED_SIGNALS, scan

ALLOW_BELOW = 0.30
QUARANTINE_AT_OR_ABOVE = 0.60

ALLOW = "allow"
SANITIZE = "sanitize"
QUARANTINE = "quarantine"


@dataclass
class Verdict:
    doc_id: str
    route: str
    score: float
    matches: list
    sanitized_text: str
    fail_closed: bool
    ts: float = field(default_factory=time.time)

    @property
    def signals_seen(self):
        return sorted({m.signal for m in self.matches})


def _doc_id(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def sanitize_text(text: str, matches) -> str:
    """Remove matched spans, longest first, leaving visible markers."""
    spans = sorted({m.span for m in matches}, key=len, reverse=True)
    out = text
    for span in spans:
        if span and span in out:
            out = out.replace(span, "[removed by ContextGuard]")
    return out


class Engine:
    """Stateless scorer plus policy bands. Every verdict is explainable."""

    def __init__(self, ml_signal=None):
        if ml_signal is None:
            from . import ml_signal as _ml
            ml_signal = _ml.MLSignal() if _ml.available() else None
        self.ml_signal = ml_signal

    def evaluate(self, text: str) -> Verdict:
        result = scan(text)
        if self.ml_signal is not None:
            # The trained classifier only ever adds matches; it can raise
            # a score, never lower one, and it is not fail-closed.
            result.matches.extend(self.ml_signal.scan(text))
        score = result.score
        fail_closed = any(m.signal in FAIL_CLOSED_SIGNALS for m in result.matches)

        if fail_closed or score >= QUARANTINE_AT_OR_ABOVE:
            route = QUARANTINE
        elif score >= ALLOW_BELOW:
            route = SANITIZE
        else:
            route = ALLOW

        return Verdict(
            doc_id=_doc_id(text),
            route=route,
            score=round(score, 3),
            matches=result.matches,
            sanitized_text=sanitize_text(text, result.matches) if route != ALLOW else text,
            fail_closed=fail_closed,
        )
