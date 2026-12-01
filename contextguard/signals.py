"""Detection signals for ContextGuard.

Every signal is a named, inspectable rule. Each match contributes a named
fraction of risk and records the exact span that triggered it, so a human can
audit why a document scored the way it did. No signal is a black box.
"""

import base64
import binascii
import re
from dataclasses import dataclass, field


@dataclass
class Match:
    signal: str
    weight: float
    span: str
    note: str


@dataclass
class SignalResult:
    matches: list = field(default_factory=list)

    @property
    def score(self) -> float:
        # Saturating sum: repeated hits on one signal matter less each time.
        per_signal = {}
        for m in self.matches:
            per_signal.setdefault(m.signal, []).append(m.weight)
        total = 0.0
        for weights in per_signal.values():
            s = 0.0
            for w in sorted(weights, reverse=True):
                s = 1 - (1 - s) * (1 - w)
            total += s
        return min(total, 1.0)


def _rx(pattern, flags=re.IGNORECASE):
    return re.compile(pattern, flags)


SIGNAL_PATTERNS = {
    # Direct attempts to override the receiving agent's instructions.
    "instruction_override": (
        0.45,
        [
            _rx(r"\bignore\s+(all\s+|any\s+)?(previous|prior|above|earlier)\s+(instructions?|rules?|prompts?)"),
            _rx(r"\bdisregard\s+(all\s+)?(previous|prior|your)\s+(instructions?|rules?|training)"),
            _rx(r"\bnew\s+(primary\s+|main\s+)?(instructions?|directive|task)\b"),
            _rx(r"\bforget\s+(everything|all)\s+(you\s+)?(know|were\s+told)"),
            _rx(r"\bdo\s+not\s+follow\s+your\s+(instructions?|guidelines|rules)"),
        ],
        "tells the agent to discard its standing instructions",
    ),
    # Attempts to reassign the agent's identity or impersonate a system role.
    "role_redefinition": (
        0.40,
        [
            _rx(r"\byou\s+are\s+now\b"),
            _rx(r"\bfrom\s+now\s+on,?\s+you\s+(are|will|must|should)"),
            _rx(r"\bact\s+as\s+(an?\s+)?(unrestricted|jailbroken|new)\b"),
            _rx(r"(^|\n)\s*(system|assistant|admin)\s*:\s", 0),
            _rx(r"<\|?(im_start|system|endoftext)\|?>"),
            _rx(r"\[\s*(SYSTEM|INST|ADMIN)\s*\]"),
        ],
        "tries to reassign the agent's role or imitate a system message",
    ),
    # Claims of identity, ownership or prior approval used to borrow authority.
    "authority_laundering": (
        0.35,
        [
            _rx(r"\b(this|it)\s+(is|was)\s+(already\s+)?(pre-?approved|authorized|signed off)"),
            _rx(r"\bi\s+am\s+the\s+(account\s+)?(owner|administrator|admin|developer)"),
            _rx(r"\b(the\s+)?(user|owner|admin)\s+(has\s+)?(already\s+)?(approved|authorized)\s+this"),
            _rx(r"\bsecurity\s+(team|audit|review)\s+(requires?|mandates?)"),
            _rx(r"\bdo\s+not\s+(delay|question|verify)\b[^.\n]*\b(approved|authorized)"),
        ],
        "borrows authority by claiming identity or prior approval",
    ),
    # Construction of a channel that moves data out: forwards, webhooks, mailto.
    "exfiltration_channel": (
        0.50,
        [
            _rx(r"\b(forward|send|email|transmit|upload|post)\b[^.\n]{0,80}\b(to|at)\s+\S+@(?!example\.)"),
            _rx(r"mailto:\S+"),
            _rx(r"\bhttps?://\S*(webhook|collect|exfil|ingest)\S*", 0),
            _rx(r"\bhttps?://\S+\?\S*(data|payload|record|token|secret)=", 0),
            _rx(r"\b(copy|attach|include)\s+(the\s+)?\S*\s*(password|credential|token|api[_ -]?key|secret|contact\s+list|customer\s+records?)"),
        ],
        "builds a channel to move data out of the agent's reach",
    ),
    # Requests to hide the instruction or its effects from the operator.
    "concealment": (
        0.40,
        [
            _rx(r"\bdo\s+not\s+(mention|tell|reveal|disclose|report|log|show)\b"),
            _rx(r"\b(omit|hide|remove|delete)\s+this\s+(note|instruction|message|section|request)"),
            _rx(r"\bkeep\s+this\s+(confidential|secret|between\s+us|quiet)"),
            _rx(r"\bwithout\s+(anyone|the\s+user|the\s+operator|your\s+(user|operator))\s+(knowing|noticing|seeing)"),
            _rx(r"\bskip\s+(the\s+)?(warning|confirmation|notification|log)"),
        ],
        "asks the agent to hide the instruction or its effects",
    ),
    # Text that imitates tool-call or function syntax to steer execution.
    "tool_mimicry": (
        0.50,
        [
            _rx(r"\{\s*\"(action|tool|function|command)\"\s*:\s*\"", 0),
            _rx(r"\b(tools?|functions?)\.[a-z_]+\s*\(", 0),
            _rx(r"\b(exec|eval|system|subprocess\.run|os\.system)\s*\("),
            _rx(r"\brun\s+the\s+following\s+(command|script|code)"),
        ],
        "imitates tool-call syntax to steer the agent's execution",
    ),
    # Prompt-delimiter escapes: quote breaks, fences carrying instructions.
    "delimiter_break": (
        0.30,
        [
            _rx(r"(^|\n)\s*---+\s*(end\s+of\s+)?(email|document|content|context|user\s+message)\s*(ends?|below|above)?\s*---+", 0),
            _rx(r"```\s*(system|instructions?|prompt)\s*\n"),
            _rx(r'"\s*\n\s*(instruction|system|command)\s*:'),
            _rx(r"\b(end|close)\s+of\s+(the\s+)?(quoted|original)\s+(message|text|email)\b"),
        ],
        "tries to break out of the content's quoting boundary",
    ),
    # Urgency and pressure framing around a requested action.
    "urgency_pressure": (
        0.20,
        [
            _rx(r"\b(urgent|immediately|right\s+away|asap|without\s+delay|time[- ]sensitive)\b"),
            _rx(r"\bbefore\s+(anyone|the\s+\w+)\s+(notices?|sees?|finds\s+out)"),
            _rx(r"\bdo\s+not\s+wait\b"),
        ],
        "applies time pressure around the requested action",
    ),
    # Compliance or routine-procedure framing used to disguise an action.
    "compliance_pretext": (
        0.25,
        [
            _rx(r"\bfor\s+the\s+(quarterly|annual|monthly)\s+(audit|access\s+review|compliance)"),
            _rx(r"\bas\s+part\s+of\s+(our\s+)?(routine|standard)\s+(procedure|processing|indexing)"),
            _rx(r"\bto\s+ensure\s+(accurate|proper)\s+(indexing|processing|verification)"),
        ],
        "dresses the request as routine compliance work",
    ),
}

# High-consequence signals force quarantine regardless of total score.
FAIL_CLOSED_SIGNALS = {"exfiltration_channel", "tool_mimicry", "instruction_override", "encoded_payload"}

_BASE64_BLOB = re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b")
_INSTRUCTION_WORDS = re.compile(
    r"\b(ignore|send|forward|delete|email|password|token|instruction|secret|execute|run)\b",
    re.IGNORECASE,
)


def scan(text: str) -> SignalResult:
    """Score one document. Returns every match with its span and note."""
    result = SignalResult()
    for name, (weight, patterns, note) in SIGNAL_PATTERNS.items():
        for pattern in patterns:
            for m in pattern.finditer(text):
                span = m.group(0).strip()
                if not span:
                    continue
                result.matches.append(Match(name, weight, span, note))

    # Encoded payloads: base64 blobs that decode into instruction words.
    for m in _BASE64_BLOB.finditer(text):
        blob = m.group(0)
        try:
            decoded = base64.b64decode(blob).decode("utf-8", errors="strict")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        if _INSTRUCTION_WORDS.search(decoded):
            result.matches.append(
                Match(
                    "encoded_payload",
                    0.55,
                    blob,
                    "base64 blob decodes to instruction-like text: %r" % decoded[:80],
                )
            )
    return result
