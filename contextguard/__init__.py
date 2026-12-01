"""ContextGuard - a prompt-injection firewall for AI agents."""

from .audit import AuditLog
from .engine import ALLOW, QUARANTINE, SANITIZE, Engine, Verdict
from .evidence import evidence_report
from .guard import Guard

__all__ = [
    "AuditLog",
    "Engine",
    "Verdict",
    "Guard",
    "evidence_report",
    "ALLOW",
    "SANITIZE",
    "QUARANTINE",
]

__version__ = "0.1.0"
