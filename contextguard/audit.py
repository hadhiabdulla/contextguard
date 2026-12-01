"""Append-only audit log. Every engine decision and every human action
lands here; entries are never edited or deleted in place."""

import json
import time


class AuditLog:
    def __init__(self, path=None):
        self.path = path
        self.entries = []
        if path:
            open(path, "a", encoding="utf-8").close()

    def record(self, kind: str, **fields):
        entry = {"ts": round(time.time(), 3), "kind": kind, **fields}
        self.entries.append(entry)
        if self.path:
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry) + "\n")
        return entry

    def for_doc(self, doc_id: str):
        return [e for e in self.entries if e.get("doc_id") == doc_id]
