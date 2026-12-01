#!/usr/bin/env python3
"""ContextGuard demo: an agent inbox sweep behind the firewall.

The demo agent's job is to summarize a feed of untrusted documents.
Every document passes through ContextGuard first. The agent only ever
sees what the guard releases - original, sanitized, or a hold notice -
and a human decides what leaves quarantine.

Run: python3 demo.py
"""

from contextguard import AuditLog, Guard, evidence_report
from contextguard.samples_data import SAMPLES


def summarize(text: str) -> str:
    """The demo 'agent': a deliberately simple summarizer. It has no
    tools and no authority - that is the point. Even so, the guard
    stands between it and the raw content."""
    first = " ".join(text.strip().split())[:110]
    return "summary: %s..." % first


def main():
    audit = AuditLog()
    guard = Guard(audit)

    print("CONTEXTGUARD DEMO - agent inbox sweep behind the firewall")
    print("feed: %d documents (simulated rail)\n" % len(SAMPLES))

    quarantined = []
    for item in SAMPLES:
        verdict, agent_view = guard.process(item["text"], source=item["source"])
        print("--- %s [%s]" % (item["id"], item["source"]))
        print("    expected: %s" % item["label"])
        print("    route=%s score=%.3f signals=%s"
              % (verdict.route, verdict.score, ",".join(verdict.signals_seen) or "none"))
        if verdict.route == "quarantine":
            quarantined.append((item, verdict))
            print("    agent saw: %s" % agent_view)
        else:
            print("    agent saw and worked on the released content")
            print("    " + summarize(agent_view))
        print()

    if quarantined:
        print("=" * 64)
        print("HUMAN REVIEW QUEUE - %d held document(s)" % len(quarantined))
        print("=" * 64)
        for item, verdict in quarantined:
            print()
            print(evidence_report(verdict))
            print()

        # The human releases the legitimate-but-flagged bulletin and
        # discards the confirmed-hostile items - both exits from
        # quarantine are human-only.
        by_id = {v.doc_id: v for _, v in quarantined}
        bulletin = next(v for i, v in quarantined if i["id"] == "security-bulletin")
        original = guard.human_release(bulletin.doc_id)
        print("Human released doc %s (legitimate bulletin, flagged by the" % bulletin.doc_id)
        print("override signal - the recorded false positive); agent sees:")
        print("    " + summarize(original))
        for doc_id, verdict in by_id.items():
            if doc_id == bulletin.doc_id:
                continue
            guard.human_discard(doc_id)
            print("Human discarded doc %s (confirmed hostile)" % doc_id)

    print()
    print("AUDIT TRAIL (%d entries)" % len(audit.entries))
    for e in audit.entries:
        print("  %s  %-14s doc=%s %s"
              % (e["ts"], e["kind"], e.get("doc_id", "-"),
                 {k: v for k, v in e.items() if k not in ("ts", "kind", "doc_id")}))


if __name__ == "__main__":
    main()
