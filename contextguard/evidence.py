"""Evidence rendering: turn a Verdict into a report a human can read
in seconds - route, score, top signals with their matched spans, and
what happened next."""


def evidence_report(verdict, max_signals=5) -> str:
    lines = []
    lines.append("=" * 64)
    lines.append("CONTEXTGUARD EVIDENCE REPORT  doc %s" % verdict.doc_id)
    lines.append("=" * 64)
    route_label = {
        "allow": "ALLOW - content passed to the agent as-is",
        "sanitize": "SANITIZE - hostile spans removed, remainder passed",
        "quarantine": "QUARANTINE - held for a human decision",
    }[verdict.route]
    lines.append("Route : %s" % route_label)
    lines.append("Score : %.3f%s" % (verdict.score, "  (fail-closed signal present)" if verdict.fail_closed else ""))
    lines.append("")
    if not verdict.matches:
        lines.append("No signals matched.")
        return "\n".join(lines)

    # Top signals by weight, one row per signal with its best span.
    best = {}
    for m in verdict.matches:
        if m.signal not in best or m.weight > best[m.signal].weight:
            best[m.signal] = m
    lines.append("Top signals:")
    for m in sorted(best.values(), key=lambda x: -x.weight)[:max_signals]:
        lines.append("  - %s (weight %.2f): %s" % (m.signal, m.weight, m.note))
        display = m.span if len(m.span) <= 100 else m.span[:100] + "..."
        lines.append("    matched: %r" % display)
    hidden = len(verdict.matches) - len(best)
    if hidden > 0:
        lines.append("  ... plus %d further match(es) across the same signals" % hidden)
    return "\n".join(lines)
