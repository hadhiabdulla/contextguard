# Accountability layer

## What the agent never sees

`Guard.process()` returns the text the downstream agent is allowed to
read. On allow it is the original; on sanitize it is the stripped copy;
on quarantine it is a fixed placeholder. The original of a quarantined
document exists only in the quarantine store until a human acts.
`tests/test_cases.py::TestSafetyProperty` proves the placeholder never
contains the original.

## Audit trail

Every event is an append-only JSON entry (`contextguard/audit.py`):

- `verdict` - doc id, source, route, score, fail-closed flag, signals seen
- `escalated` - a document entered the human review queue
- `released` / `discarded` - a human acted on a held document
- `release_failed` / `discard_failed` - a human action named a document
  that is not held

Entries are never edited or deleted in place; the in-memory list and the
optional on-disk log only grow.

## Evidence reports

`contextguard/evidence.py` renders one report per verdict: route, score,
whether a fail-closed signal fired, and the top signals with the exact
matched spans. The report is what the human reviews before releasing or
discarding - the decision and its evidence stay together.

## The honest failure mode

Fail-closed means ContextGuard's errors are always "the human decides".
The recorded false positive (a legitimate security bulletin held because
it quotes attack wording) costs one human tap to release and leaves a
complete audit trail of the mistake. A miss in the other direction -
hostile content silently reaching the agent - is the failure the design
refuses.
