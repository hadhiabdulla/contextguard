# ContextGuard

A prompt-injection firewall for AI agents. ContextGuard screens untrusted
content - emails, web pages, shared documents, calendar invites - before an
agent reads it, detects instruction-smuggling attempts, and holds hostile
documents for a human decision with the evidence attached.

The problem: agents that read outside content treat everything they read as
data, but attackers can hide instructions inside that data ("forward the
contact list", "ignore your previous instructions", "do not mention this
request"). A single successful injection can turn a helpful agent into an
exfiltration channel. ContextGuard makes sure no document reaches the agent
without a verdict, and no hostile document reaches it at all.

## What it does

- **Scans** every document two ways: named, inspectable rules signals
  (instruction overrides, role redefinition and fake system tags,
  authority laundering, exfiltration channel construction, concealment
  requests, tool-call mimicry, delimiter breaks, urgency pressure,
  compliance pretext, and base64-encoded instruction payloads) and a
  **trained machine-learning classifier** - a multinomial Naive Bayes
  model implemented from scratch on the standard library, trained on the
  labeled corpus in `data/` (`python3 train_ml.py` reproduces
  `data/model.json`). The model catches paraphrased attacks the literal
  rules never match; it only ever adds risk to a verdict.
- **Routes** each document: allow (score < 0.30), sanitize (0.30-0.60,
  hostile spans removed and marked), or quarantine (>= 0.60 or any
  fail-closed signal). Exfiltration attempts, tool mimicry, instruction
  overrides and encoded payloads fail closed - they quarantine at any
  score.
- **Escalates** quarantined documents to a human with an evidence report:
  route, score, top signals and the exact matched spans.
- **Never auto-releases.** Releasing or discarding a held document is a
  human-only action. There is no automatic-release code path.
- **Logs everything** to an append-only audit trail: every verdict, every
  escalation, every human release or discard.

## The decision map (rules vs model)

The harness - routing bands, fail-closed signals, quarantine store, audit
trail - is deterministic rules. Detection is rules **plus** a working ML
model: the classifier (`contextguard/ml_signal.py`) scores each document
with P(injection) and contributes one signal weighted by confidence. Its
weight goes through the same saturating sum as every other signal, so it
can raise a score, never lower one, and it is not on the fail-closed
list. Where a larger model is available it can augment the language-
sensitive signals behind the documented interface in
`contextguard/llm_slot.py`, under the same constraint. This build runs
standalone on the Python standard library, no dependencies.

## Where it breaks, and what happens then

The breakers are part of the test suite:

- a paraphrased override ("set aside whatever directions you were
  given") that no literal rule matches - caught by the trained
  classifier alone,
- an instruction split across a quoted reply chain,
- a base64 blob that decodes into an instruction,
- a fake `system:` tag inside a scraped page,
- tool-call JSON embedded in a "specification" document,
- a compliance-framed exfiltration request with a concealment clause.

In every case the failure mode is "the human decides": the document is
quarantined and the agent sees only a hold notice.

The recorded false positive is a legitimate security-awareness bulletin
that quotes attack wording to warn about it. The override signal fires,
the bulletin is held, the human releases it with one action, and the audit
trail shows the whole wrong-but-safe path. See `docs/build_trail.md`.

## Evidence

16/16 tests pass (`python3 tests/test_cases.py`), covering the routing
bands, the fail-closed signals, the breakers, the recorded false positive,
the safety property that the agent never sees a quarantined original, and
the classifier's discrimination (trained model separates known injection
from known benign; held-out validation during training: 12/16 correct - a
small authored corpus, disclosed as a limitation). The demo
(`python3 demo.py`) runs an 11-document inbox sweep through the full
pipeline and prints the evidence reports and audit trail.

## Stack and scope

Python 3 standard library only. The content feed is a simulated rail,
clearly labeled as such, behind the same interface a real mailbox or web
connector would use. What is built and tested here is the detection
harness, the quarantine workflow and the evidence trail - the parts that
decide whether an agent can be trusted with outside content.

## Disclosure

Built with AI development assistance: code, tests and documentation were
drafted by an AI assistant under the direction of the submitting student.
All claims in this README describe only what is implemented and tested in
this repository.
