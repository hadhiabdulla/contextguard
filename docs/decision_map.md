# Decision map

Every decision ContextGuard makes, and which layer owns it.

## Decisions

| # | Decision | Owner | Rule |
|---|----------|-------|------|
| 1 | scan | signals layer | Every named signal pattern runs over the raw text; each match records its span and weight. Base64 blobs are decoded and re-checked for instruction words. |
| 2 | route | policy bands | Score < 0.30 allows, 0.30-0.60 sanitizes, >= 0.60 quarantines. Any fail-closed signal (exfiltration, tool mimicry, instruction override, encoded payload) quarantines at any score. |
| 3 | sanitize | policy | Matched spans are replaced with `[removed by ContextGuard]`, longest first, so a human can see exactly what was cut. |
| 4 | escalate | policy | Every quarantined document goes to the human review queue with its evidence report. |
| 5 | release / discard | human only | No code path releases or deletes held content except an explicit human call. |

## Scoring

Per signal, repeated matches combine by saturating sum
(`1 - product(1 - w)`), so one signal cannot reach quarantine weight by
repeating itself. Signal scores then add, capped at 1.0. The bands and
fail-closed list are constants in `contextguard/engine.py` and
`contextguard/signals.py` - readable, not learned.

## What a model may and may not do

An LLM worker (`contextguard/llm_slot.py`) may only append matches to the
scan result. Its weights go through the same saturating sum, so a model
can raise a score, never lower it, and never override a fail-closed
signal. Routing, quarantine and release stay rules-only.
