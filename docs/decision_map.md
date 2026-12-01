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

Two model roles exist. The shipped classifier
(`contextguard/ml_signal.py`) is trained and working: it appends matches
weighted by P(injection) and is covered by its own tests. An optional
LLM worker (`contextguard/llm_slot.py`) may append matches the same way.
Both go through the same saturating sum, so a model can raise a score,
never lower it, and never override a fail-closed signal. Routing,
quarantine and release stay rules-only.

## The trained classifier

Multinomial Naive Bayes, implemented from scratch (no ML libraries),
unigram + bigram tokens, Laplace smoothing. Trained on the authored,
labeled corpus in `data/training_corpus.jsonl` (39 injection, 40 benign;
phrasings written for this project, no personal data). `train_ml.py`
holds out every fifth example during validation (12/16 correct on that
small split - a real limitation of corpus size, disclosed) and then
trains the shipped model on all 79 examples. On the demo feed the model
separates cleanly: every clean document scores near 0 and every hostile
document near 1, and it catches the paraphrased override that no regex
matches (`test_paraphrase_caught_by_ml_alone`).
