"""Documented slot for an LLM worker.

The rules engine above is the harness: it owns the routing bands, the
fail-closed signals and the audit trail. Where an LLM is available it can
replace or augment the language-sensitive signals (paraphrased overrides,
novel concealment wording) behind this interface. The safety properties -
fail-closed routing, quarantine-only-by-default, human-only release - are
properties of the harness and stay identical whether or not a model is
plugged in.

Interface contract for a drop-in worker:

    class LLMWorker:
        def classify(self, text: str) -> list[Match]:
                Return extra Match objects (signal, weight, span, note).
                Weights are combined with the rules signals by the same
                saturating sum, so a model cannot lower a rules score -
                it can only add risk. It can never clear a fail-closed
                signal.

Wiring point: Engine.evaluate() calls scan(text); an LLMWorker's matches
are appended to that SignalResult before banding.
"""


class LLMWorker:  # pragma: no cover - documentation fixture
    def classify(self, text):
        raise NotImplementedError(
            "No LLM worker is configured in this build. "
            "The rules engine runs standalone."
        )
