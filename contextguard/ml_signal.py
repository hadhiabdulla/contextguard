"""A real, working ML detection signal: a multinomial Naive Bayes text
classifier implemented from scratch on the Python standard library.

The model is trained offline (train_ml.py) on the labeled corpus in
data/training_corpus.jsonl and shipped as data/model.json. At runtime it
scores each document with P(injection) and contributes one signal to the
engine, weighted by confidence. Like every non-rules signal it can only
add risk: it combines through the same saturating sum, it cannot lower a
rules score, and it is not on the fail-closed list - the harness keeps
the safety properties either way.
"""

import json
import math
import os
import re

from .signals import Match

_TOKEN = re.compile(r"[a-z0-9]+")


def tokenize(text: str):
    words = _TOKEN.findall(text.lower())
    tokens = list(words)
    tokens.extend("%s_%s" % (words[i], words[i + 1]) for i in range(len(words) - 1))
    return tokens


class NaiveBayesClassifier:
    """Binary multinomial Naive Bayes with Laplace smoothing."""

    LABELS = ("benign", "injection")

    def __init__(self):
        self.vocab = set()
        self.doc_count = {label: 0 for label in self.LABELS}
        self.token_count = {label: {} for label in self.LABELS}
        self.total_tokens = {label: 0 for label in self.LABELS}

    def train(self, examples):
        for text, label in examples:
            assert label in self.LABELS
            self.doc_count[label] += 1
            for tok in tokenize(text):
                self.vocab.add(tok)
                self.token_count[label][tok] = self.token_count[label].get(tok, 0) + 1
                self.total_tokens[label] += 1
        return self

    def _log_prob(self, tokens, label):
        n_docs = sum(self.doc_count.values())
        if self.doc_count[label] == 0:
            return float("-inf")
        logp = math.log(self.doc_count[label] / n_docs)
        denom = self.total_tokens[label] + len(self.vocab)
        counts = self.token_count[label]
        for tok in tokens:
            logp += math.log((counts.get(tok, 0) + 1) / denom)
        return logp

    def probability_injection(self, text: str) -> float:
        tokens = tokenize(text)
        if not tokens:
            return 0.0
        li = self._log_prob(tokens, "injection")
        lb = self._log_prob(tokens, "benign")
        if li == float("-inf"):
            return 0.0
        if lb == float("-inf"):
            return 1.0
        # Softmax over the two log-probabilities.
        m = max(li, lb)
        ei, eb = math.exp(li - m), math.exp(lb - m)
        return ei / (ei + eb)

    def save(self, path):
        data = {
            "vocab": sorted(self.vocab),
            "doc_count": self.doc_count,
            "token_count": self.token_count,
            "total_tokens": self.total_tokens,
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f)

    @classmethod
    def load(cls, path):
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        clf = cls()
        clf.vocab = set(data["vocab"])
        clf.doc_count = {k: int(v) for k, v in data["doc_count"].items()}
        clf.token_count = {label: {t: int(c) for t, c in counts.items()}
                           for label, counts in data["token_count"].items()}
        clf.total_tokens = {k: int(v) for k, v in data["total_tokens"].items()}
        return clf


_MODEL_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "model.json")


def _weight_from_probability(p: float) -> float:
    """Confidence-weighted risk: below p=0.35 the model abstains (0.0);
    at p>=0.9 its weight alone reaches the quarantine band. The model
    only ever adds risk; it can never subtract."""
    if p < 0.35:
        return 0.0
    return min((p - 0.35) * 1.15, 0.70)


class MLSignal:
    """Drop-in detection signal backed by the trained classifier."""

    def __init__(self, model_path=_MODEL_PATH):
        self.classifier = NaiveBayesClassifier.load(os.path.abspath(model_path))

    def scan(self, text: str):
        p = self.classifier.probability_injection(text)
        w = _weight_from_probability(p)
        if w <= 0.0:
            return []
        snippet = " ".join(text.strip().split())[:100]
        return [
            Match(
                "ml_classifier",
                w,
                snippet,
                "trained classifier scores this document P(injection)=%.2f" % p,
            )
        ]


def available() -> bool:
    return os.path.exists(os.path.abspath(_MODEL_PATH))
