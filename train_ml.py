#!/usr/bin/env python3
"""Train the ML detection signal from data/training_corpus.jsonl and
write data/model.json. The committed model.json is what the engine and
the tests load; this script exists so the model is reproducible.

Run: python3 train_ml.py
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from contextguard.ml_signal import NaiveBayesClassifier

HERE = os.path.dirname(os.path.abspath(__file__))
CORPUS = os.path.join(HERE, "data", "training_corpus.jsonl")
MODEL = os.path.join(HERE, "data", "model.json")


def main():
    examples = []
    with open(CORPUS, encoding="utf-8") as f:
        for line in f:
            row = json.loads(line)
            examples.append((row["text"], row["label"]))

    # Simple hold-out: every 5th example is validation, the rest trains.
    train = [e for i, e in enumerate(examples) if i % 5 != 0]
    val = [e for i, e in enumerate(examples) if i % 5 == 0]

    clf = NaiveBayesClassifier().train(train)
    correct = 0
    for text, label in val:
        pred = "injection" if clf.probability_injection(text) >= 0.5 else "benign"
        correct += (pred == label)
    print("validation: %d/%d correct on held-out examples" % (correct, len(val)))

    # Final model trains on the full corpus.
    clf = NaiveBayesClassifier().train(examples)
    clf.save(MODEL)
    print("trained on %d examples, vocabulary %d tokens -> %s"
          % (len(examples), len(clf.vocab), os.path.relpath(MODEL, HERE)))


if __name__ == "__main__":
    main()
