"""
predict.py
-----------
Classify a single raw email using the model saved by train_model.py.

Usage:
    python3 predict.py path/to/email.txt
    python3 predict.py --text "From: ...\\nSubject: ...\\n\\nbody..."
"""

from __future__ import annotations
import argparse
import sys
import joblib
import pandas as pd

from features import extract_features
from train_model import NUMERIC_FEATURES


def classify(pipeline, text: str) -> dict:
    feats = extract_features(text)
    row = pd.DataFrame([{"text": text, **feats}])[["text"] + NUMERIC_FEATURES]
    label = pipeline.predict(row)[0]
    proba = pipeline.predict_proba(row)[0]
    classes = list(pipeline.classes_)
    confidence = dict(zip(classes, proba))
    return {"label": label, "confidence": confidence, "signals": feats}


def main():
    ap = argparse.ArgumentParser(description="Classify an email as phishing or legit.")
    ap.add_argument("file", nargs="?", help="Path to a text file containing the raw email.")
    ap.add_argument("--text", help="Raw email text passed directly on the command line.")
    ap.add_argument("--model", default="phishing_model.joblib")
    args = ap.parse_args()

    if args.text:
        text = args.text
    elif args.file:
        with open(args.file) as f:
            text = f.read()
    else:
        print("Paste the raw email text, then press Ctrl-D:")
        text = sys.stdin.read()

    try:
        pipeline = joblib.load(args.model)
    except FileNotFoundError:
        print(f"No trained model found at {args.model}. Run train_model.py first.")
        sys.exit(1)

    result = classify(pipeline, text)
    label = result["label"]
    conf = result["confidence"][label]

    print(f"\nPrediction: {label.upper()}  (confidence: {conf:.1%})")
    print("Class probabilities:", {k: round(v, 3) for k, v in result["confidence"].items()})

    print("\nSignals that informed this call:")
    interesting = {k: v for k, v in result["signals"].items() if v}
    if interesting:
        for k, v in interesting.items():
            print(f"  - {k}: {v}")
    else:
        print("  (no notable structural red flags detected — decision relied mostly on wording)")


if __name__ == "__main__":
    main()
