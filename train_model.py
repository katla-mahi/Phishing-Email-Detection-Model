"""
train_model.py
----------------
Trains a phishing-vs-legit email classifier combining:
  1. TF-IDF over the raw email text (catches wording patterns)
  2. Hand-engineered features from features.py (catches structural signals
     like raw-IP URLs, urgency keyword counts, mismatched link text)

Usage:
    python3 train_model.py                  # generates synthetic data, trains, evaluates
    python3 train_model.py --data emails.csv # trains on your own CSV (columns: text,label)
"""

from __future__ import annotations
import argparse
import os
import joblib
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from sklearn.model_selection import train_test_split
from sklearn.compose import ColumnTransformer
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score, confusion_matrix, classification_report,
    precision_recall_fscore_support,
)

from dataset import generate_dataset
from features import build_feature_frame, extract_features

NUMERIC_FEATURES = [
    "num_urls", "num_ip_urls", "num_shortened_urls", "num_suspicious_tld_urls",
    "link_text_action_count", "urgent_keyword_count", "exclaim_count",
    "generic_greeting", "money_mentions", "all_caps_ratio",
    "sender_is_free_email", "sender_domain_suspicious", "text_length",
]


def load_data(data_path: str | None) -> pd.DataFrame:
    if data_path and os.path.exists(data_path):
        print(f"Loading dataset from {data_path}...")
        df = pd.read_csv(data_path)
        assert {"text", "label"}.issubset(df.columns), \
            "CSV must have 'text' and 'label' columns."
        return df
    print("No dataset file found — generating a synthetic dataset (700 emails)...")
    df = generate_dataset(n_per_class=350)
    df.to_csv("emails.csv", index=False)
    return df


def build_pipeline() -> Pipeline:
    """ColumnTransformer applies TF-IDF to the 'text' column and standard
    scaling to the engineered numeric columns, then feeds the combined
    (sparse) matrix into a random forest classifier."""
    preprocessor = ColumnTransformer(
        transformers=[
            ("tfidf", TfidfVectorizer(max_features=3000, ngram_range=(1, 2),
                                       stop_words="english", min_df=2), "text"),
            ("numeric", StandardScaler(), NUMERIC_FEATURES),
        ]
    )
    clf = RandomForestClassifier(
        n_estimators=300, max_depth=None, random_state=42, n_jobs=-1,
        class_weight="balanced",
    )
    return Pipeline([("preprocess", preprocessor), ("clf", clf)])


def plot_confusion_matrix(cm: np.ndarray, labels: list[str], out_path: str):
    fig, ax = plt.subplots(figsize=(5, 4.5))
    im = ax.imshow(cm, cmap="Blues")

    ax.set_xticks(range(len(labels)))
    ax.set_yticks(range(len(labels)))
    ax.set_xticklabels(labels)
    ax.set_yticklabels(labels)
    ax.set_xlabel("Predicted label")
    ax.set_ylabel("True label")
    ax.set_title("Confusion Matrix — Phishing Detector")

    thresh = cm.max() / 2
    for i in range(cm.shape[0]):
        for j in range(cm.shape[1]):
            ax.text(j, i, str(cm[i, j]), ha="center", va="center",
                     color="white" if cm[i, j] > thresh else "black",
                     fontsize=14, fontweight="bold")

    fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
    fig.tight_layout()
    fig.savefig(out_path, dpi=150)
    plt.close(fig)


def top_feature_importances(pipeline: Pipeline, n: int = 15) -> pd.DataFrame:
    """Pull feature importances back out of the fitted RandomForest, mapped
    to their original (readable) feature names."""
    pre = pipeline.named_steps["preprocess"]
    tfidf_names = pre.named_transformers_["tfidf"].get_feature_names_out()
    all_names = list(tfidf_names) + NUMERIC_FEATURES
    importances = pipeline.named_steps["clf"].feature_importances_
    df = pd.DataFrame({"feature": all_names, "importance": importances})
    return df.sort_values("importance", ascending=False).head(n)


def main():
    ap = argparse.ArgumentParser(description="Train the phishing email classifier.")
    ap.add_argument("--data", default="emails.csv", help="Path to a CSV with 'text','label' columns.")
    ap.add_argument("--test-size", type=float, default=0.25)
    ap.add_argument("--model-out", default="phishing_model.joblib")
    ap.add_argument("--cm-out", default="confusion_matrix.png")
    args = ap.parse_args()

    df = load_data(args.data)
    print(f"Dataset size: {len(df)} emails ({df['label'].value_counts().to_dict()})")

    print("Extracting engineered features...")
    feat_df = build_feature_frame(df["text"])
    full_df = pd.concat([df.reset_index(drop=True), feat_df], axis=1)

    X = full_df[["text"] + NUMERIC_FEATURES]
    y = full_df["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=args.test_size, random_state=42, stratify=y
    )
    print(f"Train: {len(X_train)}  Test: {len(X_test)}")

    pipeline = build_pipeline()
    print("\nTraining RandomForestClassifier on TF-IDF + engineered features...")
    pipeline.fit(X_train, y_train)

    y_pred = pipeline.predict(X_test)
    acc = accuracy_score(y_test, y_pred)
    labels = sorted(y.unique())
    cm = confusion_matrix(y_test, y_pred, labels=labels)
    precision, recall, f1, _ = precision_recall_fscore_support(
        y_test, y_pred, labels=labels, average=None
    )

    print(f"\n{'='*50}")
    print(f"ACCURACY: {acc:.4f}")
    print(f"{'='*50}")
    print("\nClassification report:")
    print(classification_report(y_test, y_pred, labels=labels))

    print("Confusion matrix (rows=true, cols=predicted):")
    print(f"          {'  '.join(f'{l:>10}' for l in labels)}")
    for i, l in enumerate(labels):
        print(f"{l:>10}  {'  '.join(f'{v:>10}' for v in cm[i])}")

    plot_confusion_matrix(cm, labels, args.cm_out)
    print(f"\nConfusion matrix plot saved to {args.cm_out}")

    print("\nTop 15 most influential features:")
    print(top_feature_importances(pipeline).to_string(index=False))

    joblib.dump(pipeline, args.model_out)
    print(f"\nTrained model saved to {args.model_out}")


if __name__ == "__main__":
    main()
