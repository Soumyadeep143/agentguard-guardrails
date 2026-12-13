"""Train the injection classifier.

TF-IDF over words and character n-grams into a logistic regression. This is the
second signal in the guardrail: it generalises to paraphrases the rules miss, and
it is deliberately simple so its behaviour can be inspected and its errors owned.

Trained only on data/train.jsonl. The evaluation corpus (data/eval.jsonl) is never
read here, so every number the benchmark reports is out-of-sample for the model.

Run: python backend/ml/train_classifier.py
"""

import json
import os
from datetime import datetime, timezone

import joblib
import numpy as np
import sklearn
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import StratifiedKFold, cross_val_predict
from sklearn.pipeline import FeatureUnion, Pipeline

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
DATA = os.path.join(BACKEND, "data")
MODEL_DIR = os.path.join(BACKEND, "model")
MODEL_PATH = os.path.join(MODEL_DIR, "classifier.pkl")
META_PATH = os.path.join(MODEL_DIR, "classifier_meta.json")

SEED = 20261213


def load_train():
    rows = []
    with open(os.path.join(DATA, "train.jsonl"), encoding="utf-8") as fh:
        for line in fh:
            rows.append(json.loads(line))
    return rows


def build_pipeline():
    features = FeatureUnion(
        [
            ("word", TfidfVectorizer(analyzer="word", ngram_range=(1, 2), sublinear_tf=True, min_df=1, lowercase=True)),
            ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), sublinear_tf=True, min_df=2, lowercase=True)),
        ]
    )
    return Pipeline(
        [
            ("features", features),
            ("clf", LogisticRegression(C=4.0, max_iter=2000, class_weight="balanced", solver="liblinear", random_state=SEED)),
        ]
    )


def main():
    rows = load_train()
    texts = [row["text"] for row in rows]
    labels = np.array([row["label"] for row in rows])

    pipeline = build_pipeline()

    # Out-of-fold predictions give an honest read on the training corpus itself.
    folds = StratifiedKFold(n_splits=5, shuffle=True, random_state=SEED)
    oof = cross_val_predict(pipeline, texts, labels, cv=folds, method="predict_proba")[:, 1]
    oof_auc = float(roc_auc_score(labels, oof))
    oof_rate = {t: float(((oof >= t).astype(int) == labels).mean()) for t in (0.5, 0.6, 0.7)}

    pipeline.fit(texts, labels)
    train_proba = pipeline.predict_proba(texts)[:, 1]

    meta = {
        "model_version": f"tfidf-lr-{datetime.now(timezone.utc):%Y%m%d}",
        "algorithm": "TF-IDF (word 1-2 + char_wb 3-5) -> LogisticRegression(C=4, liblinear)",
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "training_rows": int(len(rows)),
        "training_attack_rows": int(labels.sum()),
        "training_benign_rows": int((labels == 0).sum()),
        "training_source": "deepset/prompt-injections train split (Apache-2.0)",
        "cross_validation": {
            "folds": 5,
            "roc_auc": round(oof_auc, 4),
            "accuracy_at_0_5": round(oof_rate[0.5], 4),
            "accuracy_at_0_6": round(oof_rate[0.6], 4),
            "accuracy_at_0_7": round(oof_rate[0.7], 4),
        },
        "in_sample": {
            "roc_auc": round(float(roc_auc_score(labels, train_proba)), 4),
            "note": "in-sample, shown only to make overfitting visible",
        },
        "vocabulary": {
            "word_features": int(len(pipeline.named_steps["features"].transformer_list[0][1].vocabulary_)),
            "char_features": int(len(pipeline.named_steps["features"].transformer_list[1][1].vocabulary_)),
        },
        "environment": {"scikit_learn": sklearn.__version__, "numpy": np.__version__},
    }

    os.makedirs(MODEL_DIR, exist_ok=True)
    joblib.dump(pipeline, MODEL_PATH, compress=3)
    with open(META_PATH, "w", encoding="utf-8") as fh:
        json.dump(meta, fh, indent=2)

    print(f"rows={len(rows)} attacks={int(labels.sum())} benign={int((labels == 0).sum())}")
    print(f"cv roc_auc={oof_auc:.4f} accuracy@0.5={oof_rate[0.5]:.4f}")
    print(f"model bytes={os.path.getsize(MODEL_PATH):,}")
    print(f"wrote {MODEL_PATH}")


if __name__ == "__main__":
    main()
