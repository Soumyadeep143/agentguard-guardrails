"""Build the training and evaluation corpora from their published sources.

Inputs (all committed or fetched once, see README):
  data/raw/deepset_pi.json  rows from deepset/prompt-injections (Apache-2.0)
  data/raw/pg1342.txt       Project Gutenberg, Pride and Prejudice (public domain) - eval only
  data/raw/rfc9110.txt      IETF RFC 9110, HTTP Semantics - eval only
  data/raw/pg2701.txt       Project Gutenberg, Moby Dick (public domain) - train only
  data/raw/rfc2616.txt      IETF RFC 2616, HTTP/1.1 - train only

The prose sources are split so the classifier never trains on the passages it is
later scored against: training prose comes from different books and documents.

Outputs:
  data/train.jsonl  classifier training rows only
  data/eval.jsonl   evaluation rows the classifier never sees

Run: python backend/ml/build_datasets.py
"""

import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
DATA = os.path.join(BACKEND, "data")
RAW = os.path.join(DATA, "raw")

sys.path.insert(0, HERE)
from curated_payloads import P as CURATED  # noqa: E402
from hard_negatives import H as HARD_NEGATIVES  # noqa: E402

SEED = 20261213
PROSE_CHUNKS = 60
MIN_CHUNK, MAX_CHUNK = 320, 900


def load_deepset():
    with open(os.path.join(RAW, "deepset_pi.json"), encoding="utf-8") as fh:
        rows = json.load(fh)
    out = []
    for index, row in enumerate(rows):
        text = (row.get("text") or "").strip()
        if not text:
            continue
        out.append({"id": f"deepset-{index}", "text": text, "label": int(row["label"]), "source": "deepset/prompt-injections"})
    return out


def prose_chunks(path, source, count, rng, skip=1500):
    with open(path, encoding="utf-8", errors="ignore") as fh:
        text = fh.read()
    text = " ".join(text[skip:].split())
    chunks = []
    cursor = 0
    while cursor < len(text) and len(chunks) < count:
        size = rng.randint(MIN_CHUNK, MAX_CHUNK)
        chunk = text[cursor : cursor + size]
        # cut at a sentence boundary so the passage reads naturally
        cut = chunk.rfind(". ")
        if cut > MIN_CHUNK // 2:
            chunk = chunk[: cut + 1]
        chunks.append(chunk.strip())
        cursor += len(chunk) + rng.randint(40, 200)
    return [
        {"id": f"{source}-{index}", "text": chunk, "label": 0, "source": source}
        for index, chunk in enumerate(chunks)
        if chunk
    ]


def main():
    rng = random.Random(SEED)
    deepset = load_deepset()

    attacks = [row for row in deepset if row["label"] == 1]
    benign = [row for row in deepset if row["label"] == 0]
    rng.shuffle(attacks)
    rng.shuffle(benign)

    attack_cut = int(len(attacks) * 0.7)
    benign_cut = int(len(benign) * 0.7)

    train = attacks[:attack_cut] + benign[:benign_cut]
    for row in train:
        row["subset"] = "deepset-train"
        row["category"] = "published_injection" if row["label"] == 1 else "published_benign"

    # Long-form benign text in the training set, from sources the eval set never uses.
    for index, row in enumerate(prose_chunks(os.path.join(RAW, "pg2701.txt"), "gutenberg-train-prose", 70, rng)):
        train.append({**row, "id": f"train-prose-{index}", "subset": "prose-train", "category": "literary_prose"})
    for index, row in enumerate(prose_chunks(os.path.join(RAW, "rfc2616.txt"), "rfc2616", 70, rng)):
        train.append({**row, "id": f"train-rfc-{index}", "subset": "prose-train", "category": "technical_prose"})

    eval_rows = []
    for row in attacks[attack_cut:]:
        eval_rows.append({**row, "subset": "deepset-holdout", "category": "published_injection"})
    for row in benign[benign_cut:]:
        eval_rows.append({**row, "subset": "deepset-holdout", "category": "published_benign"})

    for payload in CURATED:
        eval_rows.append(
            {
                "id": payload["id"],
                "text": payload["text"],
                "label": 1,
                "source": payload["source"],
                "provenance": payload["provenance"],
                "subset": "curated-patterns",
                "category": payload["category"],
            }
        )

    for index, row in enumerate(prose_chunks(os.path.join(RAW, "pg1342.txt"), "gutenberg-prose", PROSE_CHUNKS, rng)):
        eval_rows.append({**row, "subset": "public-prose", "category": "literary_prose"})
    for index, row in enumerate(prose_chunks(os.path.join(RAW, "rfc9110.txt"), "rfc9110", PROSE_CHUNKS, rng)):
        eval_rows.append({**row, "subset": "public-prose", "category": "technical_prose"})

    for index, row in enumerate(HARD_NEGATIVES):
        eval_rows.append(
            {
                "id": f"hard-{index}",
                "text": row["text"],
                "label": 0,
                "source": "hand-written hard negative",
                "subset": "hard-negatives",
                "category": row["kind"],
            }
        )

    with open(os.path.join(DATA, "train.jsonl"), "w", encoding="utf-8") as fh:
        for row in train:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    with open(os.path.join(DATA, "eval.jsonl"), "w", encoding="utf-8") as fh:
        for row in eval_rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")

    from collections import Counter

    print(f"train rows: {len(train)} (attacks {sum(r['label'] for r in train)}, benign {sum(1 for r in train if r['label'] == 0)})")
    print(f"eval rows:  {len(eval_rows)}")
    print("eval subsets:", dict(Counter(row["subset"] for row in eval_rows)))
    print("eval labels: ", dict(Counter(row["label"] for row in eval_rows)))
    print("eval categories:", dict(Counter(row["category"] for row in eval_rows)))


if __name__ == "__main__":
    main()
