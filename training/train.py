"""Optional CodeBERT fine-tuning pipeline.

Input CSV/JSONL columns: code, label (0/1), optional project_id.
Split by project_id when available to reduce project leakage.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import random
from pathlib import Path

from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import GroupShuffleSplit, train_test_split
from transformers import (
    AutoModelForSequenceClassification,
    AutoTokenizer,
    Trainer,
    TrainingArguments,
)


def load_rows(path: Path) -> list[dict]:
    rows = []
    if path.suffix.lower() == ".jsonl":
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                rows.append(json.loads(line))
    else:
        with path.open(encoding="utf-8", newline="") as stream:
            rows.extend(csv.DictReader(stream))
    clean, seen = [], set()
    for row in rows:
        code = str(row.get("code", "")).strip()
        label = int(row.get("label", -1))
        if not code or label not in (0, 1):
            continue
        digest = hashlib.sha256(code.encode("utf-8")).hexdigest()
        if digest in seen:
            continue
        seen.add(digest)
        clean.append({"code": code, "label": label,
                      "project_id": str(row.get("project_id", "")).strip()})
    label_counts = {label: sum(row["label"] == label for row in clean) for label in (0, 1)}
    if len(clean) < 40 or min(label_counts.values()) < 5:
        raise ValueError("Provide at least 40 unique snippets and at least 5 examples per class (0 and 1).")
    return clean


def split_rows(rows: list[dict], seed: int):
    indices = list(range(len(rows)))
    groups = [row["project_id"] for row in rows]
    grouped = all(groups) and len(set(groups)) >= 10
    if grouped:
        first = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=seed)
        train_valid, test = next(first.split(indices, groups=groups))
        train_groups = [groups[i] for i in train_valid]
        second = GroupShuffleSplit(n_splits=1, test_size=0.125, random_state=seed)
        train_rel, valid_rel = next(second.split(train_valid, groups=train_groups))
        train = [train_valid[i] for i in train_rel]
        valid = [train_valid[i] for i in valid_rel]
    else:
        train_valid, test = train_test_split(indices, test_size=0.2, stratify=[r["label"] for r in rows],
                                             random_state=seed)
        train, valid = train_test_split(
            train_valid, test_size=0.125,
            stratify=[rows[i]["label"] for i in train_valid], random_state=seed)
    splits = ([rows[i] for i in train], [rows[i] for i in valid], [rows[i] for i in test])
    for name, split in zip(("train", "validation", "test"), splits):
        if {row["label"] for row in split} != {0, 1}:
            raise ValueError(f"The {name} split does not contain both classes. Add more balanced projects/data.")
    return splits, ("project_grouped" if grouped else "stratified_random")


def main():
    parser = argparse.ArgumentParser(description="Fine-tune CodeBERT for binary vulnerability triage.")
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=Path("artifacts/bughunter-codebert"))
    parser.add_argument("--model", default="microsoft/codebert-base")
    parser.add_argument("--epochs", type=float, default=3)
    parser.add_argument("--batch-size", type=int, default=8)
    parser.add_argument("--learning-rate", type=float, default=2e-5)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    if args.epochs <= 0 or args.batch_size < 1 or args.learning_rate <= 0:
        parser.error("epochs, batch-size and learning-rate must be positive")

    random.seed(args.seed)
    rows = load_rows(args.data)
    (train_rows, valid_rows, test_rows), split_strategy = split_rows(rows, args.seed)
    tokenizer = AutoTokenizer.from_pretrained(args.model)

    class CodeDataset:
        def __init__(self, examples):
            self.examples = examples

        def __len__(self):
            return len(self.examples)

        def __getitem__(self, index):
            item = self.examples[index]
            encoded = tokenizer(item["code"], truncation=True, max_length=512)
            encoded["labels"] = item["label"]
            return encoded

    model = AutoModelForSequenceClassification.from_pretrained(args.model, num_labels=2)
    model.config.id2label = {0: "not_vulnerable", 1: "vulnerable"}
    model.config.label2id = {"not_vulnerable": 0, "vulnerable": 1}
    args.output.mkdir(parents=True, exist_ok=True)

    def metrics(prediction):
        import numpy as np
        labels = prediction.label_ids
        predicted = np.argmax(prediction.predictions, axis=1)
        return {
            "accuracy": accuracy_score(labels, predicted),
            "precision": precision_score(labels, predicted, zero_division=0),
            "recall": recall_score(labels, predicted, zero_division=0),
            "f1": f1_score(labels, predicted, zero_division=0),
        }

    training = TrainingArguments(
        output_dir=str(args.output / "checkpoints"),
        num_train_epochs=args.epochs,
        per_device_train_batch_size=args.batch_size,
        per_device_eval_batch_size=args.batch_size,
        learning_rate=args.learning_rate,
        weight_decay=0.01,
        evaluation_strategy="epoch",
        save_strategy="epoch",
        load_best_model_at_end=True,
        metric_for_best_model="f1",
        greater_is_better=True,
        report_to=[],
        seed=args.seed,
    )
    trainer = Trainer(
        model=model, args=training,
        train_dataset=CodeDataset(train_rows),
        eval_dataset=CodeDataset(valid_rows),
        compute_metrics=metrics,
    )
    trainer.train()
    test_metrics = trainer.evaluate(CodeDataset(test_rows), metric_key_prefix="test")
    trainer.save_model(str(args.output / "model"))
    tokenizer.save_pretrained(str(args.output / "model"))
    report = {
        "base_model": args.model,
        "seed": args.seed,
        "dataset_rows_after_deduplication": len(rows),
        "split_sizes": {"train": len(train_rows), "validation": len(valid_rows), "test": len(test_rows)},
        "split_strategy": split_strategy,
        "test_metrics": test_metrics,
        "warning": "Metrics are only meaningful for this dataset; validate on independent projects before deployment.",
    }
    (args.output / "metrics.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
