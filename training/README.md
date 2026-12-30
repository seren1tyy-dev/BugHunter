# Model training (optional)

BugHunter's deterministic scanner works without machine-learning dependencies. The optional model
pipeline fine-tunes Microsoft's pretrained `microsoft/codebert-base` for binary code-risk triage.
It is an experimental second-opinion signal, not a replacement for rule-based findings or review.

## Dataset format

Use CSV or JSONL with:
- `code`: source snippet (required)
- `label`: `1` for vulnerable, `0` for non-vulnerable (required)
- `project_id`: repository/project identifier (strongly recommended)

Use only data you are legally allowed to process. Keep source provenance, license, collection date,
labeling policy, deduplication rules and known limitations in a separate dataset card. Never upload
private source code or secrets to a public dataset. Remove credentials before training.

## Install and train

```bash
pip install -e ".[ml]"
python training/train.py --data data/labeled.jsonl --output artifacts/bughunter-codebert
```

The script removes exact duplicate snippets, requires both labels, uses project-grouped train/validation/test
splits when every row has a project ID, and otherwise uses stratified random splits. The latter is weaker:
near-duplicate code from the same project can leak across splits. Review the split report and dataset
before trusting results.

The training job downloads the pretrained model and requires substantial disk/RAM; GPU is recommended.
Start with a small batch size on a free GPU runtime. No fine-tuned weights or performance claims are
included in this repository until a real training run and independent evaluation have completed.

## Evaluation requirements

Report precision, recall, F1 and accuracy on the held-out test set; additionally inspect per-CWE and
per-language results, false positives/negatives, calibration, threshold sensitivity and inference
latency. Keep test data out of training and model selection. Benchmark on projects not represented in
training whenever possible.
