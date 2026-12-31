# BugHunter AI

Local-first static code analysis with optional AI-assisted explanations and an experimental CodeBERT fine-tuning pipeline.

> **Status: active early-stage project.** Findings are signals for review, not proof of exploitability or proof that code is safe. The ML model is not bundled and has not been trained or benchmarked as part of this repository.

## What it does

- Static checks for Python, JavaScript, JSX, TypeScript and TSX.
- Python checks use the Python AST for dynamic execution, bare exception handlers, runtime assertions and possible hard-coded credentials.
- JavaScript/TypeScript checks identify selected risky patterns and possible hard-coded credentials. These checks are heuristic and do not perform full semantic or taint analysis.
- Findings include rule ID, severity, confidence, source line, explanation and remediation.
- Optional OpenAI-compatible explanation endpoint. Disabled unless configured.
- CLI with JSON/SARIF output and severity-based exit codes, FastAPI JSON API, and a dark browser dashboard with browser-local scan history.
- Bounded local file scanning, skips common generated/dependency directories, ignores symbolic links, and applies per-file/total size limits.
- Optional CodeBERT training and local-inference workflow, isolated from the default runtime dependencies.

## Quick start

Python 3.10+:

```bash
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# macOS/Linux: source .venv/bin/activate
python -m pip install -e ".[dev]"
bughunter scan examples/vulnerable_demo.py
bughunter serve
```

Open http://127.0.0.1:8000.

## CLI and CI use

```bash
# Human-readable report
bughunter scan ./src

# Machine-readable JSON
bughunter scan ./src --json

# SARIF 2.1.0 report for GitHub Code Scanning-compatible tools
bughunter scan ./src --sarif > bughunter.sarif

# Fail a pipeline when high or critical findings are present
bughunter scan ./src --fail-on high

# Bound the number of files
bughunter scan ./src --max-files 50
```

Exit codes: `0` no finding at or above the selected threshold (or no threshold selected); `1` threshold reached; `2` scan/input error.

## API

- `GET /api/health`
- `POST /api/scan` — JSON body: `{"code":"...","filename":"example.py"}`
- `POST /api/scan-path` — disabled unless `BUGHUNTER_SCAN_ROOT` is set to an explicit trusted directory. Relative paths are resolved inside that root; requests outside it are rejected.

Both scan endpoints include a deterministic `summary` object with `files_scanned`, `files_with_findings`, `finding_count`, `by_severity`, and `by_rule` fields.\n\nBoth scan endpoints include a deterministic `summary` object with `files_scanned`, `files_with_findings`, `finding_count`, `by_severity`, and `by_rule` fields.

Start the server on localhost by default:

```bash
bughunter serve
```

Do not bind this API to a public interface without authentication, rate limiting, TLS, deployment isolation and additional review. The path endpoint is intentionally disabled by default.

## Optional AI explanations

Configure an OpenAI-compatible endpoint:

```bash
# Example values; use your own endpoint and model
export BUGHUNTER_AI_BASE_URL="http://localhost:11434/v1"
export BUGHUNTER_AI_MODEL="your-model"
export BUGHUNTER_AI_API_KEY=""
```

The service sends the finding metadata and a short code excerpt to the configured provider. Source snippets are untrusted input and are framed as such in the prompt, but this is not a guarantee against prompt injection or provider-side retention. Do not send secrets, personal data or proprietary source to a provider unless authorized.

## Experimental ML pipeline

The optional training pipeline fine-tunes `microsoft/codebert-base` for binary code-risk classification. It is not part of the default scanner and no fine-tuned weights are committed.

```bash
python -m pip install -e ".[ml]"
python training/train.py --data data/labeled.jsonl --output artifacts/bughunter-codebert
```

Dataset schema: `code`, `label` (0/1), and preferably `project_id`. The pipeline deduplicates exact snippets, uses project-grouped splits when every example has a project ID and at least ten distinct projects are present, and otherwise falls back to stratified random splits. It reports held-out metrics. Read [training/README.md](training/README.md) and [data/README.md](data/README.md) before using it. After a successful training run, set `BUGHUNTER_ML_MODEL_PATH` to the generated `artifacts/bughunter-codebert/model` directory to enable optional local inference in the scan API and dashboard. Inference uses local files only and never downloads model weights. Training requires downloading pretrained weights and substantial memory; a GPU is recommended.

Do not claim a model's quality based on training accuracy. Validate on independent projects, inspect false positives and false negatives, and report precision, recall, F1, accuracy, per-language/per-CWE metrics and inference cost. Dataset licenses and provenance must be documented.

## Development

```bash
python -m pip install -e ".[dev]"
pytest
ruff check .
```

GitHub Actions runs tests and lint on Python 3.10, 3.11 and 3.12, plus a dependency vulnerability audit.

## Security model and limitations

- The scanner reads source as text and never executes scanned code.
- File traversal skips common dependency/build directories, rejects a symlink scan target, does not follow discovered symlinks, and caps file count and bytes.
- Python rules are AST-based. JavaScript/TypeScript checks remain line-oriented heuristics; neither engine performs complete control-flow, data-flow or interprocedural analysis.
- Some findings can be false positives; vulnerabilities can be missed. Review findings and validate fixes.
- The API is intended for trusted local use. Protect it before network exposure.
- AI explanations are optional and can be wrong. Treat them as advisory only.
- The model training pipeline is experimental; no trained BugHunter weights or benchmark claims are included.

## Roadmap

1. Add parser-backed JavaScript/TypeScript rules and interprocedural taint analysis.
2. Add configurable rule packs, parser-backed taint analysis and editor/CI integrations.
3. Build a legally sourced, project-deduplicated labeled dataset with a frozen test set.
4. Train and independently benchmark CodeBERT before treating its local inference score as a reliable security signal.
5. Add authentication, rate limits and audit logging for any remote deployment.
