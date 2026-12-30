# BugHunter AI

A hybrid, local-first code review assistant that combines deterministic static checks with an optional AI explanation layer.

> Early MVP: useful findings, not a proof that code is bug-free. Always review suggestions before applying them.

## Features
- Python and JavaScript/TypeScript source scanning (initial rules are language-aware heuristics).
- Findings include severity, confidence, file, line, explanation and remediation.
- Optional Semgrep integration when `semgrep` is installed.
- Optional OpenAI-compatible AI endpoint (local Ollama or another compatible server); disabled by default.
- CLI, FastAPI JSON API and a small dark web dashboard.
- Safe-by-default: scans files as text, does not execute submitted code, and never applies fixes automatically.

## Quick start
```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -e ".[dev]"
bughunter scan examples/vulnerable_demo.py
bughunter serve
```
Open http://127.0.0.1:8000.

## Optional Semgrep
Install Semgrep separately, then run `bughunter scan path/to/project --semgrep`.
Only scan code you own or are authorized to assess.

## Optional AI explanation
Set `BUGHUNTER_AI_BASE_URL` to an OpenAI-compatible `/v1` base URL and `BUGHUNTER_AI_MODEL` to a model name. If the endpoint requires a key, set `BUGHUNTER_AI_API_KEY`. The AI layer is opt-in and sends only the selected finding's code excerpt to that endpoint. Do not send secrets or proprietary code to a service you do not trust.

## API
- `GET /api/health`
- `POST /api/scan` with `{"code":"...","filename":"example.py"}`
- `POST /api/scan-path` with `{"path":"...","max_files":100}` (local server only; restrict network exposure).

## Development
```bash
pytest
ruff check .
```

## Security notes
- The scanner does not execute target code.
- The API binds to localhost by default.
- Path scanning is intended for trusted local projects. Do not expose this service publicly without authentication, rate limiting, path restrictions and deployment hardening.
- Findings are heuristic and may include false positives or miss defects.
