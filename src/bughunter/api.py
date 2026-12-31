from __future__ import annotations

import asyncio
import logging
import os
from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from bughunter.ai import explain_with_ai
from bughunter.metrics import summarize_results
from bughunter.ml import assess_code
from bughunter.scanner import scan_code, scan_path

logger = logging.getLogger("bughunter.api")
app = FastAPI(title="BugHunter AI", version="0.2.0",
              description="Local-first static code analysis with optional AI explanations.")


class ScanRequest(BaseModel):
    code: str = Field(max_length=200_000)
    filename: str = Field(default="snippet.py", max_length=255)


class PathRequest(BaseModel):
    path: str = Field(min_length=1, max_length=4096)
    max_files: int = Field(default=100, ge=1, le=500)


async def _explain(finding):
    try:
        return await explain_with_ai(finding)
    except (httpx.HTTPError, ValueError, KeyError, IndexError, TypeError) as exc:
        logger.warning("AI explanation unavailable for %s: %s", finding.rule_id, exc)
        return None


@app.get("/api/health")
def health():
    return {"status": "ok", "service": "BugHunter AI", "version": app.version}


@app.post("/api/scan")
async def scan(request: ScanRequest):
    result = scan_code(request.code, request.filename)
    semaphore = asyncio.Semaphore(4)

    async def enrich(finding, explain: bool):
        item = finding.model_dump()
        if explain:
            async with semaphore:
                item["ai_explanation"] = await _explain(finding)
        else:
            item["ai_explanation"] = None
        return item

    enriched = await asyncio.gather(
        *(enrich(finding, index < 25) for index, finding in enumerate(result.findings))
    )
    ml_assessment = None
    if os.getenv("BUGHUNTER_ML_MODEL_PATH", "").strip():
        try:
            ml_assessment = await asyncio.to_thread(assess_code, request.code)
        except (ImportError, OSError, ValueError, RuntimeError, TypeError) as exc:
            logger.warning("Local ML assessment unavailable: %s", exc)
    return {"filename": result.filename, "language": result.language,
            "findings": enriched, "files_scanned": 1,
            "summary": summarize_results([result]), "ml_assessment": ml_assessment}


@app.post("/api/scan-path")
def scan_local_path(request: PathRequest):
    configured_root = os.getenv("BUGHUNTER_SCAN_ROOT", "").strip()
    if not configured_root:
        raise HTTPException(
            status_code=403,
            detail="Path scanning is disabled. Set BUGHUNTER_SCAN_ROOT to an explicit trusted directory.",
        )
    root = Path(configured_root).expanduser().resolve()
    requested = Path(request.path).expanduser()
    target = requested.resolve() if requested.is_absolute() else (root / requested).resolve()
    if target != root and root not in target.parents:
        raise HTTPException(status_code=403, detail="Requested path is outside BUGHUNTER_SCAN_ROOT.")
    try:
        results = scan_path(str(target), request.max_files)
    except (FileNotFoundError, PermissionError, OSError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"results": [r.model_dump() for r in results],
            "files_scanned": len(results),
            "finding_count": sum(len(r.findings) for r in results),
            "summary": summarize_results(results)}


@app.get("/", response_class=HTMLResponse)
def dashboard():
    return Path(__file__).with_name("dashboard.html").read_text(encoding="utf-8")
