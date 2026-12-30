from pathlib import Path

import httpx

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from bughunter.ai import explain_with_ai
from bughunter.scanner import scan_code, scan_path

app = FastAPI(title="BugHunter AI", version="0.1.0",
              description="Hybrid static code analysis with optional AI explanations.")


class ScanRequest(BaseModel):
    code: str = Field(max_length=200_000)
    filename: str = "snippet.py"


class PathRequest(BaseModel):
    path: str
    max_files: int = Field(default=100, ge=1, le=500)


@app.get("/api/health")
def health():
    return {"status": "ok", "service": "BugHunter AI"}


@app.post("/api/scan")
async def scan(request: ScanRequest):
    result = scan_code(request.code, request.filename)
    enriched = []
    for finding in result.findings:
        item = finding.model_dump()
        try:
            item["ai_explanation"] = await explain_with_ai(finding)
        except (httpx.HTTPError, ValueError, KeyError, IndexError, TypeError):
            item["ai_explanation"] = None
        enriched.append(item)
    return {"filename": result.filename, "language": result.language,
            "findings": enriched, "files_scanned": 1}


@app.post("/api/scan-path")
def scan_local_path(request: PathRequest):
    try:
        results = scan_path(request.path, request.max_files)
    except (FileNotFoundError, PermissionError, OSError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"results": [r.model_dump() for r in results],
            "files_scanned": len(results),
            "finding_count": sum(len(r.findings) for r in results)}


@app.get("/", response_class=HTMLResponse)
def dashboard():
    return Path(__file__).with_name("dashboard.html").read_text(encoding="utf-8")
