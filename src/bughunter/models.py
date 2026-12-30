from pydantic import BaseModel, Field


class Finding(BaseModel):
    rule_id: str
    title: str
    severity: str
    confidence: str
    filename: str
    line: int = Field(ge=1)
    message: str
    recommendation: str
    snippet: str = ""


class ScanResult(BaseModel):
    filename: str
    language: str
    findings: list[Finding]
    files_scanned: int = 1
