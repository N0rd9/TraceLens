from __future__ import annotations

from datetime import datetime
from pathlib import Path

from pydantic import BaseModel, Field


class ScanRequest(BaseModel):
    path: str = Field(..., description="Local folder path to scan.")
    max_files: int = Field(default=5000, ge=1, le=50000)


class FileRecord(BaseModel):
    path: str
    name: str
    extension: str
    size_bytes: int
    sha256: str
    mime_guess: str
    signature_type: str
    created_at: datetime
    modified_at: datetime
    accessed_at: datetime
    risk_score: int
    findings: list[str]


class TimelineEvent(BaseModel):
    timestamp: datetime
    event_type: str
    path: str
    detail: str
    risk_score: int


class ScanSummary(BaseModel):
    root: str
    scanned_files: int
    total_bytes: int
    suspicious_files: int
    duplicate_groups: int
    highest_risk: int
    generated_at: datetime


class ScanResult(BaseModel):
    summary: ScanSummary
    files: list[FileRecord]
    timeline: list[TimelineEvent]
    duplicate_hashes: dict[str, list[str]]


class ScanError(BaseModel):
    detail: str
    path: str | None = None


def normalize_path(path: str) -> Path:
    return Path(path).expanduser().resolve()

