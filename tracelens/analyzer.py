from __future__ import annotations

import hashlib
import mimetypes
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from .models import FileRecord, ScanResult, ScanSummary, TimelineEvent, normalize_path

READ_CHUNK_SIZE = 1024 * 1024
SUSPICIOUS_EXECUTABLE_EXTENSIONS = {".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jar"}
DOCUMENT_EXTENSIONS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf"}
ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".tar", ".gz"}

SIGNATURES: dict[bytes, str] = {
    b"MZ": "windows_executable",
    b"%PDF": "pdf",
    b"PK\x03\x04": "zip_container",
    b"\x89PNG\r\n\x1a\n": "png",
    b"\xff\xd8\xff": "jpeg",
    b"GIF87a": "gif",
    b"GIF89a": "gif",
}

EXPECTED_SIGNATURE_BY_EXTENSION = {
    ".exe": {"windows_executable"},
    ".dll": {"windows_executable"},
    ".scr": {"windows_executable"},
    ".pdf": {"pdf"},
    ".zip": {"zip_container"},
    ".docx": {"zip_container"},
    ".xlsx": {"zip_container"},
    ".pptx": {"zip_container"},
    ".png": {"png"},
    ".jpg": {"jpeg"},
    ".jpeg": {"jpeg"},
    ".gif": {"gif"},
}


def analyze_path(path: str, max_files: int = 5000) -> ScanResult:
    root = normalize_path(path)
    if not root.exists():
        raise FileNotFoundError(f"Path does not exist: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"Path is not a directory: {root}")

    files: list[FileRecord] = []
    hashes: dict[str, list[str]] = defaultdict(list)

    for file_path in _iter_files(root, max_files=max_files):
        record = analyze_file(file_path, root)
        files.append(record)
        hashes[record.sha256].append(record.path)

    duplicate_hashes = {file_hash: paths for file_hash, paths in hashes.items() if len(paths) > 1}
    files = _apply_duplicate_findings(files, duplicate_hashes)
    timeline = _build_timeline(files)
    total_bytes = sum(item.size_bytes for item in files)
    suspicious_files = sum(1 for item in files if item.findings)
    highest_risk = max((item.risk_score for item in files), default=0)

    return ScanResult(
        summary=ScanSummary(
            root=str(root),
            scanned_files=len(files),
            total_bytes=total_bytes,
            suspicious_files=suspicious_files,
            duplicate_groups=len(duplicate_hashes),
            highest_risk=highest_risk,
            generated_at=datetime.now(timezone.utc),
        ),
        files=sorted(files, key=lambda item: (-item.risk_score, item.path.lower())),
        timeline=timeline,
        duplicate_hashes=duplicate_hashes,
    )


def analyze_file(file_path: Path, root: Path) -> FileRecord:
    stat = file_path.stat()
    file_hash = sha256_file(file_path)
    extension = file_path.suffix.lower()
    signature_type = detect_signature(file_path)
    mime_guess = mimetypes.guess_type(file_path.name)[0] or "unknown"
    findings, risk_score = score_file(file_path, signature_type, stat.st_size)

    return FileRecord(
        path=str(file_path.relative_to(root)),
        name=file_path.name,
        extension=extension or "(none)",
        size_bytes=stat.st_size,
        sha256=file_hash,
        mime_guess=mime_guess,
        signature_type=signature_type,
        created_at=_from_timestamp(stat.st_ctime),
        modified_at=_from_timestamp(stat.st_mtime),
        accessed_at=_from_timestamp(stat.st_atime),
        risk_score=risk_score,
        findings=findings,
    )


def sha256_file(file_path: Path) -> str:
    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(READ_CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def detect_signature(file_path: Path) -> str:
    try:
        header = file_path.read_bytes()[:16]
    except OSError:
        return "unreadable"

    for signature, name in SIGNATURES.items():
        if header.startswith(signature):
            return name
    if not header:
        return "empty"
    if all(32 <= byte <= 126 or byte in {9, 10, 13} for byte in header):
        return "text"
    return "unknown_binary"


def score_file(file_path: Path, signature_type: str, size_bytes: int) -> tuple[list[str], int]:
    findings: list[str] = []
    score = 0
    suffixes = [suffix.lower() for suffix in file_path.suffixes]
    extension = file_path.suffix.lower()

    if len(suffixes) >= 2 and suffixes[-1] in SUSPICIOUS_EXECUTABLE_EXTENSIONS:
        if any(suffix in DOCUMENT_EXTENSIONS | ARCHIVE_EXTENSIONS for suffix in suffixes[:-1]):
            findings.append("double_extension_masquerade")
            score += 35

    if extension in SUSPICIOUS_EXECUTABLE_EXTENSIONS:
        findings.append("executable_or_script")
        score += 20

    expected = EXPECTED_SIGNATURE_BY_EXTENSION.get(extension)
    if expected and signature_type not in expected and signature_type not in {"empty", "text"}:
        findings.append("extension_signature_mismatch")
        score += 30

    if signature_type == "windows_executable" and extension not in {".exe", ".dll", ".scr"}:
        findings.append("executable_content_unexpected_extension")
        score += 40

    if file_path.name.startswith("."):
        findings.append("hidden_file")
        score += 5

    if size_bytes > 100 * 1024 * 1024:
        findings.append("large_file")
        score += 10

    now = datetime.now().timestamp()
    try:
        if file_path.stat().st_mtime > now + 300:
            findings.append("future_modified_timestamp")
            score += 25
    except OSError:
        findings.append("metadata_read_error")
        score += 10

    return findings, min(score, 100)


def _iter_files(root: Path, max_files: int) -> list[Path]:
    collected: list[Path] = []
    for item in root.rglob("*"):
        if item.is_file():
            collected.append(item)
            if len(collected) >= max_files:
                break
    return collected


def _apply_duplicate_findings(files: list[FileRecord], duplicate_hashes: dict[str, list[str]]) -> list[FileRecord]:
    duplicate_lookup = set(duplicate_hashes)
    updated: list[FileRecord] = []
    for item in files:
        if item.sha256 in duplicate_lookup:
            findings = [*item.findings, "duplicate_content"]
            item = item.model_copy(update={"findings": findings, "risk_score": min(item.risk_score + 10, 100)})
        updated.append(item)
    return updated


def _build_timeline(files: list[FileRecord]) -> list[TimelineEvent]:
    events: list[TimelineEvent] = []
    for item in files:
        events.append(
            TimelineEvent(
                timestamp=item.created_at,
                event_type="created",
                path=item.path,
                detail=f"{item.name} created",
                risk_score=item.risk_score,
            )
        )
        events.append(
            TimelineEvent(
                timestamp=item.modified_at,
                event_type="modified",
                path=item.path,
                detail=f"{item.name} modified",
                risk_score=item.risk_score,
            )
        )
    return sorted(events, key=lambda event: event.timestamp, reverse=True)


def _from_timestamp(value: float) -> datetime:
    return datetime.fromtimestamp(value, tz=timezone.utc)

