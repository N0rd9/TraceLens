from __future__ import annotations

from pathlib import Path

from tracelens.analyzer import analyze_path, detect_signature


def test_detects_double_extension_and_executable_content(tmp_path: Path) -> None:
    suspicious = tmp_path / "invoice.pdf.exe"
    suspicious.write_bytes(b"MZ" + b"\x00" * 32)

    result = analyze_path(str(tmp_path))

    assert result.summary.scanned_files == 1
    assert result.summary.suspicious_files == 1
    assert result.files[0].risk_score >= 50
    assert "double_extension_masquerade" in result.files[0].findings
    assert "executable_or_script" in result.files[0].findings


def test_finds_duplicate_content(tmp_path: Path) -> None:
    (tmp_path / "a.txt").write_text("same content", encoding="utf-8")
    (tmp_path / "b.txt").write_text("same content", encoding="utf-8")

    result = analyze_path(str(tmp_path))

    assert result.summary.duplicate_groups == 1
    assert all("duplicate_content" in item.findings for item in result.files)


def test_detects_signature_mismatch(tmp_path: Path) -> None:
    renamed = tmp_path / "renamed.png"
    renamed.write_bytes(b"\xff\xd8\xff" + b"\x00" * 8)

    result = analyze_path(str(tmp_path))

    assert detect_signature(renamed) == "jpeg"
    assert "extension_signature_mismatch" in result.files[0].findings

