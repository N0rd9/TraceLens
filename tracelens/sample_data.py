from __future__ import annotations

import argparse
from pathlib import Path


def create_sample_evidence(target: str) -> Path:
    root = Path(target).resolve()
    downloads = root / "Downloads"
    documents = root / "Documents"
    scripts = root / "Scripts"
    downloads.mkdir(parents=True, exist_ok=True)
    documents.mkdir(parents=True, exist_ok=True)
    scripts.mkdir(parents=True, exist_ok=True)

    (documents / "invoice.pdf").write_bytes(b"%PDF-1.7\n% synthetic invoice\n")
    (documents / "notes.txt").write_text("Meeting notes and normal text content.\n", encoding="utf-8")
    (downloads / "invoice.pdf.exe").write_bytes(b"MZ" + b"\x00" * 128)
    (downloads / "photo.jpg").write_bytes(b"\xff\xd8\xff" + b"\x00" * 64)
    (downloads / "renamed_photo.png").write_bytes(b"\xff\xd8\xff" + b"\x00" * 64)
    (scripts / "maintenance.ps1").write_text("Write-Host 'Checking system health'\n", encoding="utf-8")
    (scripts / "maintenance_copy.ps1").write_text("Write-Host 'Checking system health'\n", encoding="utf-8")
    return root


def main() -> None:
    parser = argparse.ArgumentParser(description="Create synthetic sample evidence for TraceLens.")
    parser.add_argument("target", nargs="?", default="sample_evidence")
    args = parser.parse_args()
    root = create_sample_evidence(args.target)
    print(f"Created sample evidence at {root}")


if __name__ == "__main__":
    main()

