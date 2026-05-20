# TraceLens

TraceLens is a local-first digital forensics dashboard for inspecting folders, building file timelines, and surfacing suspicious file behavior. It is designed as a portfolio-grade university project with real backend analysis, a usable web dashboard, and testable forensic heuristics.

## What It Does

- Scans a local folder recursively.
- Extracts file metadata, hashes, MIME guesses, timestamps, and byte signatures.
- Flags suspicious patterns such as double extensions, executable masquerading, signature mismatches, duplicate content, future timestamps, and unusually large files.
- Builds a chronological activity timeline.
- Serves a clean web dashboard for scanning and exploring results.
- Exports investigation reports as JSON.

## Tech Stack

- Python 3.11+
- FastAPI
- Pydantic
- Vanilla HTML/CSS/JavaScript frontend
- Pytest test suite

## Quick Start

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
python -m tracelens.sample_data sample_evidence
python -m uvicorn tracelens.server:app --reload
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000), enter the absolute path to `sample_evidence`, and run a scan.

## CLI Usage

```powershell
tracelens-scan sample_evidence --output reports/scan.json
```

## API

`POST /api/scan`

```json
{
  "path": "C:/path/to/folder",
  "max_files": 5000
}
```

`GET /api/health`

Returns service status and app version.

## Project Structure

```text
tracelens/
  analyzer.py       Core scanning and anomaly detection
  cli.py            Command-line report exporter
  models.py         Pydantic response models
  sample_data.py    Synthetic evidence generator
  server.py         FastAPI app
  static/           Browser dashboard
tests/
  test_analyzer.py
```

## Roadmap

- YARA rule integration.
- Browser history import.
- SQLite case database.
- PDF report export.
- Authenticated multi-case workflow.
- File relationship graph visualization.

## Safety Note

TraceLens is for defensive analysis of files you own or have permission to inspect. It does not execute scanned files.
