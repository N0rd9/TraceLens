from __future__ import annotations

import argparse
import json
from pathlib import Path

from .analyzer import analyze_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Scan a folder and export a TraceLens JSON report.")
    parser.add_argument("path", help="Folder to scan.")
    parser.add_argument("--output", "-o", help="Optional JSON report path.")
    parser.add_argument("--max-files", type=int, default=5000, help="Maximum number of files to scan.")
    args = parser.parse_args()

    result = analyze_path(args.path, max_files=args.max_files)
    payload = result.model_dump_json(indent=2)

    if args.output:
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(payload, encoding="utf-8")
        print(f"Wrote report to {output}")
    else:
        print(json.dumps(json.loads(payload), indent=2))


if __name__ == "__main__":
    main()

