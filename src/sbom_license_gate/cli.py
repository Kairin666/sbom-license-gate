"""CLI entry point for sbom-license-gate."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

from .scanner import audit_cyclonedx, scan_directory


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="license-gate", description="Per-path license scanner and CycloneDX SBOM gate.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_dir = sub.add_parser("scan-dir", help="Scan a directory tree for per-path license files.")
    p_dir.add_argument("root", type=Path)
    p_dir.add_argument("--depth", type=int, default=2)
    p_dir.add_argument("--deny", default="CC-BY-NC-ND-4.0,CC-BY-NC-4.0,GPL-3.0,AGPL-3.0")
    p_dir.add_argument("--format", choices=["text", "json", "csv"], default="text")
    p_dir.add_argument("--out", type=Path, default=None)
    p_dir.add_argument("--strict", action="store_true", help="Exit non-zero on denied or missing licenses.")

    p_sbom = sub.add_parser("check-sbom", help="Audit a CycloneDX JSON SBOM.")
    p_sbom.add_argument("sbom", type=Path)
    p_sbom.add_argument("--deny", default="CC-BY-NC-ND-4.0,GPL-3.0,AGPL-3.0")

    args = parser.parse_args(argv)
    deny = {x.strip() for x in args.deny.split(",") if x.strip()}

    if args.command == "check-sbom":
        res = audit_cyclonedx(args.sbom, deny=deny)
        print(json.dumps(res, indent=2))
        return 0 if res["passed"] else 2

    records = scan_directory(args.root, deny=deny, depth=args.depth)
    if args.format == "json":
        out = json.dumps([r.to_dict() for r in records], indent=2) + "\n"
        if args.out:
            args.out.write_text(out, encoding="utf-8")
        else:
            print(out, end="")
    elif args.format == "csv":
        dest = args.out or Path("license-audit.csv")
        with dest.open("w", encoding="utf-8", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=["path", "detected_spdx", "category", "source", "status"])
            w.writeheader()
            for r in records:
                w.writerow(r.to_dict())
        print(f"Wrote {len(records)} rows to {dest}")
    else:
        for r in records:
            print(f"[{r.status:9}] {r.path:28} {r.detected_spdx:16} ({r.source})")

    if args.strict and any(r.status in {"denied", "missing"} for r in records):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
