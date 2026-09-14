"""Create the local CIS control catalog from the benchmark PDFs in this folder.

The catalog intentionally stores only the metadata needed to identify and assess a
recommendation.  The supplied PDFs remain the authoritative source for audit and
remediation procedures.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from pypdf import PdfReader


CONTROL = re.compile(
    r"(?m)^(\d+(?:\.\d+)+)(?:\s+\(L[12]\))?\s+"
    r"((?:Ensure|Enable|Audit|Review)[^\n]{8,260}?)\s+\((Automated|Manual)\)"
)


def cloud_for(filename: str) -> str | None:
    normalized = filename.lower()
    if "aws" in normalized or "amazon_web_services" in normalized:
        return "AWS"
    if "azure" in normalized or "microsoft" in normalized:
        return "Azure"
    if "google" in normalized:
        return "GCP"
    if "digitalocean" in normalized:
        return "DigitalOcean"
    return None


def clean_title(value: str) -> str:
    return re.sub(r"\s+", " ", value).strip(" .")


def collect(pdf: Path, full_document: bool = False) -> list[dict]:
    # The recommendation title appears both in the TOC and at its full entry.  A
    # per-document de-duplication makes either occurrence sufficient.
    reader = PdfReader(str(pdf))
    # The default build reads every control body. --quick can be used for a
    # provisional index during development, but is never the audit default.
    pages = reader.pages if full_document else reader.pages[: min(45, len(reader.pages))]
    text = "\n".join((page.extract_text() or "") for page in pages)
    seen: set[tuple[str, str]] = set()
    controls: list[dict] = []
    for match in CONTROL.finditer(text):
        control_id, title, assessment = match.groups()
        title = clean_title(title)
        key = (control_id, title)
        if key in seen:
            continue
        seen.add(key)
        controls.append(
            {
                "platform": cloud_for(pdf.name),
                "benchmark": pdf.stem,
                "source_pdf": pdf.name,
                "control_id": control_id,
                "control_name": title,
                "assessment": assessment,
                "expected_value": title,
            }
        )
    return controls


def main() -> int:
    root = Path(__file__).resolve().parent
    full_document = "--quick" not in sys.argv[1:]
    all_controls: list[dict] = []
    issues: list[str] = []
    for pdf in sorted(root.glob("*.pdf")):
        if cloud_for(pdf.name) is None:
            continue
        try:
            found = collect(pdf, full_document=full_document)
            if not found:
                issues.append(f"No recommendations extracted: {pdf.name}")
            all_controls.extend(found)
            print(f"{pdf.name}: {len(found)} controls", file=sys.stderr)
        except Exception as exc:  # keep remaining benchmarks available
            issues.append(f"Unable to parse {pdf.name}: {exc}")

    payload = {"controls": all_controls, "issues": issues}
    (root / "control_catalog.json").write_text(
        json.dumps(payload, indent=2), encoding="utf-8"
    )
    print(f"Wrote {len(all_controls)} controls", file=sys.stderr)
    return 0 if all_controls else 1


if __name__ == "__main__":
    raise SystemExit(main())
