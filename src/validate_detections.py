"""Validate that every detection file has the required sections.

Usage: python3 src/validate_detections.py [detections_dir]
Exits 0 if all detections are complete, 1 otherwise.
"""
import sys
from pathlib import Path

REQUIRED_SECTIONS = ["## MITRE ATT&CK", "## Splunk SPL",
                     "## False Positives", "## Triage Steps"]

def validate(detections_dir):
    """Return a list of problems found in the detection files."""
    problems = []
    files = sorted(Path(detections_dir).glob("*.md"))
    if not files:
        return [f"No detection files found in {detections_dir}"]
    for path in files:
        text = path.read_text(encoding="utf-8")
        for section in REQUIRED_SECTIONS:
            if section not in text:
                problems.append(f"{path.name}: missing section '{section}'")
        if "```spl" not in text:
            problems.append(f"{path.name}: missing SPL code block")
        if "| " not in text and "stats" not in text and "search" not in text.lower():
            problems.append(f"{path.name}: SPL does not look like a search")
    return problems

def main(argv=None):
    argv = argv or sys.argv[1:]
    default = Path(__file__).resolve().parent.parent / "detections"
    detections_dir = argv[0] if argv else default
    problems = validate(detections_dir)
    if problems:
        print("Detection pack validation FAILED:")
        for problem in problems:
            print(" -", problem)
        return 1
    count = len(list(Path(detections_dir).glob("*.md")))
    print(f"OK: {count} detections, all required sections present.")
    return 0

if __name__ == "__main__":
    sys.exit(main())
