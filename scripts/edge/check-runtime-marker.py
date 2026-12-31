#!/usr/bin/env python3
"""Exit-only shared edge marker predicate; never write or print marker data."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from core.runtime_marker import ABSENT, AUTHORIZED, authorization_marker_status


def main() -> int:
    if len(sys.argv) != 3 or sys.argv[1] not in ("--authorized", "--absent"):
        return 2
    expected = AUTHORIZED if sys.argv[1] == "--authorized" else ABSENT
    return 0 if authorization_marker_status(sys.argv[2]) == expected else 78


if __name__ == "__main__":
    raise SystemExit(main())
