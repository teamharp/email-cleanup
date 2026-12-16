#!/usr/bin/env python3
"""Top-level CLI entrypoint for Email Cleanup & Organizer (stdlib-only)."""

from __future__ import annotations

import sys
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from icloud_mail import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
