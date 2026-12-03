"""Start ``coriqo-mcp`` for the benchmark, optionally with the SQLite
synchronous level changed (see sqlite_patch.py). With no BENCH_* variable set
this is exactly ``byoai.integrations.coriqo_mcp.main``."""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sqlite_patch  # noqa: E402

sqlite_patch.install()

from byoai.integrations.coriqo_mcp import main  # noqa: E402

if __name__ == "__main__":
    main()
