#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""How many lines appear in the shell's startup files in normal use.

    ./scripts/count-shell-lines.py [database]

Reads the machine timeline every scan records (0.5 and later), read-only, and
prints the lines added to and removed from .bashrc, .profile and the other
files the startup check reads, day by day. It answers the plan's risk 8:
how loud a new line in .bashrc may be before it is noise.
"""

import os
import sqlite3
import sys
from collections import Counter
from datetime import datetime


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.expanduser("~/.local/share/grt-sentry/sentry.db")
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    rows = db.execute(
        "SELECT h.timestamp, c.key, c.before IS NULL, c.after IS NULL FROM machine_changes c "
        "JOIN scan_history h ON h.id = c.scan_id "
        "WHERE c.kind = 'startup' AND c.key LIKE 'shell startup:%' ORDER BY h.timestamp"
    ).fetchall()
    recorded = db.execute("SELECT COUNT(*) FROM machine_state WHERE kind = 'startup' AND key LIKE 'shell startup:%'").fetchone()[0]
    first = db.execute("SELECT MIN(h.timestamp) FROM scan_history h JOIN machine_changes c ON c.scan_id = h.id").fetchone()[0]

    added, removed = Counter(), Counter()
    for stamp, key, was_absent, is_gone in rows:
        day = datetime.fromtimestamp(stamp).strftime("%Y-%m-%d")
        if was_absent:
            added[day] += 1
            print(f"{day}  + {key.split(':', 1)[1]}")
        elif is_gone:
            removed[day] += 1
            print(f"{day}  - {key.split(':', 1)[1]}")

    since = datetime.fromtimestamp(first).strftime("%Y-%m-%d") if first else "no recorded change yet"
    print(f"\n{recorded} lines recorded now; changes kept since {since}.")
    print(f"{sum(added.values())} lines added on {len(added)} days, {sum(removed.values())} removed.")


if __name__ == "__main__":
    main()
