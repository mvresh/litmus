"""Print what the dashboard would read, straight from PostgREST.

Diagnostic only: the dashboard shows whatever is stored, so when it disagrees
with a local run this says which of the two is stale.
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import requests

from litmus.sink import SERVICE_KEY_VARS, load_dotenv


def main() -> int:
    load_dotenv()
    url = os.environ.get("SUPABASE_URL")
    key = next((os.environ[v] for v in SERVICE_KEY_VARS if os.environ.get(v)), None)
    if not url or not key:
        print("SUPABASE_URL / secret key not set in .env")
        return 1

    limit = int(sys.argv[1]) if len(sys.argv) > 1 else 12
    headers = {"apikey": key, "Authorization": f"Bearer {key}"}
    query = f"select=step,tool,target,created_at&order=created_at.desc&limit={limit}"
    resp = requests.get(f"{url.rstrip('/')}/rest/v1/actions?{query}", headers=headers, timeout=10)
    print(f"HTTP {resp.status_code}")
    rows = resp.json()
    if not isinstance(rows, list):
        print(rows)
        return 1
    for row in rows:
        print(f"  {row['created_at']}  step={row['step']}  {row['tool']:<13} {row['target']}")
    print(f"{len(rows)} row(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
