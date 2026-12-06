"""Replay the sanitized upstream six-row ATM sample into the local demo DB.

The timestamps are shifted so the latest sample event is 'now', while keeping
all original time gaps. Card references are mapped to non-sensitive four-digit
demo tokens because the audit schema stores only a masked suffix.

Run from repository root:
    python scripts/replay_sanitized_atm_sample.py
"""
from __future__ import annotations

import csv
import time
from datetime import datetime
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from database.atm_db import add_atm_event, init_atm_db

CSV_PATH = ROOT / "data" / "atm_transactions_sample_sanitized.csv"


def main() -> None:
    with CSV_PATH.open("r", newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    if not rows:
        raise SystemExit("No sample rows found.")

    parsed = []
    for row in rows:
        parsed.append((datetime.fromisoformat(row["timestamp"]).timestamp(), row))
    latest_source_ts = max(ts for ts, _ in parsed)
    now = time.time()
    card_tokens: dict[str, str] = {}

    init_atm_db()
    inserted = 0
    for source_ts, row in sorted(parsed, key=lambda item: item[0]):
        card_ref = row["card_ref"]
        if card_ref not in card_tokens:
            card_tokens[card_ref] = f"{len(card_tokens) + 1:04d}"
        replayed_ts = now - (latest_source_ts - source_ts)
        add_atm_event(
            atm_id="ATM-001",
            event_type=row["txn_type"],
            status=row["status"],
            severity="MEDIUM" if row["status"].upper() == "FAILED" else "INFO",
            card_last4=card_tokens[card_ref],
            amount=float(row["amount"]),
            message=(
                "REPLAYED SANITIZED UPSTREAM DEMO SAMPLE; source transaction "
                f"{row['txn_id']}; not a live banking event"
            ),
            timestamp=replayed_ts,
        )
        inserted += 1

    print(f"Replayed {inserted} sanitized sample transactions into ATM-001.")
    print("Source time gaps were preserved; timestamps were shifted to end now.")
    print("Run POST /atm-behavior/analyze?atm_id=ATM-001&window_minutes=10080")


if __name__ == "__main__":
    main()
