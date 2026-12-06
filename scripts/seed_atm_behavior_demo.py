"""Insert clearly synthetic ATM events to demonstrate behavioral alerts.

Run from the repository root after dependencies are installed:
    python scripts/seed_atm_behavior_demo.py
"""
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from database.atm_db import add_atm_event, init_atm_db


def main() -> None:
    init_atm_db()
    now = time.time()
    samples = [
        ("WITHDRAW", "SUCCESS", 5000),
        ("WITHDRAW", "FAILED", 6000),
        ("WITHDRAW", "FAILED", 7000),
        ("DEPOSIT", "SUCCESS", 8500),
        ("WITHDRAW", "SUCCESS", 9000),
    ]
    for index, (event_type, status, amount) in enumerate(samples):
        add_atm_event(
            "ATM-002", event_type, status,
            "MEDIUM" if status == "FAILED" else "INFO",
            card_last4="4242", amount=amount,
            message="SYNTHETIC DEMO EVENT - not a real customer transaction",
            timestamp=now - (len(samples) - index) * 45,
        )
    print("Inserted 5 synthetic behavior-demo events for ATM-002 / CARD ending 4242.")
    print("Run POST /atm-behavior/analyze?atm_id=ATM-002&window_minutes=60 to analyze them.")


if __name__ == "__main__":
    main()
