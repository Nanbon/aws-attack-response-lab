"""Make a CSV of 200 obviously fake customer records for the lab.

Every name starts with "FAKE". Emails use example.com, a domain that is
reserved for examples. Phone numbers use 555-01xx, which is set aside for
fiction. Nothing here is based on real people or real work.
"""

import csv
import random
from pathlib import Path

RECORD_COUNT = 200
OUTPUT_FILE = Path(__file__).parent / "fake_customers.csv"

# Same seed every time, so the file comes out the same on every run.
random.seed(2026)

PLANS = ["Basic", "Standard", "Premium"]

with OUTPUT_FILE.open("w", newline="") as f:
    writer = csv.writer(f)
    writer.writerow(
        ["customer_id", "name", "email", "phone", "plan", "monthly_fee_usd", "balance_usd"]
    )
    for i in range(1, RECORD_COUNT + 1):
        number = f"{i:04d}"
        writer.writerow(
            [
                f"FAKE-{number}",
                f"FAKE Customer {number}",
                f"fake.customer{number}@example.com",
                f"555-01{random.randint(0, 99):02d}",
                random.choice(PLANS),
                f"{random.choice([9.99, 19.99, 49.99]):.2f}",
                f"{random.uniform(0, 500):.2f}",
            ]
        )

print(f"Wrote {RECORD_COUNT} fake records to {OUTPUT_FILE}")
