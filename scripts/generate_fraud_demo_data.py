#!/usr/bin/env python3
"""Deterministic Synthetic Fraud and Transaction Dataset Generator for AEGIS.

Generates a realistic benchmark transaction dataset containing:
  1. NORMAL TRANSACTIONS: Legitimate consumer accounts with unique devices, standard IPs, and typical amounts.
  2. COORDINATED FRAUD RING: 8–10 interconnected accounts sharing 2–3 hardware devices and proxy IPs,
     transacting at high velocity with crypto/luxury merchants.

NOTICE:
  This dataset is strictly [DEMO / SYNTHETIC] generated for offline demonstration, unit testing,
  and hackathon evaluation.
"""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import random
import sys
from typing import Any, Dict, List

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from aegis.fraud.schemas import Transaction


def generate_fraud_dataset(
    n_normal_accounts: int = 25,
    n_fraud_accounts: int = 9,
    seed: int = 42,
) -> List[Transaction]:
    """Generate deterministic synthetic financial transactions with an embedded coordinated fraud ring."""
    random.seed(seed)
    base_time = datetime(2026, 10, 8, 12, 0, 0, tzinfo=timezone.utc)
    transactions: List[Transaction] = []

    merchants_normal = [
        "merch-supermarket-01",
        "merch-coffee-chain-02",
        "merch-utility-power",
        "merch-ecommerce-global",
        "merch-gas-station-05",
    ]
    merchants_fraud = [
        "merch-crypto-gateway-01",
        "merch-luxury-watches-02",
        "merch-p2p-escrow-03",
    ]

    # --------------------------------------------------------------------------
    # 1. NORMAL CONSUMER TRAFFIC (Baseline)
    # --------------------------------------------------------------------------
    for i in range(1, n_normal_accounts + 1):
        acc_id = f"acc-norm-{i:03d}"
        dev_id = f"dev-norm-{i:03d}"
        ip_addr = f"198.51.100.{10 + i}"
        card_id = f"card-norm-{i:04d}"

        # 2 to 4 transactions per normal user
        n_tx = random.randint(2, 4)
        for t in range(n_tx):
            tx_time = base_time + timedelta(minutes=random.randint(1, 300))
            amount = round(random.uniform(12.50, 185.00), 2)
            merch = random.choice(merchants_normal)

            tx = Transaction(
                transaction_id=f"tx-norm-{i:03d}-{t+1:02d}",
                timestamp=tx_time,
                account_id=acc_id,
                card_id=card_id,
                device_id=dev_id,
                ip_address=ip_addr,
                merchant_id=merch,
                amount=amount,
                currency="USD",
                channel="mobile" if i % 2 == 0 else "web",
                is_fraud=False,
                metadata={"synthetic_type": "normal_consumer"},
            )
            transactions.append(tx)

    # --------------------------------------------------------------------------
    # 2. COORDINATED FRAUD RING (Synthetic Cluster)
    # --------------------------------------------------------------------------
    shared_devices = ["dev-mule-shared-A", "dev-mule-shared-B", "dev-mule-shared-C"]
    shared_ips = ["203.0.113.88", "203.0.113.89"]
    shared_cards = ["card-stolen-9901", "card-stolen-9902", "card-stolen-9903"]

    for i in range(1, n_fraud_accounts + 1):
        acc_id = f"acc-syndicate-{i:03d}"

        # Assign shared infrastructure
        dev_id = shared_devices[i % len(shared_devices)]
        ip_addr = shared_ips[i % len(shared_ips)]
        card_id = shared_cards[i % len(shared_cards)]

        # Higher transaction frequency with large amounts
        n_tx = random.randint(3, 5)
        for t in range(n_tx):
            tx_time = base_time + timedelta(minutes=random.randint(180, 360))
            amount = round(random.uniform(950.00, 4850.00), 2)
            merch = random.choice(merchants_fraud)

            # Some transactions are direct P2P transfers within the syndicate
            target_acc = None
            if t == 0 and i > 1:
                target_acc = f"acc-syndicate-001"  # Cash-out mule hub

            tx = Transaction(
                transaction_id=f"tx-fraud-{i:03d}-{t+1:02d}",
                timestamp=tx_time,
                account_id=acc_id,
                card_id=card_id,
                device_id=dev_id,
                ip_address=ip_addr,
                merchant_id=merch,
                target_account_id=target_acc,
                amount=amount,
                currency="USD",
                channel="web",
                is_fraud=True,
                metadata={"synthetic_type": "fraud_syndicate", "ring_id": "ring-cluster-001"},
            )
            transactions.append(tx)

    # Sort transactions chronologically
    transactions.sort(key=lambda x: x.timestamp)
    return transactions


def save_dataset(transactions: List[Transaction], output_path: str = "data/synthetic_fraud_transactions.json") -> Path:
    """Save generated transactions to a JSON artifact."""
    p = Path(output_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "w") as f:
        json.dump([t.model_dump(mode="json") for t in transactions], f, indent=2)
    return p


def main():
    print("================================================================================")
    print("🛡️ AEGIS SYNTHETIC FRAUD DATASET GENERATOR")
    print("   [DEMO / SYNTHETIC DATASET GENERATION]")
    print("================================================================================")

    txs = generate_fraud_dataset(n_normal_accounts=25, n_fraud_accounts=9, seed=42)
    out_file = save_dataset(txs)

    normal_count = sum(1 for t in txs if not t.is_fraud)
    fraud_count = sum(1 for t in txs if t.is_fraud)

    print(f"✅ Generated {len(txs)} total transactions:")
    print(f"   • Normal Transactions: {normal_count} (across 25 accounts)")
    print(f"   • Fraud Syndicate Transactions: {fraud_count} (across 9 accounts, sharing 3 devices & 2 IPs)")
    print(f"📁 Saved dataset to: {out_file.resolve()}\n")


if __name__ == "__main__":
    main()
