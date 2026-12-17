from datetime import datetime, timedelta, timezone

import numpy as np
import pandas as pd

from config import DATA_DIR


def random_ip(rng, private=True):
    if private:
        return f"10.{rng.integers(0, 255)}.{rng.integers(0, 255)}.{rng.integers(1, 255)}"
    return f"{rng.integers(20, 220)}.{rng.integers(0, 255)}.{rng.integers(0, 255)}.{rng.integers(1, 255)}"


def generate_demo_data(n_rows=6000, seed=42):
    """Create synthetic flow-style data for academic demonstration/testing only."""
    rng = np.random.default_rng(seed)
    labels = rng.choice(
        ["BENIGN", "DDoS", "DoS", "Brute Force", "Port Scan", "Botnet"],
        size=n_rows,
        p=[0.62, 0.10, 0.08, 0.07, 0.08, 0.05],
    )
    protocols = ["TCP", "UDP", "ICMP"]
    base_time = datetime.now(timezone.utc) - timedelta(seconds=n_rows * 2)
    rows = []

    for i, label in enumerate(labels):
        attack = label != "BENIGN"
        intensity = rng.uniform(0.8, 1.2)

        if label == "DDoS":
            packets = rng.normal(12000, 2500) * intensity
            duration = rng.normal(1.2, 0.3)
            dst_port = int(rng.choice([80, 443, 53]))
        elif label == "DoS":
            packets = rng.normal(7000, 1800) * intensity
            duration = rng.normal(2.0, 0.5)
            dst_port = int(rng.choice([80, 443, 8080]))
        elif label == "Port Scan":
            packets = rng.normal(1500, 500) * intensity
            duration = rng.normal(0.8, 0.2)
            dst_port = int(rng.integers(1, 65535))
        elif label == "Brute Force":
            packets = rng.normal(3000, 900) * intensity
            duration = rng.normal(4.0, 1.0)
            dst_port = int(rng.choice([21, 22, 23, 3389]))
        elif label == "Botnet":
            packets = rng.normal(4500, 1000) * intensity
            duration = rng.normal(3.0, 0.8)
            dst_port = int(rng.choice([53, 80, 443, 6667]))
        else:
            packets = rng.normal(900, 250) * intensity
            duration = rng.normal(6.0, 1.5)
            dst_port = int(rng.choice([53, 80, 443, 993]))

        packets = max(10, packets)
        duration = max(0.1, duration)
        total_fwd = max(1, int(packets * rng.uniform(0.45, 0.75)))
        total_bwd = max(1, int(packets - total_fwd))
        fwd_len = max(40, rng.normal(500 if attack else 350, 90))
        bwd_len = max(40, rng.normal(450 if attack else 320, 90))
        total_fwd_bytes = total_fwd * fwd_len
        total_bwd_bytes = total_bwd * bwd_len
        protocol = str(rng.choice(protocols, p=[0.72, 0.23, 0.05]))

        rows.append({
            "Timestamp": (base_time + timedelta(seconds=i * 2)).isoformat(),
            "Source IP": random_ip(rng, private=not attack or rng.random() > 0.35),
            "Destination IP": random_ip(rng, private=True),
            "Source Port": int(rng.integers(1024, 65535)),
            "Destination Port": dst_port,
            "Protocol": protocol,
            "Flow Duration": duration,
            "Total Fwd Packets": total_fwd,
            "Total Backward Packets": total_bwd,
            "Total Length of Fwd Packets": total_fwd_bytes,
            "Total Length of Bwd Packets": total_bwd_bytes,
            "Flow Bytes/s": (total_fwd_bytes + total_bwd_bytes) / duration,
            "Flow Packets/s": packets / duration,
            "Fwd Packet Length Mean": fwd_len,
            "Bwd Packet Length Mean": bwd_len,
            "SYN Flag Count": int(label in ["DDoS", "DoS", "Port Scan"] and rng.random() > 0.2),
            "ACK Flag Count": int(rng.random() > (0.35 if attack else 0.55)),
            "Average Packet Size": (fwd_len + bwd_len) / 2,
            "Label": label,
        })

    df = pd.DataFrame(rows)
    output = DATA_DIR / "demo_network_traffic.csv"
    df.to_csv(output, index=False)
    print(f"Created {output} with shape {df.shape}")
    print("Label distribution:")
    print(df["Label"].value_counts())
    return output


if __name__ == "__main__":
    generate_demo_data()

