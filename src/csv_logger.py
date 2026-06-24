import csv
import os


CSV_FILE = "data/live_traffic_features.csv"

CSV_HEADERS = [
    "timestamp",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "packet_size",
    "ttl",
    "tcp_flags"
]


def initialize_csv():
    """
    Create CSV file with headers if it does not exist.
    """

    os.makedirs("data", exist_ok=True)

    if not os.path.exists(CSV_FILE):
        with open(CSV_FILE, mode="w", newline="") as file:
            writer = csv.DictWriter(file, fieldnames=CSV_HEADERS)
            writer.writeheader()


def save_features_to_csv(features):
    """
    Save extracted packet features into CSV file.
    """

    if features is None:
        return

    with open(CSV_FILE, mode="a", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=CSV_HEADERS)
        writer.writerow(features)
