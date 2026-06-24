import os
from datetime import datetime


LOG_FILE = "logs/alerts.log"


def initialize_logger():
    """
    Create logs folder and alert log file if not exists.
    """

    os.makedirs("logs", exist_ok=True)

    if not os.path.exists(LOG_FILE):
        with open(LOG_FILE, "w") as file:
            file.write("Advanced ML Network Anomaly Detector - Alert Log\n")
            file.write("=" * 80 + "\n")


def log_alert(features, status, attack_type, score):
    """
    Save anomaly alert details into logs/alerts.log.
    """

    initialize_logger()

    log_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    log_entry = (
        f"[{log_time}] "
        f"STATUS={status} | "
        f"ATTACK={attack_type} | "
        f"SRC={features['src_ip']}:{features['src_port']} -> "
        f"DST={features['dst_ip']}:{features['dst_port']} | "
        f"PROTO={features['protocol']} | "
        f"SIZE={features['packet_size']} | "
        f"TTL={features['ttl']} | "
        f"FLAGS={features['tcp_flags']} | "
        f"SCORE={score:.4f}\n"
    )

    with open(LOG_FILE, "a") as file:
        file.write(log_entry)
