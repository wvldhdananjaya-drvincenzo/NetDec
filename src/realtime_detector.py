from scapy.all import sniff
from feature_extraction import extract_packet_features
from attack_classifier import classify_attack
from logger import initialize_logger, log_alert
from terminal_dashboard import update_dashboard_data, build_dashboard
from interface_selector import choose_interface, validate_interface
from rich.live import Live

import argparse
import joblib
import pandas as pd
import os
import sys


# Allow importing Telegram alert from alerts folder
sys.path.append(os.path.abspath("alerts"))

try:
    from telegram_alert import send_telegram_alert
except Exception:
    send_telegram_alert = None


MODEL_PATH = "models/isolation_forest_model.pkl"
SCALER_PATH = "models/scaler.pkl"

FEATURE_COLUMNS = [
    "src_port",
    "dst_port",
    "protocol",
    "packet_size",
    "ttl",
    "tcp_flags"
]


def load_model_and_scaler():
    """
    Load trained Isolation Forest model and scaler.
    """

    if not os.path.exists(MODEL_PATH):
        raise FileNotFoundError(f"Model not found: {MODEL_PATH}")

    if not os.path.exists(SCALER_PATH):
        raise FileNotFoundError(f"Scaler not found: {SCALER_PATH}")

    model = joblib.load(MODEL_PATH)
    scaler = joblib.load(SCALER_PATH)

    return model, scaler


def prepare_features_for_ml(features):
    """
    Convert extracted packet features into ML input format.
    """

    data = {
        "src_port": [features["src_port"]],
        "dst_port": [features["dst_port"]],
        "protocol": [features["protocol"]],
        "packet_size": [features["packet_size"]],
        "ttl": [features["ttl"]],
        "tcp_flags": [features["tcp_flags"]]
    }

    df = pd.DataFrame(data, columns=FEATURE_COLUMNS)

    return df


def detect_anomaly(features, model, scaler):
    """
    Detect whether packet is normal or anomalous.

    Isolation Forest output:
    1  = Normal
    -1 = Anomaly
    """

    df = prepare_features_for_ml(features)
    scaled_features = scaler.transform(df)

    prediction = model.predict(scaled_features)[0]
    anomaly_score = model.decision_function(scaled_features)[0]

    if prediction == -1:
        return "ANOMALY", anomaly_score
    else:
        return "NORMAL", anomaly_score


def send_optional_telegram_alert(features, attack_type, score):
    """
    Send Telegram alert only if Telegram alert module is available.
    """

    if send_telegram_alert is None:
        return

    alert_message = (
        "🚨 Network Anomaly Detected\n"
        f"Attack Type: {attack_type}\n"
        f"Source: {features['src_ip']}:{features['src_port']}\n"
        f"Destination: {features['dst_ip']}:{features['dst_port']}\n"
        f"Protocol: {features['protocol']}\n"
        f"Packet Size: {features['packet_size']}\n"
        f"TTL: {features['ttl']}\n"
        f"TCP Flags: {features['tcp_flags']}\n"
        f"Score: {score:.4f}"
    )

    try:
        send_telegram_alert(alert_message)
    except Exception:
        pass


def process_packet(packet, model, scaler, live):
    """
    Capture packet, extract features, detect anomaly,
    classify attack, log alert, send Telegram alert,
    and update terminal dashboard.
    """

    features = extract_packet_features(packet)

    if features is None:
        return

    status, score = detect_anomaly(features, model, scaler)
    attack_type = classify_attack(features, status)

    if status == "ANOMALY":
        log_alert(features, status, attack_type, score)
        send_optional_telegram_alert(features, attack_type, score)

    update_dashboard_data(features, status, attack_type, score)
    live.update(build_dashboard())


def start_realtime_detection(interface):
    """
    Start real-time ML anomaly detection with Rich terminal dashboard.
    """

    print("=" * 100)
    print("Advanced ML Network Anomaly Detector")
    print("Real-Time ML Detection + Attack Classification + Terminal Dashboard")
    print("=" * 100)

    model, scaler = load_model_and_scaler()
    initialize_logger()

    print("[INFO] Isolation Forest model loaded successfully.")
    print("[INFO] Scaler loaded successfully.")
    print("[INFO] Attack classifier loaded successfully.")
    print("[INFO] Alert logger loaded successfully.")
    print("[INFO] Terminal dashboard loaded successfully.")

    if send_telegram_alert is not None:
        print("[INFO] Telegram alert module loaded successfully.")
    else:
        print("[INFO] Telegram alert module not loaded. Continuing without Telegram alerts.")

    print(f"[INFO] Selected interface: {interface}")
    print("[INFO] Press CTRL + C to stop")
    print("=" * 100)

    try:
        with Live(build_dashboard(), refresh_per_second=4, screen=True) as live:
            sniff(
                iface=interface,
                prn=lambda packet: process_packet(packet, model, scaler, live),
                store=False
            )

    except PermissionError:
        print("\n[ERROR] Permission denied.")
        print("Run with sudo:")
        print(f"sudo venv/bin/python src/realtime_detector.py -i {interface}")

    except KeyboardInterrupt:
        print("\n[INFO] Real-time dashboard stopped.")

    except Exception as e:
        print(f"\n[ERROR] {e}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Real-Time ML Network Anomaly Detection Terminal Dashboard"
    )

    parser.add_argument(
        "-i",
        "--interface",
        required=False,
        help="Network interface name, example: wlan0"
    )

    args = parser.parse_args()

    if args.interface:
        selected_interface = args.interface
        validate_interface(selected_interface)
    else:
        selected_interface = choose_interface()

    start_realtime_detection(selected_interface)
