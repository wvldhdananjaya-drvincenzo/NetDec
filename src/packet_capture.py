from scapy.all import sniff
from feature_extraction import extract_packet_features
from csv_logger import initialize_csv, save_features_to_csv
from interface_selector import choose_interface, validate_interface
import argparse


def process_packet(packet):
    """
    Capture packet, extract features, print them, and save to CSV.
    """

    features = extract_packet_features(packet)

    if features is None:
        return

    save_features_to_csv(features)

    print(
        f"[{features['timestamp']}] "
        f"SRC={features['src_ip']}:{features['src_port']} -> "
        f"DST={features['dst_ip']}:{features['dst_port']} | "
        f"PROTO={features['protocol']} | "
        f"SIZE={features['packet_size']} | "
        f"TTL={features['ttl']} | "
        f"FLAGS={features['tcp_flags']} | "
        f"SAVED=YES"
    )


def start_capture(interface):
    """
    Start real-time packet capture, feature extraction, and CSV saving.
    """

    initialize_csv()

    print("=" * 90)
    print("Advanced ML Network Anomaly Detector")
    print("Real-Time Packet Capture + Feature Extraction + CSV Saving")
    print("=" * 90)
    print(f"[INFO] Selected interface: {interface}")
    print("[INFO] Saving features to: data/live_traffic_features.csv")
    print("[INFO] Press CTRL + C to stop")
    print("=" * 90)

    try:
        sniff(
            iface=interface,
            prn=process_packet,
            store=False
        )

    except PermissionError:
        print("\n[ERROR] Permission denied.")
        print("Run with sudo:")
        print(f"sudo venv/bin/python src/packet_capture.py -i {interface}")

    except KeyboardInterrupt:
        print("\n[INFO] Packet capture stopped.")

    except Exception as e:
        print(f"\n[ERROR] {e}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Real-Time Packet Capture + Feature Extraction + CSV Saving"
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

    start_capture(selected_interface)
