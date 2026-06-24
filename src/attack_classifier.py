from collections import defaultdict, deque
from datetime import datetime, timedelta


# Store recent traffic history
traffic_window = deque(maxlen=5000)

# Tracking dictionaries
src_ip_counter = defaultdict(int)
dst_ip_counter = defaultdict(int)
dst_port_counter = defaultdict(int)
dns_counter = defaultdict(int)
syn_counter = defaultdict(int)
failed_connection_counter = defaultdict(int)


def update_traffic_history(features):
    """
    Store recent traffic features for attack classification.
    """

    now = datetime.now()

    traffic_window.append({
        "time": now,
        "src_ip": features["src_ip"],
        "dst_ip": features["dst_ip"],
        "src_port": features["src_port"],
        "dst_port": features["dst_port"],
        "protocol": features["protocol"],
        "packet_size": features["packet_size"],
        "ttl": features["ttl"],
        "tcp_flags": features["tcp_flags"]
    })


def get_recent_packets(seconds=10):
    """
    Get packets captured in the last X seconds.
    """

    now = datetime.now()
    recent_packets = []

    for item in traffic_window:
        if now - item["time"] <= timedelta(seconds=seconds):
            recent_packets.append(item)

    return recent_packets


def classify_attack(features, ml_status):
    """
    Identify possible attack type using rule-based logic.

    Protocol numbers:
    TCP  = 6
    UDP  = 17
    ICMP = 1

    Common TCP flags:
    SYN = 2
    ACK = 16
    PSH+ACK = 24
    FIN+ACK = 17
    RST = 4
    """

    update_traffic_history(features)

    if ml_status == "NORMAL":
        return "Normal Traffic"

    recent_packets = get_recent_packets(seconds=10)

    src_ip = features["src_ip"]
    dst_ip = features["dst_ip"]
    dst_port = features["dst_port"]
    protocol = features["protocol"]
    tcp_flags = features["tcp_flags"]
    packet_size = features["packet_size"]

    same_src_packets = [
        p for p in recent_packets
        if p["src_ip"] == src_ip
    ]

    same_dst_packets = [
        p for p in recent_packets
        if p["dst_ip"] == dst_ip
    ]

    same_src_to_dst_packets = [
        p for p in recent_packets
        if p["src_ip"] == src_ip and p["dst_ip"] == dst_ip
    ]

    unique_dst_ports = set(
        p["dst_port"] for p in same_src_to_dst_packets
        if p["dst_port"] != 0
    )

    syn_packets = [
        p for p in same_src_to_dst_packets
        if p["protocol"] == 6 and p["tcp_flags"] == 2
    ]

    dns_packets = [
        p for p in same_src_packets
        if p["protocol"] == 17 and p["dst_port"] == 53
    ]

    large_packets = [
        p for p in same_src_packets
        if p["packet_size"] > 1200
    ]

    # 1. Port Scan Detection
    # Same source scanning many ports of same destination
    if len(unique_dst_ports) >= 10 and len(same_src_to_dst_packets) >= 15:
        return "Port Scan"

    # 2. Brute Force Detection
    # Many TCP SYN packets to login/service ports
    brute_force_ports = {21, 22, 23, 25, 80, 110, 143, 443, 445, 3389, 5900, 8080}

    if (
        dst_port in brute_force_ports
        and len(syn_packets) >= 10
    ):
        return "Brute Force"

    # 3. DDoS / Flood Detection
    # Many packets targeting same destination in short time
    if len(same_dst_packets) >= 100:
        return "Possible DDoS / Flood Attack"

    # 4. Suspicious DNS Detection
    # Too many DNS requests from same source
    if len(dns_packets) >= 20:
        return "Suspicious DNS"

    # 5. Malware-like Traffic
    # Strange outbound traffic, uncommon ports, or large repeated packets
    common_ports = {
        20, 21, 22, 23, 25, 53, 67, 68, 80, 110, 123,
        143, 443, 445, 993, 995, 3389, 8080
    }

    if (
        dst_port not in common_ports
        and protocol in [6, 17]
        and len(same_src_packets) >= 10
    ):
        return "Malware-like Traffic"

    if len(large_packets) >= 10:
        return "Malware-like Traffic / Data Exfiltration"

    return "Unknown Anomaly"
