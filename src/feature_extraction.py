from scapy.all import IP, TCP, UDP, ICMP
from datetime import datetime


def get_protocol_number(packet):
    """
    Convert protocol into numeric value for ML.
    TCP  = 6
    UDP  = 17
    ICMP = 1
    OTHER = 0
    """
    if packet.haslayer(TCP):
        return 6
    elif packet.haslayer(UDP):
        return 17
    elif packet.haslayer(ICMP):
        return 1
    else:
        return 0


def extract_packet_features(packet):
    """
    Extract useful features from each live packet.
    """

    if not packet.haslayer(IP):
        return None

    src_ip = packet[IP].src
    dst_ip = packet[IP].dst

    src_port = 0
    dst_port = 0
    tcp_flags = 0

    if packet.haslayer(TCP):
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
        tcp_flags = int(packet[TCP].flags)

    elif packet.haslayer(UDP):
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport

    features = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": get_protocol_number(packet),
        "packet_size": len(packet),
        "ttl": packet[IP].ttl,
        "tcp_flags": tcp_flags
    }

    return features
