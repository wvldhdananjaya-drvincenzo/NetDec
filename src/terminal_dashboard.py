from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.layout import Layout
from rich.live import Live
from rich.text import Text
from datetime import datetime
from collections import deque


console = Console()

MAX_ALERTS = 12

stats = {
    "total_packets": 0,
    "normal_packets": 0,
    "anomaly_packets": 0,
    "latest_src": "-",
    "latest_dst": "-",
    "latest_protocol": "-",
    "latest_attack": "-",
    "latest_score": 0.0,
    "start_time": datetime.now()
}

recent_alerts = deque(maxlen=MAX_ALERTS)


def update_dashboard_data(features, status, attack_type, score):
    """
    Update packet statistics and alert table data.
    """

    stats["total_packets"] += 1

    if status == "NORMAL":
        stats["normal_packets"] += 1
    else:
        stats["anomaly_packets"] += 1

    stats["latest_src"] = f"{features['src_ip']}:{features['src_port']}"
    stats["latest_dst"] = f"{features['dst_ip']}:{features['dst_port']}"
    stats["latest_protocol"] = str(features["protocol"])
    stats["latest_attack"] = attack_type
    stats["latest_score"] = score

    if status == "ANOMALY":
        recent_alerts.appendleft({
            "time": features["timestamp"],
            "src": stats["latest_src"],
            "dst": stats["latest_dst"],
            "attack": attack_type,
            "score": f"{score:.4f}"
        })


def get_runtime():
    """
    Calculate dashboard running time.
    """

    runtime = datetime.now() - stats["start_time"]
    total_seconds = int(runtime.total_seconds())

    hours = total_seconds // 3600
    minutes = (total_seconds % 3600) // 60
    seconds = total_seconds % 60

    return f"{hours:02d}:{minutes:02d}:{seconds:02d}"


def build_stats_table():
    """
    Build main statistics table.
    """

    table = Table(title="Live Network Detection Statistics", expand=True)

    table.add_column("Metric", style="bold")
    table.add_column("Value")

    table.add_row("Runtime", get_runtime())
    table.add_row("Total Packets", str(stats["total_packets"]))
    table.add_row("Normal Packets", str(stats["normal_packets"]))
    table.add_row("Anomaly Packets", str(stats["anomaly_packets"]))

    if stats["total_packets"] > 0:
        anomaly_rate = (stats["anomaly_packets"] / stats["total_packets"]) * 100
    else:
        anomaly_rate = 0

    table.add_row("Anomaly Rate", f"{anomaly_rate:.2f}%")
    table.add_row("Latest Source", stats["latest_src"])
    table.add_row("Latest Destination", stats["latest_dst"])
    table.add_row("Latest Protocol", stats["latest_protocol"])
    table.add_row("Latest Attack Type", stats["latest_attack"])
    table.add_row("Latest Score", f"{stats['latest_score']:.4f}")

    return table


def build_alert_table():
    """
    Build recent anomaly alert table.
    """

    table = Table(title="Recent Anomaly Alerts", expand=True)

    table.add_column("Time")
    table.add_column("Source")
    table.add_column("Destination")
    table.add_column("Attack Type")
    table.add_column("Score")

    if not recent_alerts:
        table.add_row("-", "-", "-", "No alerts yet", "-")
        return table

    for alert in recent_alerts:
        table.add_row(
            alert["time"],
            alert["src"],
            alert["dst"],
            alert["attack"],
            alert["score"]
        )

    return table


def build_dashboard():
    """
    Build full terminal dashboard layout.
    """

    layout = Layout()

    title = Text("Advanced ML Network Anomaly Detector - Terminal Dashboard", style="bold")
    subtitle = Text("Real-Time Detection | Isolation Forest | Attack Classification | Alert Logging")

    header_text = Text()
    header_text.append(title)
    header_text.append("\n")
    header_text.append(subtitle)

    layout.split_column(
        Layout(Panel(header_text), size=4),
        Layout(name="main")
    )

    layout["main"].split_row(
        Layout(Panel(build_stats_table()), ratio=1),
        Layout(Panel(build_alert_table()), ratio=2)
    )

    return layout
