import sys
import os
import argparse
import joblib
import pandas as pd

from PyQt5.QtWidgets import (
    QApplication,
    QMainWindow,
    QWidget,
    QVBoxLayout,
    QLabel,
    QTableWidget,
    QTableWidgetItem,
    QHeaderView,
    QHBoxLayout,
    QPushButton,
    QFrame,
    QGridLayout,
    QProgressBar,
    QComboBox,
    QMessageBox
)

from PyQt5.QtCore import QThread, pyqtSignal, Qt
from PyQt5.QtGui import QColor

from scapy.all import sniff, get_if_list


# Allow importing from src folder
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from feature_extraction import extract_packet_features
from attack_classifier import classify_attack
from logger import initialize_logger, log_alert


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


class PacketSnifferThread(QThread):
    packet_signal = pyqtSignal(dict)
    error_signal = pyqtSignal(str)

    def __init__(self, interface):
        super().__init__()
        self.interface = interface
        self.running = True
        self.model = None
        self.scaler = None

    def load_model_and_scaler(self):
        if not os.path.exists(MODEL_PATH):
            raise FileNotFoundError(
                "ML model not found. First capture normal traffic and train the model.\n\n"
                "Run:\n"
                "sudo venv/bin/python src/packet_capture.py\n\n"
                "Then:\n"
                "python src/train_model.py"
            )

        if not os.path.exists(SCALER_PATH):
            raise FileNotFoundError(
                "Scaler not found. First capture normal traffic and train the model.\n\n"
                "Run:\n"
                "python src/train_model.py"
            )

        self.model = joblib.load(MODEL_PATH)
        self.scaler = joblib.load(SCALER_PATH)

    def prepare_features_for_ml(self, features):
        data = {
            "src_port": [features["src_port"]],
            "dst_port": [features["dst_port"]],
            "protocol": [features["protocol"]],
            "packet_size": [features["packet_size"]],
            "ttl": [features["ttl"]],
            "tcp_flags": [features["tcp_flags"]]
        }

        return pd.DataFrame(data, columns=FEATURE_COLUMNS)

    def detect_anomaly(self, features):
        df = self.prepare_features_for_ml(features)
        scaled_features = self.scaler.transform(df)

        prediction = self.model.predict(scaled_features)[0]
        score = self.model.decision_function(scaled_features)[0]

        if prediction == -1:
            return "ANOMALY", score

        return "NORMAL", score

    def process_packet(self, packet):
        if not self.running:
            return True

        features = extract_packet_features(packet)

        if features is None:
            return

        status, score = self.detect_anomaly(features)
        attack_type = classify_attack(features, status)

        if status == "ANOMALY":
            log_alert(features, status, attack_type, score)

        packet_data = {
            "timestamp": features["timestamp"],
            "status": status,
            "attack_type": attack_type,
            "src": f"{features['src_ip']}:{features['src_port']}",
            "dst": f"{features['dst_ip']}:{features['dst_port']}",
            "protocol": str(features["protocol"]),
            "packet_size": str(features["packet_size"]),
            "ttl": str(features["ttl"]),
            "tcp_flags": str(features["tcp_flags"]),
            "score": f"{score:.4f}"
        }

        self.packet_signal.emit(packet_data)

    def run(self):
        try:
            initialize_logger()
            self.load_model_and_scaler()

            sniff(
                iface=self.interface,
                prn=self.process_packet,
                store=False,
                stop_filter=lambda packet: not self.running
            )

        except Exception as e:
            self.error_signal.emit(str(e))

    def stop(self):
        self.running = False


class StatCard(QFrame):
    def __init__(self, title, value, subtitle=""):
        super().__init__()

        self.setObjectName("StatCard")

        layout = QVBoxLayout()
        layout.setContentsMargins(18, 14, 18, 14)
        layout.setSpacing(5)

        self.title_label = QLabel(title)
        self.title_label.setObjectName("CardTitle")

        self.value_label = QLabel(value)
        self.value_label.setObjectName("CardValue")

        self.subtitle_label = QLabel(subtitle)
        self.subtitle_label.setObjectName("CardSubtitle")

        layout.addWidget(self.title_label)
        layout.addWidget(self.value_label)
        layout.addWidget(self.subtitle_label)

        self.setLayout(layout)

    def set_value(self, value):
        self.value_label.setText(value)


class MiniBarPanel(QFrame):
    def __init__(self):
        super().__init__()

        self.setObjectName("Panel")
        self.bars = []

        layout = QVBoxLayout()
        layout.setContentsMargins(18, 14, 18, 14)
        layout.setSpacing(8)

        title = QLabel("Live Traffic Activity")
        title.setObjectName("PanelTitle")

        subtitle = QLabel("Real-time packet activity visualization")
        subtitle.setObjectName("PanelSubtitle")

        layout.addWidget(title)
        layout.addWidget(subtitle)

        for _ in range(8):
            bar = QProgressBar()
            bar.setRange(0, 100)
            bar.setValue(10)
            bar.setTextVisible(False)
            bar.setFixedHeight(12)
            bar.setObjectName("MiniBar")
            self.bars.append(bar)
            layout.addWidget(bar)

        self.setLayout(layout)

    def update_bars(self, total_packets, anomaly_packets):
        base = total_packets % 100
        anomaly_boost = min(anomaly_packets * 5, 60)

        for index, bar in enumerate(self.bars):
            value = (base + index * 13 + anomaly_boost) % 100
            if value < 8:
                value = 8
            bar.setValue(value)


class DashboardWindow(QMainWindow):
    def __init__(self, default_interface=None):
        super().__init__()

        self.default_interface = default_interface
        self.sniffer_thread = None

        self.total_packets = 0
        self.normal_packets = 0
        self.anomaly_packets = 0
        self.port_scan_count = 0
        self.brute_force_count = 0
        self.dns_count = 0
        self.malware_count = 0

        self.setWindowTitle("NetDec - Advanced ML Network Anomaly Detection")
        self.setGeometry(80, 60, 1450, 850)

        self.init_ui()
        self.apply_styles()
        self.load_interfaces()

    def init_ui(self):
        root = QWidget()
        root.setObjectName("Root")

        main_layout = QVBoxLayout()
        main_layout.setContentsMargins(24, 20, 24, 20)
        main_layout.setSpacing(18)

        # Header
        header_layout = QHBoxLayout()

        title_box = QVBoxLayout()

        title = QLabel("NetDec")
        title.setObjectName("MainTitle")

        self.subtitle = QLabel("Advanced ML-Based Real-Time Network Anomaly Detection")
        self.subtitle.setObjectName("Subtitle")

        title_box.addWidget(title)
        title_box.addWidget(self.subtitle)

        self.status_pill = QLabel("● Stopped")
        self.status_pill.setObjectName("StatusStopped")
        self.status_pill.setAlignment(Qt.AlignCenter)
        self.status_pill.setFixedWidth(140)

        header_layout.addLayout(title_box)
        header_layout.addStretch()
        header_layout.addWidget(self.status_pill)

        main_layout.addLayout(header_layout)

        # Stat cards
        cards_layout = QHBoxLayout()
        cards_layout.setSpacing(16)

        self.total_card = StatCard("Traffic Volume", "0", "Total packets captured")
        self.normal_card = StatCard("Normal Traffic", "0", "ML status: normal")
        self.anomaly_card = StatCard("Anomalies", "0", "Suspicious packets detected")
        self.rate_card = StatCard("Anomaly Rate", "0.00%", "Live risk percentage")

        cards_layout.addWidget(self.total_card)
        cards_layout.addWidget(self.normal_card)
        cards_layout.addWidget(self.anomaly_card)
        cards_layout.addWidget(self.rate_card)

        main_layout.addLayout(cards_layout)

        # Middle panels
        middle_layout = QHBoxLayout()
        middle_layout.setSpacing(16)

        self.activity_panel = MiniBarPanel()

        # Attack intelligence panel
        attack_panel = QFrame()
        attack_panel.setObjectName("Panel")

        attack_layout = QGridLayout()
        attack_layout.setContentsMargins(18, 14, 18, 14)
        attack_layout.setSpacing(10)

        attack_title = QLabel("Attack Intelligence")
        attack_title.setObjectName("PanelTitle")

        attack_subtitle = QLabel("Classified suspicious activity")
        attack_subtitle.setObjectName("PanelSubtitle")

        self.port_scan_label = QLabel("Port Scan: 0")
        self.brute_force_label = QLabel("Brute Force: 0")
        self.dns_label = QLabel("Suspicious DNS: 0")
        self.malware_label = QLabel("Malware-like: 0")

        for label in [
            self.port_scan_label,
            self.brute_force_label,
            self.dns_label,
            self.malware_label
        ]:
            label.setObjectName("InfoText")

        attack_layout.addWidget(attack_title, 0, 0, 1, 2)
        attack_layout.addWidget(attack_subtitle, 1, 0, 1, 2)
        attack_layout.addWidget(self.port_scan_label, 2, 0)
        attack_layout.addWidget(self.brute_force_label, 2, 1)
        attack_layout.addWidget(self.dns_label, 3, 0)
        attack_layout.addWidget(self.malware_label, 3, 1)

        attack_panel.setLayout(attack_layout)

        # Control panel
        control_panel = QFrame()
        control_panel.setObjectName("Panel")

        control_layout = QVBoxLayout()
        control_layout.setContentsMargins(18, 14, 18, 14)
        control_layout.setSpacing(10)

        control_title = QLabel("Detection Control")
        control_title.setObjectName("PanelTitle")

        control_subtitle = QLabel("Select interface and start live detection")
        control_subtitle.setObjectName("PanelSubtitle")

        # Modern interface changer
        interface_card = QFrame()
        interface_card.setObjectName("InterfaceCard")

        interface_card_layout = QVBoxLayout()
        interface_card_layout.setContentsMargins(14, 12, 14, 12)
        interface_card_layout.setSpacing(8)

        interface_label = QLabel("NETWORK INTERFACE")
        interface_label.setObjectName("SmallLabel")

        self.selected_interface_label = QLabel("No interface selected")
        self.selected_interface_label.setObjectName("SelectedInterface")

        self.interface_combo = QComboBox()
        self.interface_combo.setObjectName("ModernInterfaceCombo")
        self.interface_combo.currentTextChanged.connect(self.update_selected_interface_label)

        interface_card_layout.addWidget(interface_label)
        interface_card_layout.addWidget(self.selected_interface_label)
        interface_card_layout.addWidget(self.interface_combo)

        interface_card.setLayout(interface_card_layout)

        self.refresh_button = QPushButton("Refresh Interfaces")
        self.start_button = QPushButton("Start Real-Time Detection")
        self.stop_button = QPushButton("Stop Detection")
        self.clear_button = QPushButton("Clear Table")

        self.refresh_button.setObjectName("SecondaryButton")
        self.start_button.setObjectName("PrimaryButton")
        self.stop_button.setObjectName("DangerButton")
        self.clear_button.setObjectName("SecondaryButton")

        self.refresh_button.clicked.connect(self.load_interfaces)
        self.start_button.clicked.connect(self.start_capture)
        self.stop_button.clicked.connect(self.stop_capture)
        self.clear_button.clicked.connect(self.clear_table)

        self.stop_button.setEnabled(False)

        control_layout.addWidget(control_title)
        control_layout.addWidget(control_subtitle)
        control_layout.addWidget(interface_card)
        control_layout.addWidget(self.refresh_button)
        control_layout.addWidget(self.start_button)
        control_layout.addWidget(self.stop_button)
        control_layout.addWidget(self.clear_button)
        control_layout.addStretch()

        control_panel.setLayout(control_layout)

        middle_layout.addWidget(self.activity_panel, 2)
        middle_layout.addWidget(attack_panel, 2)
        middle_layout.addWidget(control_panel, 1)

        main_layout.addLayout(middle_layout)

        # Table panel
        table_panel = QFrame()
        table_panel.setObjectName("Panel")

        table_layout = QVBoxLayout()
        table_layout.setContentsMargins(18, 14, 18, 14)

        table_title = QLabel("Live Packet Stream")
        table_title.setObjectName("PanelTitle")

        table_subtitle = QLabel("Wireshark-style real-time packet monitoring")
        table_subtitle.setObjectName("PanelSubtitle")

        self.table = QTableWidget()
        self.table.setColumnCount(10)
        self.table.setHorizontalHeaderLabels([
            "Time",
            "Status",
            "Attack Type",
            "Source",
            "Destination",
            "Protocol",
            "Size",
            "TTL",
            "Flags",
            "Score"
        ])

        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.setAlternatingRowColors(True)
        self.table.setSortingEnabled(False)
        self.table.verticalHeader().setVisible(False)
        self.table.setObjectName("PacketTable")

        table_layout.addWidget(table_title)
        table_layout.addWidget(table_subtitle)
        table_layout.addWidget(self.table)

        table_panel.setLayout(table_layout)

        main_layout.addWidget(table_panel)

        root.setLayout(main_layout)
        self.setCentralWidget(root)

    def load_interfaces(self):
        self.interface_combo.clear()

        try:
            interfaces = get_if_list()

            if not interfaces:
                QMessageBox.warning(self, "Interface Error", "No network interfaces found.")
                return

            self.interface_combo.addItems(interfaces)

            if self.default_interface and self.default_interface in interfaces:
                self.interface_combo.setCurrentText(self.default_interface)
            elif "wlan0" in interfaces:
                self.interface_combo.setCurrentText("wlan0")
            elif "eth0" in interfaces:
                self.interface_combo.setCurrentText("eth0")
            elif "lo" in interfaces:
                self.interface_combo.setCurrentText("lo")

            self.update_selected_interface_label()

        except Exception as e:
            QMessageBox.critical(self, "Interface Error", str(e))

    def update_selected_interface_label(self):
        selected = self.interface_combo.currentText().strip()

        if selected:
            self.selected_interface_label.setText(f"Active Selection: {selected}")
        else:
            self.selected_interface_label.setText("No interface selected")

    def apply_styles(self):
        self.setStyleSheet("""
            QWidget#Root {
                background-color: #f4f7fb;
                font-family: Arial;
            }

            QLabel#MainTitle {
                font-size: 38px;
                font-weight: 800;
                color: #111827;
            }

            QLabel#Subtitle {
                font-size: 14px;
                color: #6b7280;
            }

            QLabel#StatusStopped {
                background-color: #fee2e2;
                color: #991b1b;
                border-radius: 16px;
                padding: 8px;
                font-weight: bold;
            }

            QLabel#StatusRunning {
                background-color: #dcfce7;
                color: #166534;
                border-radius: 16px;
                padding: 8px;
                font-weight: bold;
            }

            QFrame#StatCard, QFrame#Panel {
                background-color: white;
                border-radius: 22px;
                border: 1px solid #e5e7eb;
            }

            QFrame#InterfaceCard {
                background-color: #f8fafc;
                border: 1px solid #e2e8f0;
                border-radius: 18px;
            }

            QLabel#CardTitle {
                font-size: 13px;
                color: #6b7280;
                font-weight: bold;
            }

            QLabel#CardValue {
                font-size: 32px;
                color: #111827;
                font-weight: 800;
            }

            QLabel#CardSubtitle {
                font-size: 12px;
                color: #9ca3af;
            }

            QLabel#PanelTitle {
                font-size: 16px;
                color: #111827;
                font-weight: 800;
            }

            QLabel#PanelSubtitle {
                font-size: 12px;
                color: #9ca3af;
                margin-bottom: 8px;
            }

            QLabel#InfoText {
                font-size: 14px;
                color: #374151;
                padding: 8px;
                background-color: #f9fafb;
                border-radius: 10px;
            }

            QLabel#SmallLabel {
                font-size: 12px;
                color: #64748b;
                font-weight: bold;
                letter-spacing: 1px;
            }

            QLabel#SelectedInterface {
                font-size: 15px;
                color: #0f172a;
                font-weight: 800;
                padding: 6px 0px;
            }

            QComboBox#ModernInterfaceCombo {
                background-color: white;
                color: #111827;
                border: 1px solid #cbd5e1;
                border-radius: 14px;
                padding: 11px;
                font-size: 13px;
                font-weight: bold;
            }

            QComboBox#ModernInterfaceCombo:hover {
                border: 1px solid #4f46e5;
            }

            QComboBox#ModernInterfaceCombo:disabled {
                background-color: #e5e7eb;
                color: #6b7280;
            }

            QPushButton {
                border: none;
                border-radius: 14px;
                padding: 12px;
                font-weight: bold;
                font-size: 13px;
            }

            QPushButton#PrimaryButton {
                background-color: #4f46e5;
                color: white;
            }

            QPushButton#PrimaryButton:hover {
                background-color: #4338ca;
            }

            QPushButton#DangerButton {
                background-color: #ef4444;
                color: white;
            }

            QPushButton#DangerButton:hover {
                background-color: #dc2626;
            }

            QPushButton#SecondaryButton {
                background-color: #e5e7eb;
                color: #111827;
            }

            QPushButton#SecondaryButton:hover {
                background-color: #d1d5db;
            }

            QPushButton:disabled {
                background-color: #d1d5db;
                color: #9ca3af;
            }

            QProgressBar#MiniBar {
                border: none;
                background-color: #e5e7eb;
                border-radius: 6px;
            }

            QProgressBar#MiniBar::chunk {
                background-color: #06b6d4;
                border-radius: 6px;
            }

            QTableWidget#PacketTable {
                background-color: white;
                alternate-background-color: #f9fafb;
                border: none;
                gridline-color: #e5e7eb;
                font-size: 12px;
                color: #111827;
            }

            QHeaderView::section {
                background-color: #f3f4f6;
                color: #374151;
                font-weight: bold;
                padding: 8px;
                border: none;
                border-bottom: 1px solid #e5e7eb;
            }
        """)

    def start_capture(self):
        selected_interface = self.interface_combo.currentText().strip()

        if not selected_interface:
            QMessageBox.warning(self, "Interface Error", "Please choose a network interface.")
            return

        available_interfaces = get_if_list()

        if selected_interface not in available_interfaces:
            QMessageBox.warning(
                self,
                "Interface Error",
                f"Interface '{selected_interface}' not found. Please refresh interfaces."
            )
            return

        self.status_pill.setText("● Running")
        self.status_pill.setObjectName("StatusRunning")
        self.status_pill.style().unpolish(self.status_pill)
        self.status_pill.style().polish(self.status_pill)

        self.interface_combo.setEnabled(False)
        self.refresh_button.setEnabled(False)
        self.selected_interface_label.setText(f"Running on: {selected_interface}")

        self.sniffer_thread = PacketSnifferThread(selected_interface)
        self.sniffer_thread.packet_signal.connect(self.add_packet_to_table)
        self.sniffer_thread.error_signal.connect(self.show_error)
        self.sniffer_thread.start()

        self.start_button.setEnabled(False)
        self.stop_button.setEnabled(True)

    def stop_capture(self):
        self.status_pill.setText("● Stopped")
        self.status_pill.setObjectName("StatusStopped")
        self.status_pill.style().unpolish(self.status_pill)
        self.status_pill.style().polish(self.status_pill)

        if self.sniffer_thread:
            self.sniffer_thread.stop()
            self.sniffer_thread.quit()
            self.sniffer_thread.wait(2000)
            self.sniffer_thread = None

        self.interface_combo.setEnabled(True)
        self.refresh_button.setEnabled(True)
        self.start_button.setEnabled(True)
        self.stop_button.setEnabled(False)

        self.update_selected_interface_label()

    def clear_table(self):
        self.table.setRowCount(0)

        self.total_packets = 0
        self.normal_packets = 0
        self.anomaly_packets = 0
        self.port_scan_count = 0
        self.brute_force_count = 0
        self.dns_count = 0
        self.malware_count = 0

        self.update_stats()

    def add_packet_to_table(self, packet_data):
        self.total_packets += 1

        if packet_data["status"] == "NORMAL":
            self.normal_packets += 1
        else:
            self.anomaly_packets += 1

        attack_name = packet_data["attack_type"].lower()

        if "port scan" in attack_name:
            self.port_scan_count += 1
        elif "brute force" in attack_name:
            self.brute_force_count += 1
        elif "dns" in attack_name:
            self.dns_count += 1
        elif "malware" in attack_name:
            self.malware_count += 1

        row = self.table.rowCount()
        self.table.insertRow(row)

        values = [
            packet_data["timestamp"],
            packet_data["status"],
            packet_data["attack_type"],
            packet_data["src"],
            packet_data["dst"],
            packet_data["protocol"],
            packet_data["packet_size"],
            packet_data["ttl"],
            packet_data["tcp_flags"],
            packet_data["score"]
        ]

        for column, value in enumerate(values):
            item = QTableWidgetItem(value)
            item.setTextAlignment(Qt.AlignCenter)

            if packet_data["status"] == "ANOMALY":
                item.setBackground(QColor("#fee2e2"))
                item.setForeground(QColor("#991b1b"))
            else:
                item.setBackground(QColor("#ecfdf5"))
                item.setForeground(QColor("#065f46"))

            self.table.setItem(row, column, item)

        self.table.scrollToBottom()
        self.update_stats()

    def update_stats(self):
        self.total_card.set_value(str(self.total_packets))
        self.normal_card.set_value(str(self.normal_packets))
        self.anomaly_card.set_value(str(self.anomaly_packets))

        if self.total_packets > 0:
            rate = (self.anomaly_packets / self.total_packets) * 100
        else:
            rate = 0

        self.rate_card.set_value(f"{rate:.2f}%")

        self.port_scan_label.setText(f"Port Scan: {self.port_scan_count}")
        self.brute_force_label.setText(f"Brute Force: {self.brute_force_count}")
        self.dns_label.setText(f"Suspicious DNS: {self.dns_count}")
        self.malware_label.setText(f"Malware-like: {self.malware_count}")

        self.activity_panel.update_bars(self.total_packets, self.anomaly_packets)

    def show_error(self, message):
        QMessageBox.critical(self, "NetDec Error", message)

        self.status_pill.setText("● Error")
        self.status_pill.setObjectName("StatusStopped")
        self.status_pill.style().unpolish(self.status_pill)
        self.status_pill.style().polish(self.status_pill)

        self.interface_combo.setEnabled(True)
        self.refresh_button.setEnabled(True)
        self.start_button.setEnabled(True)
        self.stop_button.setEnabled(False)

        self.update_selected_interface_label()

    def closeEvent(self, event):
        self.stop_capture()
        event.accept()


def main():
    parser = argparse.ArgumentParser(
        description="NetDec - Advanced ML Network Anomaly Detection GUI"
    )

    parser.add_argument(
        "-i",
        "--interface",
        required=False,
        help="Optional default interface, example: wlan0"
    )

    args = parser.parse_args()

    app = QApplication(sys.argv)
    window = DashboardWindow(default_interface=args.interface)
    window.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
