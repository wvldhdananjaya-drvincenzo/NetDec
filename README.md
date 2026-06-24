# NetDec

<div align="center">

# NetDec

### Advanced ML-Based Real-Time Network Anomaly Detection Tool

**Detect abnormal network traffic in real time using Machine Learning, live packet capture, attack classification, alert logging, Telegram alerts, and a modern GUI dashboard.**

</div>

---

## Overview

**NetDec** is a real-time network anomaly detection tool developed using Python and Machine Learning. It captures live network packets, extracts important traffic features, detects abnormal behavior using an **Isolation Forest** model, and identifies possible attack types such as port scans, brute-force attempts, suspicious DNS activity, flood-like traffic, and malware-like communication.

NetDec is designed for cybersecurity students, network defenders, SOC learners, blue-team practice, and ML-based intrusion detection demonstrations.

---

## Main Features

* Real-time packet capture
* Live feature extraction from packets
* Machine Learning-based anomaly detection
* Isolation Forest model support
* Attack-type identification
* Modern GUI dashboard
* GUI-based network interface selector
* Terminal dashboard
* Alert logging system
* Optional Telegram alerts
* CSV dataset creation
* Model training from captured traffic
* Kali Linux support

---

## Attack Types Detected

NetDec can identify possible:

* Port Scan
* Brute Force
* DDoS / Flood-like traffic
* Suspicious DNS activity
* Malware-like traffic
* Unknown anomaly
* Normal traffic

---

## Tool Architecture

```text
Network Interface
        ↓
Real-Time Packet Capture
        ↓
Feature Extraction
        ↓
Isolation Forest ML Model
        ↓
Normal / Anomaly Detection
        ↓
Attack-Type Identification
        ↓
Alert Logging / Telegram Alert
        ↓
Terminal Dashboard / NetDec GUI
```

---

## How NetDec Works

NetDec captures live packets from a selected network interface and extracts useful features such as:

```text
Source Port
Destination Port
Protocol
Packet Size
TTL
TCP Flags
```

These features are passed into a trained **Isolation Forest** model. The model classifies traffic as either:

```text
NORMAL
ANOMALY
```

If an anomaly is detected, NetDec applies rule-based attack classification to identify the possible attack type.

---

## Project Structure

```text
NetDec/
│
├── alerts/
│   ├── telegram_alert.py
│   └── test_telegram.py
│
├── data/
│   └── live_traffic_features.csv
│
├── gui/
│   └── dashboard.py
│
├── logs/
│   └── alerts.log
│
├── models/
│   ├── isolation_forest_model.pkl
│   └── scaler.pkl
│
├── reports/
│
├── src/
│   ├── attack_classifier.py
│   ├── csv_logger.py
│   ├── feature_extraction.py
│   ├── interface_selector.py
│   ├── logger.py
│   ├── packet_capture.py
│   ├── realtime_detector.py
│   ├── terminal_dashboard.py
│   └── train_model.py
│
├── .env.example
├── .gitignore
├── install.sh
├── requirements.txt
└── README.md
```

---

## Technology Stack

* Python
* Scapy
* Pandas
* NumPy
* Scikit-learn
* Isolation Forest
* PyQt5
* Rich
* Telegram Bot API
* Kali Linux

---

## Installation

Clone the repository:

```bash
git clone https://github.com/YOUR_USERNAME/NetDec.git
cd NetDec
```

Give permission to the installer:

```bash
chmod +x install.sh
```

Run the installer:

```bash
./install.sh
```

---

## First-Time Setup

Before running real-time detection, NetDec must learn normal network behavior.

### 1. Capture Normal Traffic

```bash
sudo ./netdec-capture
```

Choose your active network interface, for example:

```text
wlan0
```

Let it run for 5–10 minutes while doing normal activity:

* Browsing websites
* Using Google
* Watching YouTube
* Running ping
* Normal DNS requests
* Normal downloads

Stop capture with:

```text
CTRL + C
```

This creates the dataset:

```text
data/live_traffic_features.csv
```

---

### 2. Train the ML Model

```bash
./netdec-train
```

This creates:

```text
models/isolation_forest_model.pkl
models/scaler.pkl
```

The model learns your normal traffic pattern and uses it for real-time anomaly detection.

---

## Running NetDec

### GUI Mode

```bash
sudo ./netdec-gui
```

Inside the GUI:

1. Select the network interface from the dropdown.
2. Click **Start Real-Time Detection**.
3. Monitor live packets, anomalies, and attack intelligence.

---

### Terminal Mode

```bash
sudo ./netdec-terminal
```

Select your interface and monitor traffic from the terminal dashboard.

---

## Telegram Alert Setup

NetDec supports optional Telegram alerts when anomalies are detected.

Copy the example environment file:

```bash
cp .env.example .env
nano .env
```

Add your Telegram details:

```env
TELEGRAM_BOT_TOKEN=your_bot_token_here
TELEGRAM_CHAT_ID=your_chat_id_here
```

Test Telegram alerts:

```bash
./netdec-test-telegram
```

If successful, you will receive a test message on Telegram.

---

## Alert Logs

Anomaly alerts are saved in:

```text
logs/alerts.log
```

View logs:

```bash
cat logs/alerts.log
```

Live log monitoring:

```bash
tail -f logs/alerts.log
```

---

## Safe Testing

Use these tests only on your own device, own router, own VM, or authorized lab network.

### Port Scan Test

```bash
sudo nmap -sS -p 1-100 YOUR_TARGET_IP
```

Example:

```bash
sudo nmap -sS -p 1-100 10.138.251.1
```

Expected classification:

```text
Port Scan
```

---

### Brute Force Simulation Test

This does not guess passwords. It only sends repeated SYN packets to simulate login-port connection attempts.

```bash
sudo hping3 -S -p 22 -c 100 --fast YOUR_TARGET_IP
```

Example:

```bash
sudo hping3 -S -p 22 -c 100 --fast 10.138.251.1
```

Expected classification:

```text
Brute Force
```

---

### Suspicious DNS Test

```bash
for i in {1..30}; do nslookup google.com; done
```

Expected classification:

```text
Suspicious DNS
```

---

## Detection Logic

| Attack Type          | Detection Idea                                          |
| -------------------- | ------------------------------------------------------- |
| Port Scan            | One source contacts many destination ports quickly      |
| Brute Force          | Repeated SYN packets to login or service ports          |
| DDoS / Flood         | High packet volume toward one destination               |
| Suspicious DNS       | Many DNS requests from one source                       |
| Malware-like Traffic | Uncommon ports or repeated suspicious outbound behavior |

---

## Recommended Training Data Size

| Dataset Size   | Quality               |
| -------------- | --------------------- |
| 100–300 rows   | Basic testing         |
| 500–1,000 rows | Better testing        |
| 5,000+ rows    | More stable detection |

For better accuracy, capture more normal traffic:

```bash
sudo ./netdec-capture
```

Then retrain:

```bash
./netdec-train
```

---

## Screenshots

Add your screenshots here:

```md
![NetDec GUI](screenshots/netdec-gui.png)

![Terminal Dashboard](screenshots/terminal-dashboard.png)
```

---

## Important Notes

* NetDec must be run with `sudo` because live packet capture requires root permission.
* The model should be trained using normal traffic before real-time detection.
* A small training dataset may create false positives.
* Better training data improves detection accuracy.
* Use only on authorized networks.

---

## Future Enhancements

* Flow-based detection engine
* Deep Learning model support
* Supervised attack classification
* CICIDS dataset training
* Web dashboard
* SIEM integration
* Firewall auto-blocking
* PDF report generation
* Email alerts
* Docker deployment
* Linux service mode

---

## Ethical Use Disclaimer

NetDec is created for educational, research, and authorized security monitoring purposes only.

Do not use this tool on networks, systems, or devices that you do not own or do not have permission to monitor or test.

The developer is not responsible for any misuse of this tool.

---

## Author

**W.V.L.D.H. Dananjaya**

Cybersecurity Student
Network Security | Linux | Machine Learning for Cybersecurity

GitHub: `wvldhdananjaya-drvincenzo`

---

## Project Status

```text
Real-time packet capture       Complete
Feature extraction             Complete
ML anomaly detection           Complete
Attack classification          Complete
GUI dashboard                  Complete
Terminal dashboard             Complete
Alert logging                  Complete
Telegram alerts                Complete
Interface selection            Complete
```

---

## NetDec

### Detect the abnormal. Defend the network.
