#!/bin/bash

echo "=================================================="
echo "              NetDec Installer"
echo " Advanced ML Real-Time Network Detection Tool"
echo "=================================================="

# Stop on critical errors
set -e

echo "[INFO] Updating package list..."
sudo apt update

echo "[INFO] Installing system dependencies..."
sudo apt install -y \
    python3 \
    python3-pip \
    python3-venv \
    tcpdump \
    tshark \
    net-tools \
    nmap \
    hping3 \
    iproute2

echo "[INFO] Installing GUI dependencies..."
sudo apt install -y python3-pyqt5 libxcb-cursor0

echo "[INFO] Creating required project folders..."
mkdir -p data models logs alerts src gui reports

echo "[INFO] Creating Python virtual environment..."
python3 -m venv venv

echo "[INFO] Activating virtual environment..."
source venv/bin/activate

echo "[INFO] Upgrading pip..."
pip install --upgrade pip

echo "[INFO] Installing Python libraries..."
pip install -r requirements.txt

echo "[INFO] Creating launcher: netdec-terminal"

cat > netdec-terminal << 'EOF'
#!/bin/bash
cd "$(dirname "$0")"

if [ ! -f "models/isolation_forest_model.pkl" ] || [ ! -f "models/scaler.pkl" ]; then
    echo "[ERROR] ML model not found."
    echo "First capture normal traffic:"
    echo "sudo ./netdec-capture"
    echo ""
    echo "Then train model:"
    echo "./netdec-train"
    exit 1
fi

sudo venv/bin/python src/realtime_detector.py
EOF

echo "[INFO] Creating launcher: netdec-gui"

cat > netdec-gui << 'EOF'
#!/bin/bash
cd "$(dirname "$0")"

if [ ! -f "models/isolation_forest_model.pkl" ] || [ ! -f "models/scaler.pkl" ]; then
    echo "[ERROR] ML model not found."
    echo "First capture normal traffic:"
    echo "sudo ./netdec-capture"
    echo ""
    echo "Then train model:"
    echo "./netdec-train"
    exit 1
fi

sudo venv/bin/python gui/dashboard.py
EOF

echo "[INFO] Creating launcher: netdec-capture"

cat > netdec-capture << 'EOF'
#!/bin/bash
cd "$(dirname "$0")"
sudo venv/bin/python src/packet_capture.py
EOF

echo "[INFO] Creating launcher: netdec-train"

cat > netdec-train << 'EOF'
#!/bin/bash
cd "$(dirname "$0")"
source venv/bin/activate
python src/train_model.py
EOF

echo "[INFO] Creating launcher: netdec-test-telegram"

cat > netdec-test-telegram << 'EOF'
#!/bin/bash
cd "$(dirname "$0")"
source venv/bin/activate

if [ ! -f "alerts/test_telegram.py" ]; then
    echo "[ERROR] alerts/test_telegram.py not found."
    exit 1
fi

python alerts/test_telegram.py
EOF

chmod +x netdec-terminal netdec-gui netdec-capture netdec-train netdec-test-telegram

echo "[INFO] Creating .env from .env.example if missing..."

if [ ! -f ".env" ] && [ -f ".env.example" ]; then
    cp .env.example .env
    echo "[INFO] .env created from .env.example"
fi

echo "=================================================="
echo " NetDec installed successfully!"
echo "=================================================="
echo ""
echo "FIRST TIME USER FLOW:"
echo ""
echo "1. Capture normal traffic:"
echo "   sudo ./netdec-capture"
echo ""
echo "2. Train ML model:"
echo "   ./netdec-train"
echo ""
echo "3. Run terminal real-time detector:"
echo "   sudo ./netdec-terminal"
echo ""
echo "4. Run GUI dashboard:"
echo "   sudo ./netdec-gui"
echo ""
echo "=================================================="
