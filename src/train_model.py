import os
import joblib
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler


DATASET_PATH = "data/live_traffic_features.csv"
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


def load_dataset():
    """
    Load captured traffic CSV dataset.
    """

    if not os.path.exists(DATASET_PATH):
        raise FileNotFoundError(f"Dataset not found: {DATASET_PATH}")

    df = pd.read_csv(DATASET_PATH)

    if df.empty:
        raise ValueError("Dataset is empty. Capture traffic first using Step 04.")

    missing_columns = [col for col in FEATURE_COLUMNS if col not in df.columns]

    if missing_columns:
        raise ValueError(f"Missing required columns: {missing_columns}")

    return df


def clean_dataset(df):
    """
    Clean dataset and keep only numeric ML features.
    """

    df = df.dropna()

    X = df[FEATURE_COLUMNS].copy()

    for col in FEATURE_COLUMNS:
        X[col] = pd.to_numeric(X[col], errors="coerce")

    X = X.dropna()

    if len(X) < 50:
        raise ValueError(
            "Not enough valid rows for training. Capture more traffic first."
        )

    return X


def train_model(X):
    """
    Train Isolation Forest anomaly detection model.
    """

    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    model = IsolationForest(
        n_estimators=100,
        contamination=0.05,
        random_state=42
    )

    model.fit(X_scaled)

    return model, scaler


def save_model(model, scaler):
    """
    Save trained ML model and scaler.
    """

    os.makedirs("models", exist_ok=True)

    joblib.dump(model, MODEL_PATH)
    joblib.dump(scaler, SCALER_PATH)


def main():
    print("=" * 70)
    print("Advanced ML Network Anomaly Detector")
    print("Step 05: Train Isolation Forest Model")
    print("=" * 70)

    df = load_dataset()
    print(f"[INFO] Dataset loaded: {DATASET_PATH}")
    print(f"[INFO] Total rows in CSV: {len(df)}")

    X = clean_dataset(df)
    print(f"[INFO] Valid training rows: {len(X)}")
    print(f"[INFO] Features used: {FEATURE_COLUMNS}")

    model, scaler = train_model(X)
    print("[INFO] Isolation Forest model trained successfully.")

    save_model(model, scaler)
    print(f"[INFO] Model saved to: {MODEL_PATH}")
    print(f"[INFO] Scaler saved to: {SCALER_PATH}")

    print("=" * 70)
    print("Training completed successfully.")
    print("=" * 70)


if __name__ == "__main__":
    main()
