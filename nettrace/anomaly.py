"""ML Anomaly Detection on hop/latency telemetry: Isolation Forest vs Robust Z-Score (MAD) baseline."""

from __future__ import annotations

import numpy as np
import pandas as pd

try:
    from sklearn.ensemble import IsolationForest
except ImportError:  # pragma: no cover - fallback when sklearn isn't installed
    IsolationForest = None


def generate_synthetic_telemetry(n_points: int = 40, seed: int = 42) -> pd.DataFrame:
    """Create synthetic hop & latency telemetry with injected anomalies for offline testing/demos."""
    rng = np.random.default_rng(seed)
    hops = np.arange(1, n_points + 1)
    base_rtt = 15.0 + 0.8 * hops + rng.normal(0, 2.0, size=n_points)
    jitter = np.abs(rng.normal(1.5, 0.5, size=n_points))
    loss = np.zeros(n_points)

    # Inject 3 realistic anomalies (congestion spike, jitter burst, packet loss)
    if n_points >= 30:
        base_rtt[11] += 135.0
        jitter[11] += 38.0
        base_rtt[23] += 180.0
        loss[23] = 33.3
        base_rtt[31] += 110.0
        jitter[31] += 25.0

    return pd.DataFrame(
        {
            "hop": hops,
            "avg_rtt_ms": np.round(np.clip(base_rtt, 0.5, None), 2),
            "jitter_ms": np.round(np.clip(jitter, 0.0, None), 2),
            "loss_pct": np.round(loss, 1),
        }
    )


def compute_robust_zscore(series: np.ndarray) -> np.ndarray:
    """Compute modified z-score using Median and MAD (Median Absolute Deviation)."""
    arr = np.asarray(series, dtype=float)
    median = np.median(arr)
    mad = np.median(np.abs(arr - median))
    if mad == 0:
        std = np.std(arr)
        return np.zeros_like(arr) if std == 0 else (arr - median) / std
    return 0.6745 * (arr - median) / mad


def detect_anomalies(
    df: pd.DataFrame,
    contamination: float = 0.1,
    z_threshold: float = 3.5,
    random_state: int = 42,
) -> pd.DataFrame:
    """Run both Robust Z-Score baseline and Isolation Forest on hop latency telemetry."""
    if df.empty:
        return df.copy()

    out = df.copy()
    for col in ("avg_rtt_ms", "jitter_ms", "loss_pct"):
        if col not in out.columns:
            out[col] = 0.0
        out[col] = pd.to_numeric(out[col], errors="coerce").fillna(out[col].median() if out[col].notna().any() else 0.0)

    # 1. Robust Z-score baseline (univariate on avg_rtt_ms)
    rz = compute_robust_zscore(out["avg_rtt_ms"].to_numpy())
    out["robust_zscore"] = np.round(rz, 2)
    out["zscore_anomaly"] = np.abs(rz) >= z_threshold

    # 2. Isolation Forest (multivariate on avg_rtt_ms, jitter_ms, loss_pct)
    features = out[["avg_rtt_ms", "jitter_ms", "loss_pct"]].to_numpy(dtype=float)
    if IsolationForest is not None and len(out) >= 4:
        model = IsolationForest(
            n_estimators=100,
            contamination=min(max(contamination, 0.01), 0.49),
            random_state=random_state,
        )
        preds = model.fit_predict(features)
        scores = model.decision_function(features)
        out["iforest_score"] = np.round(scores, 4)
        out["iforest_anomaly"] = preds == -1
        out["iforest_backend"] = "scikit-learn"
    else:
        # Pure-NumPy fallback using standardized multivariate L2 distance from median
        med = np.median(features, axis=0)
        mad = np.median(np.abs(features - med), axis=0)
        scale = np.where(mad > 0, mad, np.where(np.std(features, axis=0) > 0, np.std(features, axis=0), 1.0))
        dist = np.linalg.norm((features - med) / scale, axis=1)
        cutoff = np.quantile(dist, max(0.0, 1.0 - contamination))
        out["iforest_score"] = np.round(-dist, 4)
        out["iforest_anomaly"] = dist >= cutoff
        out["iforest_backend"] = "numpy-fallback"

    out["agreement"] = np.where(
        out["zscore_anomaly"] & out["iforest_anomaly"],
        "Both Flagged",
        np.where(
            out["iforest_anomaly"],
            "Isolation Forest Only",
            np.where(out["zscore_anomaly"], "Z-Score Only", "Normal"),
        ),
    )
    return out
