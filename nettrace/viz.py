"""Plotly chart builders for NetTrace Lab Streamlit dashboard."""

from __future__ import annotations

from typing import Any
import pandas as pd

try:
    import plotly.graph_objects as go
    import plotly.express as px
except ImportError:  # pragma: no cover - optional in headless test env
    go = None
    px = None


def plot_hop_latency(df: pd.DataFrame) -> Any:
    """Plot per-hop average RTT and jitter as a dual-trace Plotly chart."""
    if go is None:
        raise RuntimeError("plotly is not installed.")
    fig = go.Figure()
    fig.add_trace(
        go.Scatter(
            x=df["hop"],
            y=df["avg_rtt_ms"],
            mode="lines+markers",
            name="Avg RTT (ms)",
            line=dict(color="#2563eb", width=3),
            marker=dict(size=8),
        )
    )
    if "jitter_ms" in df.columns:
        fig.add_trace(
            go.Bar(
                x=df["hop"],
                y=df["jitter_ms"],
                name="Jitter (ms)",
                marker_color="rgba(245, 158, 11, 0.55)",
            )
        )
    fig.update_layout(
        title="Hop-by-Hop Latency (RTT) & Jitter",
        xaxis_title="Hop Number",
        yaxis_title="Milliseconds (ms)",
        barmode="overlay",
        template="plotly_white",
        height=380,
    )
    return fig


def plot_geo_route(df: pd.DataFrame) -> Any:
    """Plot approximate hop locations on a world map (skips private/unknown hops)."""
    if go is None:
        raise RuntimeError("plotly is not installed.")
    geo_df = df.dropna(subset=["lat", "lon"]) if {"lat", "lon"}.issubset(df.columns) else pd.DataFrame()
    fig = go.Figure()
    if not geo_df.empty:
        fig.add_trace(
            go.Scattergeo(
                lat=geo_df["lat"],
                lon=geo_df["lon"],
                mode="lines+markers+text",
                text=[f"Hop {h}" for h in geo_df["hop"]],
                textposition="top center",
                hovertext=[
                    f"Hop {r['hop']} | {r.get('city', '')}, {r.get('country', '')} | RTT: {r.get('avg_rtt_ms')} ms"
                    for _, r in geo_df.iterrows()
                ],
                marker=dict(size=9, color="#dc2626"),
                line=dict(width=2, color="#2563eb"),
            )
        )
    fig.update_layout(
        title="Approximate Geographic Route (IP Geolocation is City/ISP-Level)",
        geo=dict(projection_type="natural earth", showland=True, landcolor="#f1f5f9"),
        height=380,
        margin=dict(l=0, r=0, t=40, b=0),
    )
    return fig


def plot_anomaly_comparison(df: pd.DataFrame) -> Any:
    """Compare Isolation Forest vs Robust Z-Score anomaly flags on latency telemetry."""
    if px is None:
        raise RuntimeError("plotly is not installed.")
    color_map = {
        "Normal": "#22c55e",
        "Both Flagged": "#dc2626",
        "Isolation Forest Only": "#7c3aed",
        "Z-Score Only": "#f59e0b",
    }
    fig = px.scatter(
        df,
        x="hop",
        y="avg_rtt_ms",
        color="agreement",
        size="jitter_ms" if "jitter_ms" in df.columns else None,
        color_discrete_map=color_map,
        hover_data=[c for c in ("avg_rtt_ms", "jitter_ms", "loss_pct", "robust_zscore", "iforest_score") if c in df.columns],
        title="Anomaly Detection: Isolation Forest vs Robust Z-Score (MAD)",
    )
    fig.update_layout(xaxis_title="Hop / Sample Index", yaxis_title="Avg RTT (ms)", template="plotly_white", height=400)
    return fig
