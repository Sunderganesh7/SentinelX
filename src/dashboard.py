"""
Streamlit dashboard for the AI-Powered Cyber Risk Intelligence Platform.
Run: streamlit run src/dashboard.py
"""

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "src"))

from data_pipeline import load_raw, clean, engineer_features
from risk_scorer import add_risk_columns

# ─── Page config ─────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="Cyber Risk Intelligence Platform",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

DARK_CSS = """
<style>
[data-testid="stAppViewContainer"] { background: #0f0f1a; }
[data-testid="stSidebar"] { background: #16213e; }
.metric-card {
    background: #16213e; border-radius: 10px; padding: 18px 22px;
    border-left: 4px solid; margin-bottom: 10px;
}
.risk-low    { border-color: #2ecc71; }
.risk-medium { border-color: #f39c12; }
.risk-high   { border-color: #e74c3c; }
.risk-crit   { border-color: #8e44ad; }
</style>
"""
st.markdown(DARK_CSS, unsafe_allow_html=True)


# ─── Data Loading ─────────────────────────────────────────────────────────────
@st.cache_data
def load_data():
    raw = load_raw()
    cleaned = clean(raw)
    scored = add_risk_columns(cleaned)
    engineered = engineer_features(cleaned)
    return raw, cleaned, scored, engineered


@st.cache_data
def load_kpis():
    kpi_path = ROOT / "models" / "metrics_summary.json"
    if kpi_path.exists():
        with open(kpi_path) as f:
            return json.load(f)
    return {}


@st.cache_data
def load_kpi_metrics():
    path = ROOT / "reports" / "kpis.json"
    if path.exists():
        with open(path) as f:
            return json.load(f)
    return {}


raw, cleaned, scored, engineered = load_data()
ml_metrics = load_kpis()
kpis = load_kpi_metrics()

TIER_COLORS = {"Low": "#2ecc71", "Medium": "#f39c12", "High": "#e74c3c", "Critical": "#8e44ad"}

# ─── Sidebar ──────────────────────────────────────────────────────────────────
st.sidebar.image("https://img.icons8.com/fluency/96/shield.png", width=64)
st.sidebar.title("🛡️ Cyber Risk Intel")
st.sidebar.markdown("---")

page = st.sidebar.radio(
    "Navigation",
    ["📊 Overview", "🎯 Risk Analysis", "🤖 ML Models", "🔍 Anomaly Detection", "🔎 Session Inspector"],
)

# Sidebar filters
st.sidebar.markdown("### Filters")
proto_filter = st.sidebar.multiselect("Protocol", options=scored["protocol_type"].unique().tolist(),
                                       default=scored["protocol_type"].unique().tolist())
tier_filter = st.sidebar.multiselect("Risk Tier", options=["Low", "Medium", "High", "Critical"],
                                      default=["Low", "Medium", "High", "Critical"])
attack_filter = st.sidebar.selectbox("Attack Status", ["All", "Attack Only", "Normal Only"])

# Apply filters
df = scored[scored["protocol_type"].isin(proto_filter) & scored["risk_tier"].isin(tier_filter)]
if attack_filter == "Attack Only":
    df = df[df["attack_detected"] == 1]
elif attack_filter == "Normal Only":
    df = df[df["attack_detected"] == 0]

st.sidebar.markdown(f"**Showing:** {len(df):,} / {len(scored):,} sessions")


# ─── Helper ───────────────────────────────────────────────────────────────────
def kpi_card(col, label, value, delta=None, color="#3498db"):
    with col:
        st.metric(label=label, value=value, delta=delta)


def dark_fig(fig):
    fig.update_layout(
        paper_bgcolor="#0f0f1a", plot_bgcolor="#16213e",
        font_color="white", margin=dict(l=20, r=20, t=40, b=20),
        legend=dict(bgcolor="#16213e", bordercolor="#333"),
    )
    fig.update_xaxes(gridcolor="#2a2a3e", zerolinecolor="#2a2a3e")
    fig.update_yaxes(gridcolor="#2a2a3e", zerolinecolor="#2a2a3e")
    return fig


# ─── Pages ────────────────────────────────────────────────────────────────────

if page == "📊 Overview":
    st.title("📊 Cyber Risk Intelligence — Overview")
    st.markdown("---")

    c1, c2, c3, c4, c5 = st.columns(5)
    total = len(df)
    attacks = int(df["attack_detected"].sum())
    kpi_card(c1, "Total Sessions", f"{total:,}")
    kpi_card(c2, "Attacks Detected", f"{attacks:,}", delta=f"{attacks/total*100:.1f}%")
    kpi_card(c3, "Avg Risk Score", f"{df['risk_score'].mean():.1f}/100")
    kpi_card(c4, "High/Critical Sessions",
             f"{df['risk_tier'].isin(['High','Critical']).sum():,}",
             delta=f"{df['risk_tier'].isin(['High','Critical']).mean()*100:.1f}%")
    kpi_card(c5, "Unusual Time Access", f"{int(df['unusual_time_access'].sum()):,}",
             delta=f"{df['unusual_time_access'].mean()*100:.1f}%")

    st.markdown("---")
    col1, col2 = st.columns(2)

    with col1:
        st.subheader("Attack vs Normal")
        counts = df["attack_detected"].value_counts().rename({0: "Normal", 1: "Attack"})
        fig = px.pie(values=counts.values, names=counts.index,
                     color=counts.index,
                     color_discrete_map={"Normal": "#2ecc71", "Attack": "#e74c3c"},
                     hole=0.4)
        st.plotly_chart(dark_fig(fig), use_container_width=True)

    with col2:
        st.subheader("Attack Rate by Protocol")
        proto_df = df.groupby("protocol_type")["attack_detected"].agg(["sum", "count"]).reset_index()
        proto_df["rate"] = proto_df["sum"] / proto_df["count"] * 100
        fig = px.bar(proto_df, x="protocol_type", y="rate",
                     color="protocol_type",
                     color_discrete_map={"TCP": "#3498db", "UDP": "#e67e22", "ICMP": "#e74c3c"},
                     labels={"rate": "Attack Rate (%)", "protocol_type": "Protocol"},
                     text_auto=".1f")
        st.plotly_chart(dark_fig(fig), use_container_width=True)

    col3, col4 = st.columns(2)

    with col3:
        st.subheader("Sessions by Risk Tier")
        tier_order = ["Low", "Medium", "High", "Critical"]
        tier_counts = df["risk_tier"].value_counts().reindex(tier_order).fillna(0).reset_index()
        tier_counts.columns = ["Tier", "Count"]
        fig = px.bar(tier_counts, x="Tier", y="Count",
                     color="Tier", color_discrete_map=TIER_COLORS, text_auto=True)
        st.plotly_chart(dark_fig(fig), use_container_width=True)

    with col4:
        st.subheader("Encryption Coverage")
        enc_counts = df["encryption_used"].value_counts().reset_index()
        enc_counts.columns = ["Encryption", "Count"]
        fig = px.pie(enc_counts, values="Count", names="Encryption", hole=0.4,
                     color="Encryption",
                     color_discrete_map={"AES": "#2ecc71", "DES": "#f39c12", "None": "#e74c3c"})
        st.plotly_chart(dark_fig(fig), use_container_width=True)


elif page == "🎯 Risk Analysis":
    st.title("🎯 Cyber Risk Score Analysis")
    st.markdown("---")

    col1, col2 = st.columns(2)

    with col1:
        st.subheader("Risk Score Distribution by Label")
        fig = px.histogram(df, x="risk_score", color=df["attack_detected"].map({0: "Normal", 1: "Attack"}),
                           nbins=50, barmode="overlay", opacity=0.7,
                           color_discrete_map={"Normal": "#2ecc71", "Attack": "#e74c3c"},
                           labels={"risk_score": "Risk Score (0–100)", "color": "Status"})
        st.plotly_chart(dark_fig(fig), use_container_width=True)

    with col2:
        st.subheader("Risk Score vs IP Reputation")
        fig = px.scatter(df.sample(min(2000, len(df)), random_state=42),
                         x="ip_reputation_score", y="risk_score",
                         color=df.sample(min(2000, len(df)), random_state=42)["attack_detected"].map(
                             {0: "Normal", 1: "Attack"}),
                         color_discrete_map={"Normal": "#2ecc71", "Attack": "#e74c3c"},
                         opacity=0.5, size_max=6,
                         labels={"ip_reputation_score": "IP Reputation Score", "risk_score": "Risk Score"})
        st.plotly_chart(dark_fig(fig), use_container_width=True)

    col3, col4 = st.columns(2)

    with col3:
        st.subheader("Attack Rate by Encryption Type")
        enc_atk = df.groupby("encryption_used")["attack_detected"].mean().reset_index()
        enc_atk.columns = ["Encryption", "Attack Rate"]
        enc_atk["Attack Rate"] *= 100
        fig = px.bar(enc_atk, x="Encryption", y="Attack Rate",
                     color="Encryption",
                     color_discrete_map={"AES": "#2ecc71", "DES": "#f39c12", "None": "#e74c3c"},
                     text_auto=".1f")
        st.plotly_chart(dark_fig(fig), use_container_width=True)

    with col4:
        st.subheader("Failed Logins vs Risk Score")
        fig = px.box(df, x="failed_logins", y="risk_score",
                     color=df["attack_detected"].map({0: "Normal", 1: "Attack"}),
                     color_discrete_map={"Normal": "#2ecc71", "Attack": "#e74c3c"},
                     labels={"failed_logins": "Failed Logins", "risk_score": "Risk Score"})
        st.plotly_chart(dark_fig(fig), use_container_width=True)

    st.subheader("Correlation Heatmap")
    num_cols = ["network_packet_size", "login_attempts", "session_duration",
                "ip_reputation_score", "failed_logins", "unusual_time_access",
                "risk_score", "attack_detected"]
    corr = df[[c for c in num_cols if c in df.columns]].corr()
    fig = px.imshow(corr, color_continuous_scale="RdBu_r", aspect="auto",
                    text_auto=".2f", zmin=-1, zmax=1)
    fig.update_layout(paper_bgcolor="#0f0f1a", plot_bgcolor="#16213e", font_color="white",
                      margin=dict(l=20, r=20, t=40, b=20))
    st.plotly_chart(fig, use_container_width=True)


elif page == "🤖 ML Models":
    st.title("🤖 Machine Learning Model Performance")
    st.markdown("---")

    if not ml_metrics:
        st.warning("No trained models found. Run `python main.py` first to train models.")
    else:
        model_names = list(ml_metrics.keys())
        c1, c2, c3, c4 = st.columns(4)
        for col, name in zip([c1, c2, c3, c4], model_names):
            with col:
                m = ml_metrics[name]
                st.metric(f"{name}", f"AUC: {m['roc_auc']}")
                st.caption(f"F1: {m['f1_attack']} | Acc: {m['accuracy']}")

        st.markdown("---")
        col1, col2 = st.columns(2)

        with col1:
            st.subheader("AUC Comparison")
            auc_df = pd.DataFrame({
                "Model": model_names,
                "Test AUC": [ml_metrics[n]["roc_auc"] for n in model_names],
                "CV AUC": [ml_metrics[n].get("cv_auc_mean", 0) for n in model_names],
            })
            fig = px.bar(auc_df.melt(id_vars="Model", var_name="Type", value_name="AUC"),
                         x="Model", y="AUC", color="Type", barmode="group",
                         text_auto=".3f",
                         color_discrete_map={"Test AUC": "#3498db", "CV AUC": "#9b59b6"})
            fig.update_layout(yaxis_range=[0.5, 1.0])
            st.plotly_chart(dark_fig(fig), use_container_width=True)

        with col2:
            st.subheader("F1 Score (Attack Class)")
            f1_df = pd.DataFrame({
                "Model": model_names,
                "F1": [ml_metrics[n]["f1_attack"] for n in model_names],
                "Precision": [ml_metrics[n]["precision_attack"] for n in model_names],
                "Recall": [ml_metrics[n]["recall_attack"] for n in model_names],
            })
            fig = px.bar(f1_df.melt(id_vars="Model", var_name="Metric", value_name="Score"),
                         x="Model", y="Score", color="Metric", barmode="group",
                         text_auto=".3f",
                         color_discrete_map={"F1": "#2ecc71", "Precision": "#e67e22", "Recall": "#e74c3c"})
            fig.update_layout(yaxis_range=[0.4, 1.0])
            st.plotly_chart(dark_fig(fig), use_container_width=True)

        st.subheader("Detailed Metrics Table")
        summary_rows = []
        for name in model_names:
            m = ml_metrics[name]
            summary_rows.append({
                "Model": name,
                "Test AUC": m["roc_auc"],
                "CV AUC": m.get("cv_auc_mean", "-"),
                "CV Std": m.get("cv_auc_std", "-"),
                "Accuracy": m["accuracy"],
                "Precision (Attack)": m["precision_attack"],
                "Recall (Attack)": m["recall_attack"],
                "F1 (Attack)": m["f1_attack"],
            })
        st.dataframe(pd.DataFrame(summary_rows).set_index("Model"), use_container_width=True)


elif page == "🔍 Anomaly Detection":
    st.title("🔍 Unsupervised Anomaly Detection")
    st.markdown("---")

    st.info("Anomaly detection runs Isolation Forest + Local Outlier Factor independently of attack labels. "
            "Consensus anomalies are flagged by both algorithms.")

    anomaly_path = ROOT / "reports" / "anomaly_results.parquet"
    if not anomaly_path.exists():
        st.warning("Anomaly results not found. Run `python main.py` first.")
    else:
        anom_df = pd.read_parquet(anomaly_path)
        merged = scored.reset_index(drop=True).join(anom_df.reset_index(drop=True))

        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Isolation Forest Anomalies", f"{anom_df['iso_anomaly'].sum():,}")
        c2.metric("LOF Anomalies", f"{anom_df['lof_anomaly'].sum():,}")
        c3.metric("Consensus Anomalies", f"{anom_df['consensus_anomaly'].sum():,}")
        attacks_in = merged[merged["consensus_anomaly"]]["attack_detected"].sum()
        c4.metric("Attacks in Consensus", f"{attacks_in:,}")

        st.markdown("---")
        col1, col2 = st.columns(2)

        with col1:
            st.subheader("Anomaly Score Distribution")
            fig = px.histogram(merged, x="iso_anomaly_score",
                               color=merged["attack_detected"].map({0: "Normal", 1: "Attack"}),
                               nbins=50, barmode="overlay", opacity=0.7,
                               color_discrete_map={"Normal": "#2ecc71", "Attack": "#e74c3c"},
                               labels={"iso_anomaly_score": "Isolation Forest Score"})
            st.plotly_chart(dark_fig(fig), use_container_width=True)

        with col2:
            st.subheader("Anomaly vs Attack Overlap")
            overlap = pd.crosstab(merged["consensus_anomaly"], merged["attack_detected"],
                                  rownames=["Consensus Anomaly"], colnames=["Attack Detected"])
            overlap.index = ["Normal Session", "Anomalous Session"]
            overlap.columns = ["Not Attack", "Attack"]
            fig = px.imshow(overlap, text_auto=True, color_continuous_scale="Blues",
                            aspect="auto")
            fig.update_layout(paper_bgcolor="#0f0f1a", plot_bgcolor="#16213e", font_color="white",
                              margin=dict(l=20, r=20, t=40, b=20))
            st.plotly_chart(fig, use_container_width=True)

        st.subheader("Top 20 Most Anomalous Sessions")
        top_anomalies = merged.nlargest(20, "iso_anomaly_score")[
            ["session_id", "iso_anomaly_score", "lof_anomaly_score", "consensus_anomaly",
             "risk_score", "risk_tier", "attack_detected", "protocol_type", "encryption_used"]
        ]
        top_anomalies["attack_detected"] = top_anomalies["attack_detected"].map({0: "Normal", 1: "Attack"})
        st.dataframe(top_anomalies.reset_index(drop=True), use_container_width=True)


elif page == "🔎 Session Inspector":
    st.title("🔎 Session Inspector")
    st.markdown("---")

    search_id = st.text_input("Enter Session ID (e.g. SID_00001)")
    if search_id:
        result = scored[scored["session_id"] == search_id]
        if result.empty:
            st.error(f"Session `{search_id}` not found.")
        else:
            row = result.iloc[0]
            risk_tier = row["risk_tier"]
            tier_color = TIER_COLORS.get(risk_tier, "#3498db")

            st.markdown(f"""
            <div class='metric-card risk-{"low" if risk_tier=="Low" else "medium" if risk_tier=="Medium" else "high" if risk_tier=="High" else "crit"}'>
                <h3 style='color:{tier_color}'>Session: {row['session_id']} — Risk Tier: {risk_tier}</h3>
                <p style='color:white'>Risk Score: <b style='color:{tier_color}'>{row['risk_score']:.1f}/100</b> &nbsp;&nbsp;
                Attack Detected: <b style='color:{"#e74c3c" if row["attack_detected"]==1 else "#2ecc71"}'>
                {"YES" if row["attack_detected"]==1 else "NO"}</b></p>
            </div>
            """, unsafe_allow_html=True)

            col1, col2 = st.columns(2)
            with col1:
                st.markdown("**Network Details**")
                st.json({
                    "Protocol": row["protocol_type"],
                    "Packet Size": int(row["network_packet_size"]),
                    "Session Duration": f"{row['session_duration']:.2f}s",
                    "Encryption": row["encryption_used"],
                })
            with col2:
                st.markdown("**Access Behaviour**")
                st.json({
                    "Login Attempts": int(row["login_attempts"]),
                    "Failed Logins": int(row["failed_logins"]),
                    "IP Reputation Score": float(round(row["ip_reputation_score"], 4)),
                    "Browser": row["browser_type"],
                    "Unusual Time Access": bool(row["unusual_time_access"]),
                })

    st.markdown("---")
    st.subheader("Session Table (filtered)")
    display_cols = ["session_id", "risk_score", "risk_tier", "attack_detected",
                    "protocol_type", "encryption_used", "ip_reputation_score",
                    "failed_logins", "unusual_time_access"]
    display_df = df[display_cols].copy()
    display_df["attack_detected"] = display_df["attack_detected"].map({0: "Normal", 1: "Attack"})
    display_df["risk_score"] = display_df["risk_score"].round(1)
    st.dataframe(display_df.reset_index(drop=True), use_container_width=True, height=400)
