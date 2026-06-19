import streamlit as st
import pandas as pd
import json
import os
import time
import plotly.express as px
import hashlib
from glob import glob

# ---------------- CONFIGURATION ----------------
st.set_page_config(
    page_title="Privacy-Preserving ETA",
    page_icon="🛡",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Paths
ALERTS_DIR = "alerts"
LOG_FILE = "live_detection.log"
ZEEK_LOGS = "zeek-logs/conn.log"

# ---------------- HELPER FUNCTIONS ----------------

def anonymize_ip(ip_address):
    """ Hashes IP address for privacy. """
    if not ip_address or str(ip_address) == 'nan': return 'Unknown'
    return hashlib.sha256(str(ip_address).encode()).hexdigest()[:10] + "..."

def load_alerts():
    """ Loads JSON alerts from the alerts directory. """
    # Get all json files
    files = glob(os.path.join(ALERTS_DIR, "*.json"))
    
    # Sort by modification time (newest first) and limit to top 100 to prevent lag
    files = sorted(files, key=os.path.getmtime, reverse=True)[:100]
    
    data = []
    
    for f in files:
        try:
            with open(f) as jf:
                alert = json.load(jf)
            
            # --- NEW FYP CONFIDENCE LOGIC ---
            # Try to get the individual model probabilities and average them
            rf_prob = alert.get("predictions", {}).get("random_forest", {}).get("probability", 0.0)
            xgb_prob = alert.get("predictions", {}).get("xgboost", {}).get("probability", 0.0)
            
            if rf_prob > 0 and xgb_prob > 0:
                confidence = (rf_prob + xgb_prob) / 2
            else:
                # Fallback to the old method if the new format isn't found
                confidence = alert.get("confidence", 0.0)
                if "predictions" in alert and "ensemble" in alert["predictions"]:
                    confidence = alert["predictions"]["ensemble"].get("probability", 0.0)

            row = {
                "Timestamp": alert.get("timestamp"),
                "Src IP": alert.get("source_ip"),
                "Dst IP": alert.get("destination_ip"),
                "Protocol": alert.get("protocol", "TCP"), # Default if missing
                "Service": str(alert.get("destination_port", "Unknown")),
                "Prediction": "Malicious",
                "Confidence": confidence
            }
            data.append(row)
        except Exception as e:
            # print(f"Error loading {f}: {e}") # Debug only
            continue
            
    return pd.DataFrame(data)

# ---------------- SIDEBAR ----------------
st.sidebar.title("🛡 ETA Control Panel")
st.sidebar.markdown("---")

st.sidebar.subheader("🔒 Privacy Controls")
privacy_mode = st.sidebar.toggle("Enable Privacy Mode", value=True, help="Masks IP addresses.")

st.sidebar.markdown("---")
st.sidebar.subheader("⚙ System Monitor")
auto_refresh = st.sidebar.checkbox("Auto-Refresh Dashboard", value=True)
refresh_rate = st.sidebar.slider("Refresh Rate (seconds)", 2, 30, 2)

st.sidebar.success(f"**Status:** ACTIVE\n\n**Backend:** Zeek + ML (RF/XGB)")

# ---------------- MAIN LAYOUT ----------------

st.title("🛡 Privacy-Preserving Encrypted Traffic Analysis")
st.markdown("### Real-time Network Intrusion Detection System")

# TABS
tab_live, tab_stats, tab_logs = st.tabs(["🚨 Live Monitoring", "📊 Analytics", "📝 System Logs"])

# --- TAB 1: LIVE MONITORING ---
with tab_live:
    placeholder = st.empty()
    
    with placeholder.container():
        df_alerts = load_alerts()
        # Metrics
        col1, col2, col3 = st.columns(3)
        
        # 1. Get the TRUE total of threats, regardless of table limits
        true_threat_count = len(glob(os.path.join(ALERTS_DIR, "*.json")))
        
        # 2. Accurately count Zeek flows (ignoring the '#' header lines)
        processed_count = 0
        if os.path.exists(ZEEK_LOGS):
            try:
                with open(ZEEK_LOGS, 'r', encoding='utf-8', errors='ignore') as f:
                    processed_count = sum(1 for line in f if not line.startswith('#'))
            except: pass

        col1.metric("Total Flows Analyzed", f"{processed_count:,}", delta="Live")
        col2.metric("Threats Detected", f"{true_threat_count:,}", delta_color="inverse")        
        avg_conf = df_alerts["Confidence"].mean() if not df_alerts.empty else 0
        col3.metric("Avg Model Confidence", f"{avg_conf:.2%}")

        st.divider()

        st.subheader("🔴 Recent Detections")
        
        if not df_alerts.empty:
            display_df = df_alerts.copy()
            
            # PRIVACY LOGIC
            if privacy_mode:
                display_df["Src IP"] = display_df["Src IP"].apply(anonymize_ip)
                display_df["Dst IP"] = display_df["Dst IP"].apply(anonymize_ip)
            
            # Display Table without deprecated arguments
            st.dataframe(
                display_df.style.background_gradient(subset=['Confidence'], cmap="Reds"),
                use_container_width=True,
                hide_index=True
            )
        else:
            st.success("✅ No malicious traffic detected. Network is clean.")

# --- TAB 2: ANALYTICS ---
with tab_stats:
    st.header("Traffic Insights")
    if not df_alerts.empty:
        c1, c2 = st.columns(2)
        with c1:
            st.caption("Attacks by Protocol")
            # If Protocol is mostly 'TCP' (default), this chart might be boring but valid
            fig_proto = px.pie(df_alerts, names='Protocol', hole=0.4)
            st.plotly_chart(fig_proto, use_container_width=True)
        with c2:
            st.caption("Model Confidence Distribution")
            fig_hist = px.histogram(df_alerts, x="Confidence", nbins=10, color_discrete_sequence=['#ff4b4b'])
            st.plotly_chart(fig_hist, use_container_width=True)
    else:
        st.info("Waiting for data to generate statistics...")

# --- TAB 3: LOGS ---
with tab_logs:
    st.header("Backend System Logs")
    if os.path.exists(LOG_FILE):
        with open(LOG_FILE, "r") as f:
            lines = f.readlines()
            # Show last 20 lines
            st.code("".join(lines[-20:]), language="bash")
    else:
        st.warning("Log file not found.")

# AUTO-REFRESH
if auto_refresh:
    time.sleep(refresh_rate)
    st.rerun()
