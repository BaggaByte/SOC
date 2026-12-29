import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
import os
import sqlite3
from datetime import datetime
from database import DBManager

# --- 1. Page Configuration ---
st.set_page_config(
    page_title="🛡️ NEXUS SOC // COMMAND CENTER", 
    page_icon="🖧", 
    layout="wide", 
    initial_sidebar_state="expanded",
    menu_items={
        'Get Help': 'https://internal-docs/soc-handbook',
        'Report a bug': "https://internal-tickets/new",
        'About': "# NEXUS SOC v2.4\n*Advanced Threat Intelligence Platform*"
    }
)

# --- 2. Advanced SOC-Themed CSS ---
st.markdown("""
    <style>
    /* Terminal-style SOC Theme */
    .stApp {
        background: linear-gradient(135deg, #0a0e17 0%, #1a1f2e 100%);
        color: #00ff9d;
        font-family: 'Fira Code', 'Courier New', monospace;
    }
    
    /* Animated header glow */
    h1, h2, h3 {
        color: #00ff9d !important;
        text-transform: uppercase;
        border-bottom: 2px solid #00ff9d33;
        padding-bottom: 8px;
        text-shadow: 0 0 10px #00ff9d44;
        letter-spacing: 1px;
    }
    
    /* Critical alert styling */
    .critical-alert {
        background: linear-gradient(90deg, #2a0a0a, #1a0505) !important;
        border-left: 4px solid #ff4757 !important;
        animation: pulse 2s infinite;
    }
    
    @keyframes pulse {
        0% { box-shadow: 0 0 0 0 rgba(255, 71, 87, 0.4); }
        70% { box-shadow: 0 0 0 10px rgba(255, 71, 87, 0); }
        100% { box-shadow: 0 0 0 0 rgba(255, 71, 87, 0); }
    }
    
    /* Warning styling */
    .warning-alert {
        background: #1a1505 !important;
        border-left: 4px solid #ffa502 !important;
    }
    
    /* Info styling */
    .info-alert {
        background: #0a1525 !important;
        border-left: 4px solid #1e90ff !important;
    }
    
    /* Dataframe terminal style */
    .dataframe {
        background-color: #0f1419 !important;
        color: #00ff9d !important;
        border: 1px solid #00ff9d33 !important;
        font-size: 0.9em;
    }
    .dataframe th {
        background-color: #1a2332 !important;
        color: #00ff9d !important;
        border-bottom: 2px solid #00ff9d66 !important;
    }
    .dataframe td {
        border-bottom: 1px solid #00ff9d22 !important;
    }
    
    /* Sidebar enhancement */
    [data-testid="stSidebar"] {
        background: linear-gradient(180deg, #0d1117 0%, #161b22 100%);
        border-right: 2px solid #00ff9d44;
        box-shadow: 5px 0 20px rgba(0, 255, 157, 0.1);
    }
    
    /* Metric cards */
    .metric-card {
        background: rgba(26, 35, 50, 0.8);
        border-radius: 8px;
        padding: 15px;
        border: 1px solid #00ff9d33;
        transition: all 0.3s ease;
    }
    .metric-card:hover {
        border-color: #00ff9d;
        box-shadow: 0 0 15px rgba(0, 255, 157, 0.3);
    }
    
    /* Status indicators */
    .status-dot {
        display: inline-block;
        width: 10px;
        height: 10px;
        border-radius: 50%;
        margin-right: 8px;
        animation: blink 1.5s infinite;
    }
    .status-online { background-color: #00ff9d; box-shadow: 0 0 10px #00ff9d; }
    .status-warning { background-color: #ffa502; box-shadow: 0 0 10px #ffa502; }
    .status-critical { background-color: #ff4757; box-shadow: 0 0 10px #ff4757; }
    
    @keyframes blink {
        50% { opacity: 0.6; }
    }
    
    /* Custom button styling */
    .stButton>button {
        background: linear-gradient(135deg, #1a2332, #0d141f);
        color: #00ff9d;
        border: 1px solid #00ff9d66;
        border-radius: 4px;
        font-family: 'Fira Code', monospace;
        transition: all 0.2s;
    }
    .stButton>button:hover {
        border-color: #00ff9d;
        box-shadow: 0 0 15px rgba(0, 255, 157, 0.4);
        transform: translateY(-2px);
    }
    
    /* Progress bar terminal style */
    .stProgress > div > div {
        background-color: #00ff9d !important;
    }
    </style>
""", unsafe_allow_html=True)

# --- 3. Initialize Core Services ---
@st.cache_resource
def init_services(path):
    return DBManager(path, read_only=True)


database_path = os.environ.get("SOC_DB_PATH", "soc_data.db")
try:
    db = init_services(database_path)
except (ValueError, OSError, sqlite3.Error):
    st.error("Cannot open a compatible read-only SOC database. Check SOC_DB_PATH and file permissions.")
    st.stop()

# --- 4. Header with System Status ---
col_logo, col_status, col_time = st.columns([1, 3, 1])
with col_logo:
    st.title("🛡️ NEXUS SOC")
with col_status:
    latest_sample = db.query("SELECT max(timestamp) FROM system_metrics")[0][0]
    st.caption(f"Latest local telemetry: {latest_sample}" if latest_sample else "No telemetry recorded")
with col_time:
    st.markdown(f"<div style='text-align: right; font-size: 0.9em; color: #00ff9d88;'>{datetime.now().strftime('%Y-%m-%d %H:%M:%S')} local</div>", unsafe_allow_html=True)

st.markdown("---")

# --- 5. Advanced Sidebar Controls ---
with st.sidebar:
    st.header("⚙️ OPERATIONS PANEL")
    
    window = st.selectbox("Telemetry window (hours)", [1, 6, 24], index=1)
    st.caption("Read-only review of the local SQLite store. Refresh to reload the latest records.")

    if os.getenv("SOC_PREVIEW_TOOLS") == "1":
        from core import FastPortScanner
        # Scanner Module
        st.markdown("---")
        st.subheader("🎯 Active Reconnaissance")
        target_input = st.text_input("Target IP / CIDR / Hostname", "192.168.1.0/24")
        scan_profile = st.selectbox("Scan Profile", ["Quick TCP", "Full SYN", "Service Detection", "Vulnerability Scan"])

        col_scan1, col_scan2 = st.columns(2)
        with col_scan1:
            if st.button("🚀 LAUNCH SCAN", width="stretch"):
                with st.spinner(f"Executing {scan_profile} on {target_input}..."):
                    scanner = FastPortScanner(target_input)
                    results = scanner.run_scan(profile=scan_profile.lower().replace(" ", "_"))
                    st.session_state['scan_results'] = results
                    st.success(f"✓ Scan Complete: {len(results.get('open_ports', []))} ports identified")
        with col_scan2:
            if st.button("📋 View Results", width="stretch", disabled='scan_results' not in st.session_state):
                st.switch_page("pages/scan_results.py")  # Requires Streamlit multipage setup

    # Alert Management
    st.markdown("---")
    st.subheader("🚨 Alert Operations")
    severity_filter = st.multiselect("Filter by Severity", ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"], default=["CRITICAL", "HIGH"])
    if st.button("🔄 Refresh Threat Feed"):
        st.cache_data.clear()
        st.rerun()
    

def fetch_alerts(limit=20):
    return db.recent_alerts(severity_filter, limit=limit)


def fetch_metrics(hours=6):
    """Fetch system metrics with time aggregation"""
    query = """
        SELECT timestamp, cpu_percent, ram_percent, disk_percent, 
               network_in, network_out, active_connections
        FROM system_metrics 
        WHERE timestamp >= datetime('now', 'localtime', ?)
        ORDER BY timestamp ASC
    """
    rows = db.query(query, [f"-{hours} hours"])
    return pd.DataFrame(rows, columns=[
        "Timestamp", "CPU", "RAM", "Disk", "Net_In", "Net_Out", "Connections"
    ])

# --- 7. Main Dashboard Layout ---
# ROW 1: Key Performance Indicators
st.subheader("📊 OPERATIONAL KPIs")
kpi_col1, kpi_col2, kpi_col3, kpi_col4 = st.columns(4)

# Fetch latest metrics
metrics_df = fetch_metrics(hours=window)
if not metrics_df.empty:
    latest = metrics_df.iloc[-1]
    
    with kpi_col1:
        st.metric(
            label="🖥️ CPU LOAD", 
            value=f"{latest['CPU']:.1f}%",
            delta=f"{latest['CPU'] - metrics_df.iloc[-2]['CPU']:+.1f}%" if len(metrics_df) > 1 else None,
            delta_color="inverse"
        )
    with kpi_col2:
        st.metric(
            label="💾 MEMORY", 
            value=f"{latest['RAM']:.1f}%",
            delta=f"{latest['RAM'] - metrics_df.iloc[-2]['RAM']:+.1f}%" if len(metrics_df) > 1 else None,
            delta_color="inverse"
        )
    with kpi_col3:
        alert_count = len(fetch_alerts(limit=100))
        critical_count = len([a for a in fetch_alerts(limit=100) if a[1] == "CRITICAL"])
        st.metric(
            label="🚨 ALERTS (24H, UP TO 100)",
            value=alert_count,
            delta=f"{critical_count} CRITICAL" if critical_count > 0 else None,
            delta_color="normal" if critical_count == 0 else "inverse"
        )
    with kpi_col4:
        st.metric(
            label="🌐 ACTIVE CONN", 
            value=f"{latest['Connections']:,}",
            delta=f"{latest['Connections'] - metrics_df.iloc[-2]['Connections']:+,}" if len(metrics_df) > 1 else None
        )
else:
    for col in [kpi_col1, kpi_col2, kpi_col3, kpi_col4]:
        col.info("Awaiting telemetry data...")

# ROW 2: Advanced Visualizations
tab1, tab2, tab3, tab4 = st.tabs(["📈 System Analytics", "Alert breakdown", "🔗 Attack Correlation", "🎯 MITRE ATT&CK"])

with tab1:
    if not metrics_df.empty:
        metrics_df['Timestamp'] = pd.to_datetime(metrics_df['Timestamp'])
        
        # Create subplot for resource usage
        fig_resources = make_subplots(
            rows=2, cols=2,
            subplot_titles=("CPU vs RAM Trajectory", "Network Throughput", "Disk I/O Trend", "Connection Density"),
            specs=[[{"secondary_y": False}, {"secondary_y": True}], [{"colspan": 2}, None]]
        )
        
        # CPU/RAM lines
        fig_resources.add_trace(go.Scatter(
            x=metrics_df['Timestamp'], y=metrics_df['CPU'], 
            name='CPU %', line=dict(color='#00ff9d', width=2)
        ), row=1, col=1)
        fig_resources.add_trace(go.Scatter(
            x=metrics_df['Timestamp'], y=metrics_df['RAM'], 
            name='RAM %', line=dict(color='#1e90ff', width=2, dash='dot')
        ), row=1, col=1)
        
        # Network traffic
        fig_resources.add_trace(go.Bar(
            x=metrics_df['Timestamp'], y=metrics_df['Net_In'], 
            name='Inbound (MB)', marker_color='#00cec9', opacity=0.7
        ), row=1, col=2)
        fig_resources.add_trace(go.Bar(
            x=metrics_df['Timestamp'], y=metrics_df['Net_Out'], 
            name='Outbound (MB)', marker_color='#fd79a8', opacity=0.7
        ), row=1, col=2, secondary_y=True)
        
        # Disk usage
        fig_resources.add_trace(go.Scatter(
            x=metrics_df['Timestamp'], y=metrics_df['Disk'], 
            name='Disk %', fill='tozeroy', line=dict(color='#ffa502')
        ), row=2, col=1)
        
        # Connection scatter
        fig_resources.add_trace(go.Scatter(
            x=metrics_df['Timestamp'], y=metrics_df['Connections'], 
            name='Active Connections', mode='markers+lines',
            marker=dict(size=6, color=metrics_df['Connections'], colorscale='Viridis')
        ), row=2, col=1)
        
        fig_resources.update_layout(
            height=500, 
            template="plotly_dark",
            paper_bgcolor='rgba(0,0,0,0)',
            plot_bgcolor='rgba(0,0,0,0)',
            font=dict(color='#00ff9d'),
            hovermode='x unified',
            showlegend=True
        )
      # Option 1: Using 6-digit hex (Solid color)
        fig_resources.update_xaxes(showgrid=True, gridcolor='#00ff9d')
        fig_resources.update_yaxes(showgrid=True, gridcolor='#00ff9d')

# OR Option 2: Using RGBA (If you want it to stay faint/transparent)
# fig_resources.update_xaxes(showgrid=True, gridcolor='rgba(0, 255, 157, 0.1)')
# fig_resources.update_yaxes(showgrid=True, gridcolor='rgba(0, 255, 157, 0.1)')
        
        st.plotly_chart(fig_resources, width="stretch")
        
        # Anomaly detection section
        st.markdown("### 🔍 Anomaly Detection")
        anomaly_col1, anomaly_col2 = st.columns([3, 1])
        with anomaly_col1:
            # Simple statistical anomaly detection
            metrics_df['CPU_Z'] = (metrics_df['CPU'] - metrics_df['CPU'].mean()) / metrics_df['CPU'].std()
            anomalies = metrics_df[abs(metrics_df['CPU_Z']) > 2]
            
            if not anomalies.empty:
                fig_anomaly = px.scatter(
                    metrics_df, x='Timestamp', y='CPU',
                    color=metrics_df['CPU_Z'].apply(lambda x: 'Anomaly' if abs(x) > 2 else 'Normal'),
                    color_discrete_map={'Anomaly': '#ff4757', 'Normal': '#00ff9d'},
                    title="Statistical Anomaly Detection (Z-score > 2)",
                    template="plotly_dark"
                )
                st.plotly_chart(fig_anomaly, width="stretch")
            else:
                st.success("✓ No statistical anomalies detected in current window")
        with anomaly_col2:
            st.markdown("**Detection Settings**")
            st.caption("CPU z-score above 2 in magnitude")

with tab2:
    st.markdown("### Recorded alerts over the last 24 hours")
    recent = db.recent_alerts(severity_filter, limit=10000)
    st.caption("Selected severities, up to the latest 10,000 records. Counts do not establish an incident.")
    if recent:
        summary = pd.DataFrame(recent, columns=[
            "Timestamp", "Severity", "Event type", "Source", "Destination", "Detail", "Technique", "Confidence"
        ])
        left, right = st.columns(2)
        left.bar_chart(summary["Event type"].value_counts().head(10))
        right.bar_chart(summary["Severity"].value_counts())
    else:
        st.info("No matching alerts in this window.")

with tab3:
    st.markdown("### 🔗 Attack Correlation Engine")
    
    # Fetch and process alert data for correlation
    alerts = fetch_alerts(limit=50)
    if alerts:
        alert_df = pd.DataFrame(alerts, columns=[
            'Timestamp', 'Severity', 'EventType', 'SourceIP', 'DestIP', 'Description', 'MITRE_ID', 'Confidence'
        ])
        alert_df['Timestamp'] = pd.to_datetime(alert_df['Timestamp'])
        
        # Create correlation matrix (simplified)
        correlation_data = alert_df.groupby(['EventType', 'Severity']).size().reset_index(name='Count')
        
        fig_corr = px.sunburst(
            correlation_data,
            path=['Severity', 'EventType'],
            values='Count',
            color='Count',
            color_continuous_scale=px.colors.sequential.YlOrRd,
            title="Attack Pattern Correlation"
        )
        fig_corr.update_layout(template="plotly_dark", height=500)
        st.plotly_chart(fig_corr, width="stretch")
        
        # Interactive alert table with drill-down
        st.markdown("#### Alert details")

        # Display with conditional formatting
        st.dataframe(
            alert_df[['Timestamp', 'Severity', 'EventType', 'SourceIP', 'DestIP', 'Confidence', 'Description']],
            width="stretch",
            hide_index=True,
            column_config={
                "Timestamp": st.column_config.DatetimeColumn("Time", format="MMM DD, HH:mm"),
                "Severity": st.column_config.SelectboxColumn(
                    "Severity", 
                    options=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
                    width="small"
                ),
                "Confidence": st.column_config.ProgressColumn(
                    "Confidence", 
                    format="%d%%", 
                    min_value=0, 
                    max_value=100
                ),
                "Description": st.column_config.TextColumn("Details")
            }
        )
    else:
        st.info("No matching records.")

with tab4:
    st.markdown("### Recorded MITRE ATT&CK identifiers")
    counts = pd.Series([row[6] for row in recent if row[6]], dtype="string").value_counts()
    if counts.empty:
        st.info("No mapped identifiers for the selected severities in the last 24 hours.")
    else:
        st.bar_chart(counts)
        st.caption("Alert counts only. Blocking outcomes are not recorded.")

st.markdown("---")
st.subheader("Alert feed")
ranges = {"Last 15 min": 15, "Last hour": 60, "Last 6 hours": 360, "Last 24 hours": 1440}
time_filter = st.selectbox("Time range", list(ranges))
ip_search = st.text_input("Source or destination address contains")
alerts = db.recent_alerts(severity_filter, minutes=ranges[time_filter], search=ip_search.strip())
if alerts:
    alert_df = pd.DataFrame(alerts, columns=[
        'TIMESTAMP', 'SEVERITY', 'EVENT_TYPE', 'SOURCE_IP', 'DEST_IP', 'DESCRIPTION', 'MITRE_ID', 'CONFIDENCE'
    ])
    # Add visual severity indicators
    alert_df['VISUAL'] = alert_df['SEVERITY'].apply(lambda x: {
        'CRITICAL': '🔴', 'HIGH': '🟠', 'MEDIUM': '🟡', 'LOW': '🔵', 'INFO': '⚪'
    }.get(x, '⚪'))
    
    # Display with custom styling
    st.dataframe(
        alert_df[['VISUAL', 'TIMESTAMP', 'SEVERITY', 'EVENT_TYPE', 'SOURCE_IP', 'DEST_IP', 'CONFIDENCE', 'DESCRIPTION']],
        width="stretch",
        hide_index=True,
        column_config={
            "VISUAL": "•",
            "TIMESTAMP": st.column_config.DatetimeColumn("TIME", format="MMM DD HH:mm:ss"),
            "SEVERITY": st.column_config.SelectboxColumn(
                "SEV", 
                options=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
                width="small"
            ),
            "CONFIDENCE": st.column_config.ProgressColumn(
                "CONF", 
                format="%d%%", 
                min_value=0, 
                max_value=100,
                width="small"
            ),
            "DESCRIPTION": st.column_config.TextColumn("DETAILS", width="large")
        }
    )
    
    st.download_button("Download displayed alerts as JSON",
                       alert_df.drop(columns=["VISUAL"]).to_json(orient="records", indent=2),
                       file_name="alerts.json", mime="application/json")
else:
    st.info("No alert records match these filters. Check telemetry freshness separately.")
