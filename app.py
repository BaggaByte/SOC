import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
import time
import numpy as np
from datetime import datetime, timedelta
from database import DBManager
from core import FastPortScanner
import json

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
def init_services():
    return DBManager()

db = init_services()

# --- 4. Header with System Status ---
col_logo, col_status, col_time = st.columns([1, 3, 1])
with col_logo:
    st.title("🛡️ NEXUS SOC")
with col_status:
    status_container = st.empty()
    def update_system_status():
        # Simulate health check - replace with actual checks
        components = {
            "Sensor Grid": "online",
            "Threat Engine": "online", 
            "Data Pipeline": "online",
            "Alert System": "warning"
        }
        status_html = "<div style='display: flex; gap: 15px; font-size: 0.85em;'>"
        for comp, state in components.items():
            status_html += f"<span><span class='status-dot status-{state}'></span>{comp}: {state.upper()}</span>"
        status_html += "</div>"
        status_container.markdown(status_html, unsafe_allow_html=True)
    update_system_status()
with col_time:
    st.markdown(f"<div style='text-align: right; font-size: 0.9em; color: #00ff9d88;'>{datetime.now().strftime('%Y-%m-%d %H:%M:%S')} UTC</div>", unsafe_allow_html=True)

st.markdown("---")

# --- 5. Advanced Sidebar Controls ---
with st.sidebar:
    st.header("⚙️ OPERATIONS PANEL")
    
    # Refresh & Data Controls
    with st.expander("📡 Data Configuration", expanded=True):
        refresh_rate = st.slider("Telemetry Polling (sec)", 1, 30, 5)
        data_range = st.selectbox("Analysis Window", ["Last Hour", "Last 6 Hours", "Last 24 Hours", "Custom"])
        if data_range == "Custom":
            custom_start = st.date_input("Start Date", datetime.now() - timedelta(days=1))
            custom_end = st.date_input("End Date", datetime.now())
    
    # Threat Intelligence Feeds
    with st.expander("🌐 Threat Intel Sources"):
        intel_sources = st.multiselect(
            "Active Feeds",
            ["AlienVault OTX", "MISP Community", "Internal IOC DB", "VirusTotal API", "Custom Feeds"],
            default=["Internal IOC DB"]
        )
        st.toggle("Auto-correlate IOCs", value=True)
    
    # Scanner Module
    st.markdown("---")
    st.subheader("🎯 Active Reconnaissance")
    target_input = st.text_input("Target IP / CIDR / Hostname", "192.168.1.0/24")
    scan_profile = st.selectbox("Scan Profile", ["Quick TCP", "Full SYN", "Service Detection", "Vulnerability Scan"])
    
    col_scan1, col_scan2 = st.columns(2)
    with col_scan1:
        if st.button("🚀 LAUNCH SCAN", use_container_width=True):
            with st.spinner(f"Executing {scan_profile} on {target_input}..."):
                scanner = FastPortScanner(target_input)
                results = scanner.run_scan(profile=scan_profile.lower().replace(" ", "_"))
                st.session_state['scan_results'] = results
                st.success(f"✓ Scan Complete: {len(results.get('open_ports', []))} ports identified")
    with col_scan2:
        if st.button("📋 View Results", use_container_width=True, disabled='scan_results' not in st.session_state):
            st.switch_page("pages/scan_results.py")  # Requires Streamlit multipage setup
    
    # Alert Management
    st.markdown("---")
    st.subheader("🚨 Alert Operations")
    severity_filter = st.multiselect("Filter by Severity", ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"], default=["CRITICAL", "HIGH"])
    auto_ack = st.toggle("Auto-acknowledge false positives", value=False)
    
    if st.button("🔄 Refresh Threat Feed"):
        st.cache_data.clear()
        st.rerun()
    
    # Quick Actions
    st.markdown("---")
    st.subheader("⚡ Quick Actions")
    if st.button("📤 Export Incident Report", use_container_width=True):
        st.toast("Report generated: SOC_Report_" + datetime.now().strftime("%Y%m%d_%H%M") + ".pdf", icon="✅")
    if st.button("🔔 Test Alert System", use_container_width=True):
        st.toast("Test alert sent to on-call team", icon="🔔")

# --- 6. Helper Functions with Caching ---
@st.cache_data(ttl=30)
def fetch_alerts(severities=None, limit=20):
    """Fetch and filter alerts with caching using SQLite syntax"""
    if severities is None:
        severities = ["CRITICAL", "HIGH"]
    
    # SQLite uses '?' as placeholders, not '%s'
    placeholders = ','.join(['?'] * len(severities))
    
    query = f"""
        SELECT timestamp, severity, event_type, source_ip, dest_ip, 
               description, mitre_attack_id, confidence_score 
        FROM alerts 
        WHERE severity IN ({placeholders})
        ORDER BY timestamp DESC LIMIT ?
    """
    
    params = severities + [limit]
    db.cursor.execute(query, params)
    return db.cursor.fetchall()
@st.cache_data(ttl=60)
def fetch_metrics(hours=6):
    """Fetch system metrics with time aggregation"""
    query = """
        SELECT timestamp, cpu_percent, ram_percent, disk_percent, 
               network_in, network_out, active_connections
        FROM system_metrics 
        WHERE timestamp >= datetime('now', ?)
        ORDER BY timestamp ASC
    """
    db.cursor.execute(query, [f"-{hours} hours"])
    return pd.DataFrame(db.cursor.fetchall(), columns=[
        "Timestamp", "CPU", "RAM", "Disk", "Net_In", "Net_Out", "Connections"
    ])

# --- 7. Main Dashboard Layout ---
# ROW 1: Key Performance Indicators
st.subheader("📊 OPERATIONAL KPIs")
kpi_col1, kpi_col2, kpi_col3, kpi_col4 = st.columns(4)

# Fetch latest metrics
metrics_df = fetch_metrics(hours=6)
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
            label="🚨 ACTIVE ALERTS", 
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
tab1, tab2, tab3, tab4 = st.tabs(["📈 System Analytics", "🗺️ Threat Map", "🔗 Attack Correlation", "🎯 MITRE ATT&CK"])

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
        
        st.plotly_chart(fig_resources, use_container_width=True)
        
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
                st.plotly_chart(fig_anomaly, use_container_width=True)
            else:
                st.success("✓ No statistical anomalies detected in current window")
        with anomaly_col2:
            st.markdown("**Detection Settings**")
            st.selectbox("Algorithm", ["Z-Score", "Isolation Forest", "Prophet", "LSTM Autoencoder"])
            st.slider("Sensitivity", 0.0, 1.0, 0.7)
            st.toggle("Real-time alerts", value=True)

with tab2:
    # Geographic threat map (simulated data - replace with real GeoIP)
    st.markdown("### 🌍 Global Threat Landscape")
    
    # Generate sample threat data
    threat_data = pd.DataFrame({
        'country': ['US', 'CN', 'RU', 'BR', 'IN', 'DE', 'KR', 'IR'],
        'attack_count': np.random.randint(10, 200, 8),
        'severity': np.random.choice(['CRITICAL', 'HIGH', 'MEDIUM'], 8),
        'attack_type': np.random.choice(['Brute Force', 'SQLi', 'DDoS', 'Malware', 'Phishing'], 8)
    })
    
    fig_geo = px.choropleth(
        threat_data,
        locations='country',
        locationmode='ISO-3',
        color='attack_count',
        hover_name='country',
        hover_data={'attack_type': True, 'severity': True},
        color_continuous_scale=px.colors.sequential.Reds,
        title="Attack Origin Distribution (Last 24h)",
        template="plotly_dark"
    )
    fig_geo.update_layout(
        geo=dict(bgcolor='rgba(0,0,0,0)', lakecolor='#0a0e17', showland=True, landcolor='#1a2332'),
        paper_bgcolor='rgba(0,0,0,0)',
        font=dict(color='#00ff9d')
    )
    st.plotly_chart(fig_geo, use_container_width=True)
    
    # Threat summary table
    col_geo1, col_geo2 = st.columns(2)
    with col_geo1:
        st.markdown("#### 🔥 Top Attack Vectors")
        vector_summary = threat_data.groupby('attack_type')['attack_count'].sum().sort_values(ascending=False)
        st.bar_chart(vector_summary, color='#ff4757')
    with col_geo2:
        st.markdown("#### 📊 Severity Distribution")
        severity_pie = px.pie(
            threat_data, 
            names='severity', 
            values='attack_count',
            color_discrete_sequence=['#ff4757', '#ffa502', '#1e90ff'],
            hole=0.4
        )
        severity_pie.update_layout(template="plotly_dark", showlegend=True)
        st.plotly_chart(severity_pie, use_container_width=True)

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
        st.plotly_chart(fig_corr, use_container_width=True)
        
        # Interactive alert table with drill-down
        st.markdown("#### 🔍 Alert Details (Click to Investigate)")
        
        # Add interactive columns
        alert_df['Actions'] = alert_df.apply(lambda x: f"🔍 Investigate {x['SourceIP']}", axis=1)
        
        # Custom styling based on severity
        def style_alerts(row):
            if row['Severity'] == 'CRITICAL':
                return ['background-color: #2a0a0a', 'color: #ff4757', 'font-weight: bold', '', '', '', '', '', '']
            elif row['Severity'] == 'HIGH':
                return ['background-color: #1a1505', 'color: #ffa502', '', '', '', '', '', '', '']
            return ['', '', '', '', '', '', '', '', '']
        
        # Display with conditional formatting
        st.dataframe(
            alert_df[['Timestamp', 'Severity', 'EventType', 'SourceIP', 'DestIP', 'Confidence', 'Actions']],
            use_container_width=True,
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
                "Actions": st.column_config.LinkColumn("Actions")
            }
        )
    else:
        st.success("🛡️ No active threats detected. Systems operating within normal parameters.")

with tab4:
    st.markdown("### 🎯 MITRE ATT&CK Framework Mapping")
    
    # Sample MITRE mapping data
    mitre_data = pd.DataFrame({
        'Tactic': ['Initial Access', 'Execution', 'Persistence', 'Privilege Escalation', 'Defense Evasion'],
        'Technique': ['T1190', 'T1059', 'T1053', 'T1068', 'T1027'],
        'Name': ['Exploit Public App', 'Command Script', 'Scheduled Task', 'Exploitation', 'Obfuscated Files'],
        'Detected': np.random.randint(0, 15, 5),
        'Blocked': np.random.randint(0, 10, 5)
    })
    
    # Create MITRE matrix visualization
    fig_mitre = go.Figure(data=[
        go.Bar(name='Detected', x=mitre_data['Name'], y=mitre_data['Detected'], marker_color='#ff4757'),
        go.Bar(name='Blocked', x=mitre_data['Name'], y=mitre_data['Blocked'], marker_color='#00ff9d')
    ])
    fig_mitre.update_layout(
        barmode='group',
        title="MITRE ATT&CK Technique Coverage",
        template="plotly_dark",
        height=400,
        font=dict(color='#00ff9d'),
        xaxis_tickangle=-45
    )
    st.plotly_chart(fig_mitre, use_container_width=True)
    
    # Technique details
    st.markdown("#### 📋 Technique Details")
    selected_tactic = st.selectbox("Filter by Tactic", mitre_data['Tactic'].unique())
    filtered = mitre_data[mitre_data['Tactic'] == selected_tactic]
    
    for _, row in filtered.iterrows():
        with st.expander(f"{row['Technique']}: {row['Name']}"):
            st.markdown(f"""
            - **Tactic**: {row['Tactic']}
            - **Detections**: {row['Detected']} events
            - **Blocked**: {row['Blocked']} events ({row['Blocked']/max(row['Detected'],1)*100:.1f}% success rate)
            - **Mitigation**: [View Playbook](#) | [Update Rule](#)
            """)

# ROW 3: Real-time Alert Feed with Advanced Filtering
st.markdown("---")
st.subheader("🚨 LIVE THREAT INTELLIGENCE FEED")

# Advanced filter controls
filter_col1, filter_col2, filter_col3, filter_col4 = st.columns(4)
with filter_col1:
    time_filter = st.selectbox("Time Range", ["Last 15min", "Last Hour", "Last 6 Hours", "Last 24 Hours"])
with filter_col2:
    source_filter = st.multiselect("Source Types", ["Firewall", "EDR", "IDS/IPS", "Cloud", "Endpoint"], default=["Firewall", "EDR"])
with filter_col3:
    ip_search = st.text_input("🔍 Search IP/Domain", placeholder="192.168.1.1 or example.com")
with filter_col4:
    auto_refresh = st.toggle("🔄 Auto-refresh", value=True)

# Fetch and display alerts
alerts = fetch_alerts(severities=severity_filter, limit=30)
if alerts:
    alert_df = pd.DataFrame(alerts, columns=[
        'TIMESTAMP', 'SEVERITY', 'EVENT_TYPE', 'SOURCE_IP', 'DEST_IP', 'DESCRIPTION', 'MITRE_ID', 'CONFIDENCE'
    ])
    
    # Apply filters
    if ip_search:
        alert_df = alert_df[
            alert_df['SOURCE_IP'].str.contains(ip_search, case=False, na=False) | 
            alert_df['DEST_IP'].str.contains(ip_search, case=False, na=False)
        ]
    
    # Add visual severity indicators
    alert_df['VISUAL'] = alert_df['SEVERITY'].apply(lambda x: {
        'CRITICAL': '🔴', 'HIGH': '🟠', 'MEDIUM': '🟡', 'LOW': '🔵', 'INFO': '⚪'
    }.get(x, '⚪'))
    
    # Display with custom styling
    st.dataframe(
        alert_df[['VISUAL', 'TIMESTAMP', 'SEVERITY', 'EVENT_TYPE', 'SOURCE_IP', 'DEST_IP', 'CONFIDENCE', 'DESCRIPTION']],
        use_container_width=True,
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
    
    # Bulk actions
    col_action1, col_action2, col_action3 = st.columns([1, 1, 3])
    with col_action1:
        if st.button("✅ Acknowledge Selected", use_container_width=True):
            st.toast("Alerts acknowledged and logged", icon="✅")
    with col_action2:
        if st.button("🎫 Create Ticket", use_container_width=True):
            st.toast("Incident ticket created: INC-" + datetime.now().strftime("%Y%m%d") + "-001", icon="🎫")
    with col_action3:
        st.markdown("<div style='text-align: right; color: #00ff9d88; font-size: 0.85em;'>Showing top 30 alerts • Auto-refresh: " + ("ON" if auto_refresh else "OFF") + "</div>", unsafe_allow_html=True)
else:
    st.success("🛡️ SYSTEM SECURE • No threats detected matching current filters")

# --- 8. Footer with System Info ---
st.markdown("---")
footer_col1, footer_col2, footer_col3 = st.columns([2, 1, 1])
with footer_col1:
    st.markdown("<small>NEXUS SOC v2.4.1 • Threat Intelligence Platform • Classification: INTERNAL USE ONLY</small>", unsafe_allow_html=True)
with footer_col2:
    st.markdown("<small style='text-align: center;'>🔄 Last Update: " + datetime.now().strftime("%H:%M:%S") + " UTC</small>", unsafe_allow_html=True)
with footer_col3:
    if st.button("⚙️ System Settings", use_container_width=True):
        st.switch_page("pages/settings.py")

# --- 9. Auto-refresh Logic ---
if auto_refresh and 'last_refresh' not in st.session_state:
    st.session_state.last_refresh = time.time()

if auto_refresh and time.time() - st.session_state.get('last_refresh', 0) > refresh_rate:
    st.session_state.last_refresh = time.time()
    time.sleep(0.1)  # Small delay to prevent rapid reruns
    st.rerun()