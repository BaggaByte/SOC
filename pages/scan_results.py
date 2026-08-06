import streamlit as st
import pandas as pd
import plotly.express as px

st.set_page_config(page_title="Scan Analysis // NEXUS", layout="wide")

# Custom CSS to keep the SOC vibe consistent
st.markdown("""
    <style>
    .stApp { background-color: #0a0e17; color: #00ff9d; font-family: 'Fira Code', monospace; }
    h1, h2 { color: #00ff9d !important; text-transform: uppercase; border-bottom: 2px solid #00ff9d33; }
    </style>
""", unsafe_allow_html=True)

st.title("🎯 RECONNAISSANCE DATA ANALYSIS")

if 'scan_results' in st.session_state:
    results = st.session_state['scan_results']
    open_ports = results.get('open_ports', [])

    if open_ports:
        st.subheader(f"DEEP SCAN REPORT: {len(open_ports)} PORTS IDENTIFIED")
        
        # Mapping ports to common services for the report
        service_map = {21: "FTP", 22: "SSH", 23: "Telnet", 80: "HTTP", 443: "HTTPS", 3306: "MySQL", 3389: "RDP"}
        
        scan_data = []
        for port in open_ports:
            scan_data.append({
                "PORT": port,
                "SERVICE": service_map.get(port, "Unknown / Custom"),
                "STATUS": "OPEN",
                "RISK_LEVEL": "HIGH" if port in [21, 23, 445] else "MEDIUM"
            })
        
        df = pd.DataFrame(scan_data)
        
        col1, col2 = st.columns([2, 1])
        with col1:
            st.dataframe(df, use_container_width=True, hide_index=True)
        
        with col2:
            fig = px.pie(df, names='RISK_LEVEL', title="PORT RISK DISTRIBUTION", 
                         color_discrete_map={'HIGH': '#ff4757', 'MEDIUM': '#ffa502'})
            fig.update_layout(template="plotly_dark", paper_bgcolor='rgba(0,0,0,0)')
            st.plotly_chart(fig, use_container_width=True)
            
        if st.button("💾 EXPORT CSV REPORT"):
            st.download_button("DOWNLOAD NOW", df.to_csv(), "scan_report.csv", "text/csv")

    else:
        st.warning("⚠️ NO OPEN PORTS DETECTED IN THE LAST SCAN SESSION.")
else:
    st.info("ℹ️ NO ACTIVE SCAN DATA FOUND. RETURN TO COMMAND CENTER TO INITIATE RECON.")

if st.button("⬅️ RETURN TO COMMAND CENTER"):
    st.switch_page("app.py")