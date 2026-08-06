import streamlit as st

st.set_page_config(page_title="System Settings // NEXUS", layout="wide")

st.markdown("""
    <style>
    .stApp { background-color: #0a0e17; color: #00ff9d; font-family: 'Fira Code', monospace; }
    h1, h2 { color: #00ff9d !important; }
    .stExpander { background-color: #1a2332 !important; border: 1px solid #00ff9d33 !important; }
    </style>
""", unsafe_allow_html=True)

st.title("⚙️ SYSTEM CONFIGURATION")

tab1, tab2 = st.tabs(["🔧 NODE SETTINGS", "ℹ️ ABOUT NEXUS"])

with tab1:
    st.subheader("DATABASE CONNECTIVITY")
    st.code("DB_PATH: /database/soc_data.db\nSTATUS: CONNECTED\nDRIVER: SQLITE3", language="bash")
    
    st.subheader("SENSOR SENSITIVITY")
    st.slider("IDS Threshold (Packets/sec)", 10, 500, 50)
    st.toggle("ENABLE AUTO-BLOCKING (IPS MODE)", value=False, help="Requires Admin/Firewall permissions")
    
    if st.button("💾 SAVE CONFIGURATION"):
        st.toast("Settings saved to local config.", icon="💾")

with tab2:
    st.header("NEXUS SOC PLATFORM")
    st.markdown("""
    **Version:** 2.4.1-STABLE  
    **Developed by:** Gurnoor "Rio" Bagga  
    **Role:** BCA Cybersecurity Student @ CU  
    
    ---
    ### TECHNOLOGY STACK
    - **Frontend:** Streamlit, Plotly
    - **Backend:** Python (Multithreaded)
    - **Networking:** Scapy, Socket, Psutil
    - **Database:** SQLite3
    - **Intel:** IP-API Geolocation
    """)

if st.button("⬅️ RETURN TO COMMAND CENTER"):
    st.switch_page("app.py")