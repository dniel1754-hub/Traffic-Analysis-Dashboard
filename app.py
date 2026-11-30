# =============================================================================
# PCAP Dashboard - Network Traffic Analysis Dashboard
# =============================================================================
# This tool receives a PCAP or PCAPNG file and displays detailed information:
# 1. General capture info (packet count, times, endpoints, protocols, charts)
# 2. HTTP transaction recovery (requests, responses, headers, payload & stream)
# 3. AI-powered questions about the captured data with concrete evidence
# 4. Creativity features: HTTP Response Time Chart, HTTP vs HTTPS Security
#    Comparison, Error Detection, and Automated Report Generation
#
# app.py is only the entry point: it puts the UI sections together.
# The logic lives in:
#   config.py           - constants (ports, limits, Gemini models)
#   pcap_loader.py      - reading the file + caching
#   packet_analysis.py  - per-packet helpers and statistics
#   http_analysis.py    - HTTP request/response matching
#   ai_assistant.py     - AI context + Gemini calls
#   ui/                 - one module per part of the dashboard
# =============================================================================

import streamlit as st

from pcap_loader import load_uploaded_capture
from ui.ai_panel import render_ai_panel
from ui.insights import render_insights
from ui.overview import render_overview
from ui.transactions import render_transactions

# ──────────────────────────────────────────────────────────────────────────────
# Page Configuration
# ──────────────────────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="PCAP Traffic Analysis Dashboard",
    page_icon="🔍",
    layout="wide"
)

st.title("🔍 PCAP / PCAPNG Network Analysis Dashboard")
st.markdown("**Automated network traffic extraction, HTTP transaction reconstruction, and AI-assisted packet analysis**")
st.markdown("---")

# =============================================================================
# Part 1: Loading the Capture (Sections 23-26)
# =============================================================================
st.header("📂 1. Load Capture File (סעיפים 23–26)")
st.markdown("Upload a **PCAP** or **PCAPNG** file to extract packet metrics, endpoints, protocols, and interactive visualizations.")

# ── Section 23: Choose a PCAP or PCAPNG file ──
uploaded_file = st.file_uploader(
    "Choose a PCAP or PCAPNG file",
    type=["pcap", "pcapng"],
    help="Upload your Wireshark capture file (.pcap or .pcapng)"
)

if uploaded_file is None:
    st.info("👆 Please upload a `.pcap` or `.pcapng` file above to start analyzing network traffic.")
    st.stop()

# Parsed only once per file - later interactions read the cached result
with st.spinner("⏳ Reading and parsing packets from capture file..."):
    capture = load_uploaded_capture(uploaded_file)

if capture is None:
    st.error("❌ The uploaded capture file contains 0 packets.")
    st.stop()

st.success(f"✅ File **`{uploaded_file.name}`** loaded successfully! Found **{capture.packet_count:,}** packets.")

# Sections 24-26: general info, endpoints & protocols, visualizations
render_overview(capture)

# Part 2 - Sections 27-29: HTTP transactions
selected_transaction = render_transactions(capture)

# Part 3 - Creativity section
render_insights(capture, uploaded_file.name)

# Part 4 - Sections 30-34: AI assistant
render_ai_panel(capture, selected_transaction)
