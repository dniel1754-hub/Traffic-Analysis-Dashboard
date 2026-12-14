# =============================================================================
# PCAP Dashboard - Network Traffic Analysis Dashboard
# =============================================================================
# This tool receives a PCAP or PCAPNG file and displays detailed information:
# 1. General capture info (packet count, times, endpoints, protocols, charts)
# 2. HTTP transaction recovery (requests, responses, headers, payload & stream)
# 3. AI-powered questions about the captured data with concrete evidence
# 4. Creativity features: HTTP Response Time Chart, HTTP vs HTTPS Security
#    Comparison, Error Detection, and Automated Report Generation
# 5. V2 (Assignment 2): general traffic analysis - choosing a flow (5-tuple)
#    and its features
#
# After the overview the user picks a mode: "HTTP analysis" (everything from
# V1, unchanged) or "Flow analysis" (new in V2).
#
# app.py is only the entry point: it puts the UI sections together.
# The logic lives in:
#   config.py           - constants (ports, limits, Gemini models)
#   pcap_loader.py      - reading the file + caching
#   packet_analysis.py  - per-packet helpers and statistics
#   http_analysis.py    - HTTP request/response matching
#   ai_assistant.py     - AI context + Gemini calls
#   flow_analysis.py    - V2: splitting the capture into flows
#   flow_features.py    - V2: flow features (first 30 packets)
#   ui/                 - one module per part of the dashboard
# =============================================================================

import streamlit as st

from pcap_loader import load_uploaded_capture
from ui.ai_panel import render_ai_panel
from ui.features import render_basic_features, render_extra_features
from ui.flows import render_flow_details, render_flow_picker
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

# ── Analysis mode: V1 (HTTP) or V2 (general traffic / flows) ──
MODE_HTTP = "🔄 HTTP analysis (V1)"
MODE_FLOWS = "🌊 Flow analysis (V2 - general traffic)"
mode = st.radio("Choose the analysis mode:", [MODE_HTTP, MODE_FLOWS], horizontal=True)
st.markdown("---")

if mode == MODE_HTTP:
    # Part 2 - Sections 27-29: HTTP transactions
    selected_transaction = render_transactions(capture)

    # Part 3 - Creativity section
    render_insights(capture, uploaded_file.name)

    # Part 4 - Sections 30-34: AI assistant
    render_ai_panel(capture, selected_transaction)
else:
    # Assignment 2: choose a flow (shared), then one tab per section
    selected_flow = render_flow_picker(capture)
    if selected_flow is not None:
        flow_tab, basic_tab, extra_tab = st.tabs(
            ["🌊 Flow (Section 11)", "📐 Basic features (Section 12)", "🧩 Extra features (Section 13)"])
        with flow_tab:
            render_flow_details(capture, selected_flow)
        with basic_tab:
            render_basic_features(capture, selected_flow)
        with extra_tab:
            render_extra_features(capture, selected_flow)
