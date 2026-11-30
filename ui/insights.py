# =============================================================================
# ui/insights.py - Creativity section (יצירתיות - מעבר לדרישות הבסיס)
# =============================================================================

import pandas as pd
import plotly.express as px
import streamlit as st

from config import (
    DATETIME_FORMAT,
    HTTP_ERROR_STATUS_PREFIXES,
    HTTPS_PORT,
    NO_RESPONSE,
    PROTOCOL_HTTP,
    PROTOCOL_HTTPS,
)
from ui.overview import build_protocols_df


def render_response_times(transactions):
    if not transactions:
        st.info("No HTTP transactions available to chart response times.")
        return

    answered_transactions = [transaction for transaction in transactions if transaction["response_time_ms"] is not None]
    if not answered_transactions:
        return

    response_times_df = pd.DataFrame(answered_transactions)
    response_times_df["Label"] = response_times_df.apply(lambda row: f"#{row['req_frame']} {row['method']} {row['uri']}", axis=1)

    fig_response_times = px.bar(
        response_times_df,
        x="Label",
        y="response_time_ms",
        color="status_code",
        title="⏱️ HTTP Response Time per Transaction (ms) Colored by Status Code",
        labels={"Label": "Transaction (Frame & URI)", "response_time_ms": "Response Time (ms)"}
    )
    st.plotly_chart(fig_response_times, width="stretch")

    # Highlight slowest request & any HTTP errors (4xx / 5xx)
    slowest = max(answered_transactions, key=lambda transaction: transaction["response_time_ms"])
    st.info(
        f"🐢 **Slowest HTTP Request:** `{slowest['method']} http://{slowest['host']}{slowest['uri']}` "
        f"took **{slowest['response_time_ms']} ms** (Request `Frame #{slowest['req_frame']}` -> Response `Frame #{slowest['resp_frame']}`)."
    )

    error_transactions = [
        transaction for transaction in transactions
        if str(transaction["status_code_num"]).startswith(HTTP_ERROR_STATUS_PREFIXES) or transaction["status_code"] == NO_RESPONSE
    ]
    if error_transactions:
        st.warning(f"⚠️ **Detected {len(error_transactions)} HTTP Error / Unanswered Transaction(s):**")
        for error_transaction in error_transactions:
            st.markdown(
                f"- `Frame #{error_transaction['req_frame']}`: `{error_transaction['method']} {error_transaction['host']}{error_transaction['uri']}` "
                f"-> Status: **`{error_transaction['status_code']}`**"
            )
    else:
        st.success("✅ All HTTP transactions completed without 4xx/5xx errors!")


def render_visibility_comparison(capture):
    # Protocol counts were computed once when the file was loaded (cached)
    http_packet_count = capture.protocol_counts.get(PROTOCOL_HTTP, 0)
    https_packet_count = capture.protocol_counts.get(PROTOCOL_HTTPS, 0)

    http_col, https_col = st.columns(2)
    with http_col:
        st.metric("🔓 Unencrypted HTTP Packets", http_packet_count)
        st.markdown("""
        **What is visible in HTTP?**
        - ✅ Source & Destination IP, Ports, Packet Sizes, Timestamps
        - ✅ **Full URL / URI path** (`GET /forms/post`)
        - ✅ **HTTP Headers** (`Host`, `User-Agent`, `Server`, `Cookie`)
        - ✅ **Form parameters & Payload Body** in plain text!
        """)
    with https_col:
        st.metric(f"🔒 Encrypted HTTPS / TLS Packets (Port {HTTPS_PORT})", https_packet_count)
        st.markdown(f"""
        **What is visible vs. hidden in HTTPS (Q19–Q22)?**
        - ✅ **Still Visible:** IP Addresses, TCP Ports ({HTTPS_PORT}), Packet Sizes, Timestamps, TCP Flags, and TLS Handshake metadata (SNI).
        - ❌ **Hidden (Encrypted):** HTTP Method, exact URI path, Headers (`User-Agent`, `Cookies`), Status Code, and Payload Body.
        - 🕵️ **Traffic Analysis Risk (Q22):** Even when encrypted, packet timing, burst frequency, data volume, and destination IPs can reveal user activity patterns (e.g., video streaming vs. web browsing vs. file download).
        """)


def render_report_export(capture, file_name):
    report_md = f"""# Automated PCAP Analysis Report
- **File Name:** `{file_name}`
- **Total Packets:** {capture.packet_count}
- **Start Time:** {capture.start_time.strftime(DATETIME_FORMAT)}
- **End Time:** {capture.end_time.strftime(DATETIME_FORMAT)}
- **Duration:** {capture.duration_seconds:.3f} seconds
- **HTTP Transactions Found:** {len(capture.transactions)}

## Protocol Breakdown
{build_protocols_df(capture).to_markdown(index=False)}
"""
    st.download_button(
        label="📥 Download Summary Report (.md)",
        data=report_md,
        file_name=f"pcap_report_{file_name}.md",
        mime="text/markdown"
    )


def render_insights(capture, file_name):
    """Renders the creativity section (three tabs)."""
    st.header("💡 3. Creativity & Advanced Insights (פרק יצירתיות)")
    st.markdown("""
    To help the user deeply understand the capture beyond basic tables, this module provides:
    1. **HTTP Response Time & Status Code Analyzer** (identifies bottlenecks and HTTP 4xx/5xx errors).
    2. **HTTP vs. HTTPS (TLS) Visibility & Privacy Comparison** (automatically connects to Manual Questions 19–22).
    3. **One-Click Automated Markdown Report Export**.
    """)

    response_time_tab, visibility_tab, report_tab = st.tabs([
        "⏱️ HTTP Response Times & Error Detector",
        "🔒 HTTP vs. HTTPS Visibility Analyzer",
        "📄 Export Automated Summary Report"
    ])

    with response_time_tab:
        render_response_times(capture.transactions)
    with visibility_tab:
        render_visibility_comparison(capture)
    with report_tab:
        render_report_export(capture, file_name)

    st.markdown("---")
