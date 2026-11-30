# =============================================================================
# ui/overview.py - Capture overview (Sections 24-26)
# =============================================================================

import pandas as pd
import plotly.express as px
import streamlit as st

from config import DATETIME_FORMAT, TOP_ENDPOINTS_UI, TRAFFIC_RESAMPLE_INTERVAL


def build_protocols_df(capture):
    """Protocol table (Protocol, Packet Count, Percentage). Also used by the report in ui/insights.py."""
    protocols_df = pd.DataFrame(capture.protocol_counts.most_common(), columns=["Protocol", "Packet Count"])
    protocols_df["Percentage"] = (protocols_df["Packet Count"] / capture.packet_count * 100).round(1).astype(str) + "%"
    return protocols_df


def render_general_info(capture):
    # ══════════════════════════════════════════════════════════════════════
    # Section 24: Packet count, start time, end time, and capture duration
    # ══════════════════════════════════════════════════════════════════════
    st.subheader("📊 General Capture Information (סעיף 24)")

    packets_metric_col, start_metric_col, end_metric_col, duration_metric_col = st.columns(4)
    with packets_metric_col:
        st.metric("📦 Total Packets", f"{capture.packet_count:,}")
    with start_metric_col:
        st.metric("🕐 Start Time", capture.start_time.strftime("%H:%M:%S.%f")[:-3])
    with end_metric_col:
        st.metric("🕐 End Time", capture.end_time.strftime("%H:%M:%S.%f")[:-3])
    with duration_metric_col:
        st.metric("⏱️ Capture Duration", f"{capture.duration_seconds:.3f} sec")

    st.caption(
        f"📅 **Full Start Timestamp:** `{capture.start_time.strftime(DATETIME_FORMAT)}` (Frame #1) | "
        f"**Full End Timestamp:** `{capture.end_time.strftime(DATETIME_FORMAT)}` (Frame #{capture.packet_count})"
    )
    st.markdown("---")


def render_endpoints_and_protocols(capture):
    # ══════════════════════════════════════════════════════════════════════
    # Section 25: Main endpoint addresses AND main protocols found
    # ══════════════════════════════════════════════════════════════════════
    st.subheader("🌐 Main Endpoint Addresses & Protocols (סעיף 25)")

    if capture.ip_counts:
        top_ips = capture.ip_counts.most_common(TOP_ENDPOINTS_UI)
        st.markdown("**🖥️ Top Endpoint IP Addresses (Source / Destination involvement):**")
        ip_table_col, ip_chart_col = st.columns(2)

        ip_df = pd.DataFrame(top_ips, columns=["IP Address", "Packets Involved"])
        with ip_table_col:
            ip_table_df = ip_df.copy()
            ip_table_df["Share of Capture"] = (ip_df["Packets Involved"] / capture.packet_count * 100).round(1).astype(str) + "%"
            # st.table is static (no cell overlay), so it does not have the
            # st.dataframe double-click bug where a cell "floats" while scrolling
            st.table(ip_table_df.set_index("IP Address"))

        with ip_chart_col:
            fig_ip = px.bar(
                ip_df,
                x="Packets Involved",
                y="IP Address",
                orientation="h",
                title=f"Top {TOP_ENDPOINTS_UI} Endpoint IP Addresses",
                color="Packets Involved",
                color_continuous_scale="Blues"
            )
            fig_ip.update_layout(yaxis=dict(autorange="reversed"))
            st.plotly_chart(fig_ip, width="stretch")

    # ── Main Protocols ──
    st.markdown("**📡 Main Protocols Found:**")
    protocols_df = build_protocols_df(capture)

    protocol_table_col, protocol_chart_col = st.columns(2)
    with protocol_table_col:
        st.table(protocols_df.set_index("Protocol"))
    with protocol_chart_col:
        fig_pie = px.pie(
            protocols_df,
            names="Protocol",
            values="Packet Count",
            title="Protocol Distribution",
            hole=0.35
        )
        st.plotly_chart(fig_pie, width="stretch")

    st.markdown("---")


def render_traffic_visualizations(capture):
    # ══════════════════════════════════════════════════════════════════════
    # Section 26: Visual Display - Traffic Volume Over Time & Filtering
    # ══════════════════════════════════════════════════════════════════════
    st.subheader("📈 Traffic Visualizations & Interactive Filter (סעיף 26)")

    # The protocol of each packet was computed once, in pcap_loader (cached)
    traffic_df = capture.packets_df

    all_protocols = sorted(traffic_df["protocol"].unique())
    selected_protocols = st.multiselect(
        "🔍 Filter visualizations by Protocol (leave empty to display all):",
        options=all_protocols,
        default=[]
    )

    filtered_df = traffic_df[traffic_df["protocol"].isin(selected_protocols)] if selected_protocols else traffic_df

    if len(filtered_df) > 0:
        time_series = filtered_df.set_index("timestamp").resample(TRAFFIC_RESAMPLE_INTERVAL)["size"].sum().reset_index()
        time_series.columns = ["Time", "Volume (Bytes)"]

        volume_chart_col, protocol_bar_col = st.columns(2)
        with volume_chart_col:
            fig_traffic = px.line(
                time_series,
                x="Time",
                y="Volume (Bytes)",
                markers=True,
                title="📊 Traffic Volume Over Time (Bytes / Second)"
            )
            fig_traffic.update_layout(hovermode="x unified")
            st.plotly_chart(fig_traffic, width="stretch")

        with protocol_bar_col:
            protocol_bar_df = filtered_df["protocol"].value_counts().reset_index()
            protocol_bar_df.columns = ["Protocol", "Packet Count"]
            fig_bar = px.bar(
                protocol_bar_df,
                x="Protocol",
                y="Packet Count",
                title="📊 Packet Count by Protocol",
                color="Protocol"
            )
            st.plotly_chart(fig_bar, width="stretch")
    else:
        st.warning("No packets match the selected filter.")

    st.markdown("---")


def render_overview(capture):
    """Renders Sections 24-26."""
    render_general_info(capture)
    render_endpoints_and_protocols(capture)
    render_traffic_visualizations(capture)
