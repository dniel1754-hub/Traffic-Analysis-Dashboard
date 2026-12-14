# =============================================================================
# ui/features.py - V2: flow features (Assignment 2, Sections 12 and 13)
# =============================================================================
# The Section 12 and Section 13 tabs of V2. Each tab shows the main numbers
# and one chart / table first; the long tables and the explanations are in
# expanders (one click away), so the screen is not crowded.
# Definitions of every feature: flow_features.py.
# =============================================================================

import json

import pandas as pd
import plotly.express as px
import streamlit as st

from config import FLOW_FEATURE_PACKETS, MILLISECONDS_PER_SECOND
from flow_analysis import CLIENT_TO_SERVER
from flow_features import EXTRA_FEATURE_INFO, basic_features, extra_features, first_packets

# Section 13: the six extra features, in the order they are shown
EXTRA_FEATURE_ORDER = ["connection_state", "data_packet_ratio", "byte_ratio_server_to_client",
                       "iat_max_ms", "app_requests", "proxy_cache"]

DIRECTION_LABELS = {CLIENT_TO_SERVER: "Client → Server (+1)", -CLIENT_TO_SERVER: "Server → Client (-1)"}
DIRECTION_COLORS = {DIRECTION_LABELS[CLIENT_TO_SERVER]: "#1f77b4", DIRECTION_LABELS[-CLIENT_TO_SERVER]: "#ff7f0e"}


def build_feature_packets_df(flow, features):
    """One row per packet used: the per-packet features (size, direction, IAT)."""
    return pd.DataFrame([{
        "#": index + 1,
        "Frame": packet.frame,
        "Direction": direction,
        "Direction (text)": DIRECTION_LABELS[direction],
        "Size (bytes)": size,
        "IAT (ms)": round(iat * MILLISECONDS_PER_SECOND, 3),
    } for index, (packet, size, direction, iat) in enumerate(
        zip(first_packets(flow), features["sizes"], features["directions"], features["iats"]))])


def build_all_flows_features_df(flows):
    """The scalar features of every flow, one row per flow."""
    rows = []
    for flow in flows:
        features = basic_features(flow)
        rows.append({
            "Flow": flow.flow_id,
            "Client → Server": f"{flow.client_ip}:{flow.client_port} → {flow.server_ip}:{flow.server_port}",
            "Packets used": features["packets_used"],
            "Packets C→S": features["packets_client_to_server"],
            "Packets S→C": features["packets_server_to_client"],
            "Bytes C→S": features["bytes_client_to_server"],
            "Bytes S→C": features["bytes_server_to_client"],
            "Duration (s)": round(features["duration"], 4),
        })
    return pd.DataFrame(rows)


def render_feature_charts(packets_df):
    size_col, iat_col = st.columns(2)
    with size_col:
        # Size drawn up for client -> server and down for server -> client, so the
        # request / answer rhythm of the conversation is visible at a glance
        chart_df = packets_df.assign(**{"Signed size": packets_df["Size (bytes)"] * packets_df["Direction"]})
        figure = px.bar(chart_df, x="#", y="Signed size", color="Direction (text)", color_discrete_map=DIRECTION_COLORS, category_orders={"Direction (text)": list(DIRECTION_COLORS)},
                        hover_data=["Frame", "Size (bytes)"], title="📦 Packet size × direction (up = client, down = server)")
        figure.update_layout(legend_title_text="", xaxis_title="Packet # in the flow", yaxis_title="Bytes")
        st.plotly_chart(figure, width="stretch")
    with iat_col:
        # IATs range from microseconds (an ACK right after data) to seconds (the
        # user thinking between requests), so a log scale shows both
        iat_df = packets_df[packets_df["IAT (ms)"] > 0]
        figure = px.bar(iat_df, x="#", y="IAT (ms)", color="Direction (text)", color_discrete_map=DIRECTION_COLORS, category_orders={"Direction (text)": list(DIRECTION_COLORS)},
                        log_y=True, hover_data=["Frame"], title="⏱️ IAT - time since the previous packet (log scale)")
        figure.update_layout(legend_title_text="", xaxis_title="Packet # in the flow", yaxis_title="ms (log)")
        st.plotly_chart(figure, width="stretch")


def render_basic_features(capture, flow):
    """Section 12 tab: the basic features of the selected flow."""
    features = basic_features(flow)
    used = features["packets_used"]
    st.caption(f"Section 12 - computed on the first {FLOW_FEATURE_PACKETS} packets of the flow"
               f" (this flow: {used} of {features['packets_in_flow']} packets).")

    used_col, duration_col, c2s_col, s2c_col = st.columns(4)
    with used_col:
        st.metric("📦 Packets used", f"{used} / {FLOW_FEATURE_PACKETS}")
    with duration_col:
        st.metric("⏱️ Duration", f"{features['duration']:.3f} sec")
    with c2s_col:
        st.metric("⬆️ Client → Server", f"{features['packets_client_to_server']} pkts")
        st.caption(f"{features['bytes_client_to_server']:,} bytes")
    with s2c_col:
        st.metric("⬇️ Server → Client", f"{features['packets_server_to_client']} pkts")
        st.caption(f"{features['bytes_server_to_client']:,} bytes")

    packets_df = build_feature_packets_df(flow, features)
    render_feature_charts(packets_df)

    with st.expander("📋 Per-packet features (size, direction, IAT)"):
        st.dataframe(packets_df.drop(columns=["Direction (text)"]), width="stretch", hide_index=True)

    with st.expander("🧾 The feature vector of this flow (JSON)"):
        readable = {**features, "iats": [round(iat, 6) for iat in features["iats"]], "duration": round(features["duration"], 6)}
        st.code(json.dumps(readable), language="json")

    with st.expander("📊 The same features for all flows in the capture"):
        st.dataframe(build_all_flows_features_df(capture.flows), width="stretch", hide_index=True)

    with st.expander("📖 Definitions, and flows with fewer than 30 packets"):
        st.markdown(f"""
- **Size** = the whole frame in bytes (Wireshark's *Length*).
- **Direction** = `+1` client → server, `-1` server → client.
- **IAT** = time since the previous packet of the flow (the first packet has none, so 0).
- **Fewer than {FLOW_FEATURE_PACKETS} packets:** all the packets of the flow are used and **nothing is padded** -
  a made-up packet of size 0 would change the counts and the averages. The number really used is shown
  as *Packets used*.
""")


# =============================================================================
# Section 13 - extra features
# =============================================================================
def format_feature_value(value):
    """None -> not available, {} -> none, {"calc": 3} -> "calc: 3"."""
    if value is None:
        return "— (not available)"
    if isinstance(value, dict):
        return ", ".join(f"{key}: {count}" for key, count in value.items()) or "none"
    return str(value)


def extra_features_markdown(features):
    """The six extra features as one Markdown table (long text wraps, unlike st.dataframe)."""
    lines = ["| Feature | Value | What it describes | Why it helps to classify the flow |",
             "|---|---|---|---|"]
    for name in EXTRA_FEATURE_ORDER:
        description, why = EXTRA_FEATURE_INFO[name]
        lines.append(f"| `{name}` | **{format_feature_value(features[name])}** | {description} | {why} |")
    return "\n".join(lines)


def build_all_flows_extra_df(flows):
    rows = []
    for flow in flows:
        features = extra_features(flow)
        row = {"Flow": flow.flow_id,
               "Client → Server": f"{flow.client_ip}:{flow.client_port} → {flow.server_ip}:{flow.server_port}"}
        row.update({name: format_feature_value(features[name]) for name in EXTRA_FEATURE_ORDER})
        rows.append(row)
    return pd.DataFrame(rows)


def render_extra_features(capture, flow):
    """Section 13 tab: the six extra features we chose, for the selected flow."""
    features = extra_features(flow)
    st.caption(f"Section 13 - six features we chose, on the same first {FLOW_FEATURE_PACKETS} packets. "
               "The last two read the JSON of our protocol (plain text); in an encrypted flow they are not available.")
    st.markdown(extra_features_markdown(features))

    with st.expander("📊 The same six features for all flows in the capture"):
        st.dataframe(build_all_flows_extra_df(capture.flows), width="stretch", hide_index=True)
