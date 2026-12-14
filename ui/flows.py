# =============================================================================
# ui/flows.py - V2: choosing a flow for analysis (Assignment 2, Section 11)
# =============================================================================
# render_flow_picker(): the flow choice above the V2 tabs (shared by 11-13).
# render_flow_details(): the Section 11 tab - who is the client and who is the
# server, addresses and ports, start / end time and the number of packets.
# Long content (packet list, all flows, definitions) is inside expanders so the
# screen stays readable; nothing is hidden for good, it is one click away.
# How flows are built is explained in flow_analysis.py.
# =============================================================================

from datetime import datetime

import pandas as pd
import streamlit as st

from config import TIME_FORMAT
from flow_analysis import CLIENT_TO_SERVER

FLOWS_TABLE_KEY = "flows_table"
SELECTED_FLOW_KEY = "selected_flow_index"

# TCP flags: Scapy writes them as letters ("PA"). We show the full names, in the
# same order as Wireshark, and a plain explanation of what the packet does.
TCP_FLAG_NAMES = {"F": "FIN", "S": "SYN", "R": "RST", "P": "PSH", "A": "ACK", "U": "URG", "E": "ECE", "C": "CWR"}
TCP_FLAG_ORDER = "FSRPAUEC"
TCP_FLAGS_LEGEND = """
| Flag | Full name | What it means in plain words |
|---|---|---|
| **SYN** | Synchronize | "I want to open a connection." The first packet of every TCP connection. |
| **ACK** | Acknowledgement | "I received what you sent." Almost every packet carries it. |
| **PSH** | Push | "This packet carries data - pass it to the application now." Our JSON requests and answers. |
| **FIN** | Finish | "I finished sending, I am closing my side." The polite end of a connection. |
| **RST** | Reset | "No such connection - cancel." Sent when nothing listens on the port (the server was down), or to abort. |
| **URG / ECE / CWR** | Urgent / ECN-Echo / Congestion Window Reduced | Rare: urgent data and congestion signals. |
"""

# Same fix as in ui/transactions.py: hide the floating cell-preview overlay of st.dataframe
HIDE_CELL_OVERLAY_CSS = "<style>div[id^='gdg-overlay-'] { display: none !important; }</style>"


def format_time(epoch_seconds):
    return datetime.fromtimestamp(epoch_seconds).strftime(TIME_FORMAT)[:-3]


def sync_selectbox_with_table():
    """Clicking a row in the flows table selects the same flow in the selectbox."""
    selected_rows = st.session_state[FLOWS_TABLE_KEY].selection.rows
    if selected_rows:
        st.session_state[SELECTED_FLOW_KEY] = selected_rows[0]


def tcp_flag_names(flags):
    """'PA' -> 'PSH, ACK' (Wireshark order). UDP packets have no flags."""
    if not flags:
        return "-"
    return ", ".join(TCP_FLAG_NAMES[letter] for letter in TCP_FLAG_ORDER if letter in flags)


def packet_meaning(packet, protocol, previous_flags=""):
    """
    A short, plain explanation of what the packet does in the conversation.
    previous_flags are the flags of the packet before it in the same flow
    (needed to recognise the 3rd step of the handshake).
    """
    flags = packet.tcp_flags
    if protocol != "TCP":
        return "UDP datagram: carries data, there is no connection and no flags"
    if "R" in flags:
        return "Connection refused or aborted (nobody listens on that port, or the connection was cut)"
    if "S" in flags and "A" not in flags:
        return "Opening request: asks to start a connection (handshake 1/3)"
    if "S" in flags:
        return "Agrees to open the connection (handshake 2/3)"
    if "F" in flags:
        return "Closing: \"I finished sending\""
    if packet.payload_len > 0:
        return "Carries data (a request or an answer)"
    if "S" in previous_flags and "A" in previous_flags:
        return "Confirms the connection is open (handshake 3/3)"
    return "Only confirms receiving (no data inside)"


def build_flows_df(flows):
    """One row per flow, for the overview table."""
    return pd.DataFrame([{
        "Flow": flow.flow_id,
        "Protocol": flow.protocol,
        "Client IP": flow.client_ip,
        "Client Port": flow.client_port,
        "Server IP": flow.server_ip,
        "Server Port": flow.server_port,
        "Packets": flow.packet_count,
        "Start": format_time(flow.start_epoch),
        "End": format_time(flow.end_epoch),
        "Duration (s)": round(flow.duration, 4),
        "Frames": f"#{flow.packets[0].frame} - #{flow.packets[-1].frame}",
    } for flow in flows])


def build_flow_packets_df(flow):
    """One row per packet of the selected flow, with its direction and what it does."""
    return pd.DataFrame([{
        "#": index + 1,                                   # Position inside the flow
        "Frame": packet.frame,                            # Frame number in the whole capture
        "Time (s)": round(packet.epoch - flow.start_epoch, 6),
        "Direction": "Client → Server" if packet.direction == CLIENT_TO_SERVER else "Server → Client",
        "Size (bytes)": packet.size,
        "Payload (bytes)": packet.payload_len,
        "TCP Flags": tcp_flag_names(packet.tcp_flags),
        "What this packet does": packet_meaning(packet, flow.protocol, flow.packets[index - 1].tcp_flags if index else ""),
    } for index, packet in enumerate(flow.packets)])


FLOW_DEFINITION = """
A **flow** is one conversation, identified by its **5-tuple**:
`protocol, IP A, port A, IP B, port B`. Both directions belong to the same flow.
For TCP, a new `SYN` on a 5-tuple whose connection already ended (`FIN`/`RST`) starts a new flow,
like Wireshark's `tcp.stream`.

**Client:** the side that sent the first `SYN`; without a `SYN` in the capture, the side with the
higher (temporary) port; with equal ports, the sender of the first packet.
"""


def render_flow_picker(capture):
    """
    Above the V2 tabs: how many flows there are and which one is analyzed.
    The choice is shared by all three tabs (Sections 11-13).
    Returns the selected flow, or None when the capture has no flows.
    """
    st.header("🌊 2. Flow Analysis (מטלה 2, סעיפים 11–13)")
    flows = capture.flows
    if not flows:
        st.info("ℹ️ No TCP/UDP flows were found in this capture.")
        return None

    # A new file may have fewer flows than the previous selection
    if st.session_state.get(SELECTED_FLOW_KEY, 0) >= len(flows):
        st.session_state[SELECTED_FLOW_KEY] = 0

    note = f" ({capture.non_flow_packets} packets that are not TCP/UDP belong to no flow)" if capture.non_flow_packets else ""
    selected_index = st.selectbox(
        f"Choose a flow to analyze ({len(flows)} flows found{note}):",
        range(len(flows)),
        format_func=lambda index: flows[index].label,
        key=SELECTED_FLOW_KEY,
    )
    return flows[selected_index]


def render_flow_details(capture, flow):
    """Section 11 tab: the selected flow - client, server, times, packets."""
    st.caption("Section 11 - who talks to whom in the selected flow.")

    client_col, server_col = st.columns(2)
    with client_col:
        st.markdown(f"**💻 Client** `{flow.client_ip}:{flow.client_port}`")
        st.caption(f"Identified as the client because it {flow.client_rule}.")
    with server_col:
        st.markdown(f"**🖥️ Server** `{flow.server_ip}:{flow.server_port}`")
        st.caption(f"Protocol: {flow.protocol}")

    packets_col, start_col, end_col, duration_col = st.columns(4)
    with packets_col:
        st.metric("📦 Packets", flow.packet_count)
    with start_col:
        st.metric("🕐 Start Time", format_time(flow.start_epoch))
    with end_col:
        st.metric("🕐 End Time", format_time(flow.end_epoch))
    with duration_col:
        st.metric("⏱️ Duration", f"{flow.duration:.3f} sec")

    with st.expander("📦 Packets of this flow (direction of every packet)"):
        st.dataframe(build_flow_packets_df(flow), width="stretch", hide_index=True)
        if flow.protocol == "TCP":
            st.markdown("**What do the TCP flags mean?**")
            st.markdown(TCP_FLAGS_LEGEND)

    with st.expander(f"📋 All {len(capture.flows)} flows in the capture (click a row to choose it)"):
        st.markdown(HIDE_CELL_OVERLAY_CSS, unsafe_allow_html=True)
        st.dataframe(
            build_flows_df(capture.flows),
            width="stretch",
            hide_index=True,
            key=FLOWS_TABLE_KEY,
            on_select=sync_selectbox_with_table,
            selection_mode="single-row",
        )

    with st.expander("📖 How a flow and the client are defined"):
        st.markdown(FLOW_DEFINITION)
