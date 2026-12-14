# =============================================================================
# pcap_loader.py - Loading the capture file + caching (Section 23)
# =============================================================================
# Streamlit re-runs the whole script on every interaction (selecting a
# transaction, changing a filter, ...). Without caching, the PCAP file would be
# parsed again every time. analyze_capture() is cached by the file's content
# hash, so the heavy work (rdpcap, protocol detection, HTTP matching) runs only
# once per uploaded file.
# =============================================================================

import hashlib
import os
import tempfile
from collections import Counter
from dataclasses import dataclass, field

import pandas as pd
import streamlit as st
from scapy.all import rdpcap

from ai_assistant import describe_packet
from config import AI_MAX_PACKETS_IN_CONTEXT
from flow_analysis import extract_flows
from http_analysis import extract_http_transactions
from packet_analysis import build_packets_dataframe, count_endpoint_ips, count_protocols


@dataclass
class CaptureData:
    """
    Everything the dashboard needs about a capture, as plain (picklable) data.
    Scapy packet objects are not kept here, so Streamlit can cache this safely.
    """
    packets_df: pd.DataFrame                 # One row per packet: frame, timestamp, size, protocol, IPs
    transactions: list                       # HTTP transactions (list of dicts)
    ip_counts: Counter                       # IP address -> number of packets it appears in
    protocol_counts: Counter                 # Protocol -> number of packets
    packet_detail_lines: list = field(default_factory=list)  # Frame-level lines for the AI
    flows: list = field(default_factory=list)                # V2: TCP/UDP flows (flow_analysis.Flow)
    non_flow_packets: int = 0                                # V2: packets that are not TCP/UDP (ARP, ICMP, ...)

    @property
    def packet_count(self):
        return len(self.packets_df)

    @property
    def start_time(self):
        return self.packets_df["timestamp"].iloc[0]

    @property
    def end_time(self):
        return self.packets_df["timestamp"].iloc[-1]

    @property
    def duration_seconds(self):
        return self.packets_df["epoch"].iloc[-1] - self.packets_df["epoch"].iloc[0]


def hash_file_content(file_bytes):
    """Returns a SHA-256 hash of the file content, used as the cache key."""
    return hashlib.sha256(file_bytes).hexdigest()


def read_packets(file_bytes, file_ext):
    """
    Reads the packets with Scapy.
    Scapy needs a file path, so the bytes are written to a temporary file first.
    The original extension (.pcap / .pcapng) is preserved for Scapy compatibility.
    """
    with tempfile.NamedTemporaryFile(delete=False, suffix=file_ext) as temp_file:
        temp_file.write(file_bytes)
        temp_path = temp_file.name
    try:
        return rdpcap(temp_path)
    finally:
        os.unlink(temp_path)


@st.cache_data(show_spinner=False, max_entries=5)
def analyze_capture(file_hash, file_ext, _file_bytes):
    """
    Parses the capture and computes all statistics ONCE per file.

    The cache key is (file_hash, file_ext). _file_bytes starts with an
    underscore, so Streamlit does not hash it again (the hash is already given).
    """
    packets = read_packets(_file_bytes, file_ext)
    if len(packets) == 0:
        return None

    packets_df = build_packets_dataframe(packets)

    packet_detail_lines = [
        describe_packet(packet, row.frame, row.protocol, row.src_ip, row.dst_ip)
        for packet, row in zip(packets[:AI_MAX_PACKETS_IN_CONTEXT], packets_df.itertuples())
    ]

    flows, non_flow_packets = extract_flows(packets)

    return CaptureData(
        packets_df=packets_df,
        transactions=extract_http_transactions(packets),
        ip_counts=count_endpoint_ips(packets_df),
        protocol_counts=count_protocols(packets_df),
        packet_detail_lines=packet_detail_lines,
        flows=flows,
        non_flow_packets=non_flow_packets,
    )


def load_uploaded_capture(uploaded_file):
    """Entry point for the UI: returns the (cached) CaptureData of an uploaded file, or None if it is empty."""
    file_bytes = uploaded_file.getvalue()
    file_ext = os.path.splitext(uploaded_file.name)[1] or ".pcap"
    return analyze_capture(hash_file_content(file_bytes), file_ext, file_bytes)
