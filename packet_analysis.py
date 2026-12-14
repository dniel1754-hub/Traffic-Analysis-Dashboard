# =============================================================================
# packet_analysis.py - Per-packet helpers and capture-wide statistics
# =============================================================================
# Every function here works on Scapy packets and returns plain Python / pandas
# data, so the results can be cached by Streamlit (see pcap_loader.py).
# =============================================================================

from collections import Counter
from datetime import datetime

import pandas as pd
from scapy.all import IP, IPv6, TCP, DNS, Raw
from scapy.layers.http import HTTPRequest, HTTPResponse

from config import (
    HTTP_METHODS,
    HTTP_RESPONSE_PREFIX,
    HTTPS_PORT,
    NOT_AVAILABLE,
    PROTOCOL_DNS,
    PROTOCOL_HTTP,
    PROTOCOL_HTTPS,
    PROTOCOL_UNKNOWN,
    TECHNICAL_LAYERS,
)

# Byte versions of the HTTP signatures, for checking raw TCP payloads
HTTP_SIGNATURES_BYTES = tuple(method.encode() for method in HTTP_METHODS) + (HTTP_RESPONSE_PREFIX.encode(),)


def get_ip_addresses(packet):
    """
    Safely extracts source and destination IP addresses from a packet.
    Supports both IPv4 and IPv6 (edge case handling).
    """
    if packet.haslayer(IP):
        return packet[IP].src, packet[IP].dst
    elif packet.haslayer(IPv6):
        return packet[IPv6].src, packet[IPv6].dst
    return NOT_AVAILABLE, NOT_AVAILABLE


def get_protocol_name(packet):
    """
    Identifies the highest-level (application/transport) protocol in a packet.
    """
    # 1. Check for HTTP (via Scapy HTTP layers or raw HTTP signatures)
    if packet.haslayer(HTTPRequest) or packet.haslayer(HTTPResponse):
        return PROTOCOL_HTTP
    if packet.haslayer(TCP) and packet.haslayer(Raw):
        raw_bytes = bytes(packet[Raw].load)
        if raw_bytes.startswith(HTTP_SIGNATURES_BYTES):
            return PROTOCOL_HTTP

    # 2. Check for HTTPS / TLS (typically TCP port 443)
    if packet.haslayer(TCP) and HTTPS_PORT in (packet[TCP].sport, packet[TCP].dport):
        return PROTOCOL_HTTPS

    # 3. Check for DNS
    if packet.haslayer(DNS):
        return PROTOCOL_DNS

    # 4. Traverse layers to find the highest informative layer
    layer = packet
    protocol = PROTOCOL_UNKNOWN
    while layer:
        layer_name = layer.__class__.__name__
        if layer_name not in TECHNICAL_LAYERS:
            protocol = layer_name
        layer = layer.payload if layer.payload and not isinstance(layer.payload, bytes) else None
    return protocol


def build_packets_dataframe(packets):
    """
    Builds one row per packet with everything the UI and the AI summary need.

    The protocol of each packet is computed here exactly once; every other
    part of the dashboard reads it from this table instead of calling
    get_protocol_name() again.
    """
    rows = []
    for packet_index, packet in enumerate(packets):
        src_ip, dst_ip = get_ip_addresses(packet)
        rows.append({
            "frame": packet_index + 1,           # Frame numbers start at 1, like in Wireshark
            "epoch": float(packet.time),
            "size": len(packet),
            "protocol": get_protocol_name(packet),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
        })
    packets_df = pd.DataFrame(rows)
    packets_df["timestamp"] = packets_df["epoch"].apply(datetime.fromtimestamp)
    return packets_df


def count_endpoint_ips(packets_df):
    """
    Counts in how many packets each IP address appears (as source OR destination).
    Returns a Counter sorted by most_common().
    """
    with_ip = packets_df[packets_df["src_ip"] != NOT_AVAILABLE]
    # A packet whose source and destination are the SAME address (e.g. loopback
    # 127.0.0.1 -> 127.0.0.1) involves that IP once, not twice - otherwise the
    # "Share of Capture" column could go above 100%.
    different_dst = with_ip[with_ip["dst_ip"] != with_ip["src_ip"]]
    return Counter(with_ip["src_ip"]) + Counter(different_dst["dst_ip"])


def count_protocols(packets_df):
    """Counts packets per protocol. Returns a Counter."""
    return Counter(packets_df["protocol"])
