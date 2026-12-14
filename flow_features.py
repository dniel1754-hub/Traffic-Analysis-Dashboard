# =============================================================================
# flow_features.py - Flow features (Assignment 2, Sections 12 and 13)
# =============================================================================
# Every feature is computed on the FIRST 30 packets of the flow
# (config.FLOW_FEATURE_PACKETS), so flows of different lengths are compared
# on the same window.
#
# Flows with fewer than 30 packets (our proxy <-> server flows have 11, a
# refused connection has 2): we use ALL the packets the flow has and do NOT
# pad with zeros. A padded "packet" of size 0 would look like a real packet
# and change the counts and averages. The number of packets that was really
# used is stored with the features ("packets_used") and shown in the dashboard.
#
# Definitions:
#   size       - the whole frame length in bytes, the same number as the
#                "Length" column in Wireshark (headers + payload).
#   direction  - +1 client -> server, -1 server -> client.
#   IAT        - Inter-Arrival Time: seconds since the PREVIOUS packet of the
#                same flow (either direction). The first packet has no previous
#                packet, so its IAT is 0.
#   duration   - time from the first to the last of the packets used.
# =============================================================================

import json

from config import FLOW_FEATURE_PACKETS
from flow_analysis import CLIENT_TO_SERVER, SERVER_TO_CLIENT


def first_packets(flow, limit=FLOW_FEATURE_PACKETS):
    """The packets the features are computed on (at most `limit`)."""
    return flow.packets[:limit]


def basic_features(flow, limit=FLOW_FEATURE_PACKETS):
    """Returns the Section 12 features of a flow as a dict."""
    packets = first_packets(flow, limit)

    sizes = [packet.size for packet in packets]
    directions = [packet.direction for packet in packets]
    iats = [0.0] + [later.epoch - earlier.epoch for earlier, later in zip(packets, packets[1:])]

    def count(direction):
        return sum(1 for packet in packets if packet.direction == direction)

    def total_bytes(direction):
        return sum(packet.size for packet in packets if packet.direction == direction)

    return {
        "packets_used": len(packets),
        "packets_in_flow": flow.packet_count,
        "sizes": sizes,
        "directions": directions,
        "iats": iats,
        "packets_client_to_server": count(CLIENT_TO_SERVER),
        "packets_server_to_client": count(SERVER_TO_CLIENT),
        "bytes_client_to_server": total_bytes(CLIENT_TO_SERVER),
        "bytes_server_to_client": total_bytes(SERVER_TO_CLIENT),
        "duration": packets[-1].epoch - packets[0].epoch,
    }


# =============================================================================
# Extra features (Assignment 2, Section 13)
# =============================================================================
# Six features, each answering a different question about the flow, computed
# on the SAME window as Section 12 (the first 30 packets). We kept only
# features that really separate the flow types in our captures (a working
# conversation / a refused connection / a connection cut by a server crash /
# a flow through the proxy) and do not repeat Section 12.
#
# EXTRA_FEATURE_INFO: for every feature, what it describes and why it helps to
# classify a flow; the dashboard shows that text next to the value.
#
# The two application-layer features read the payload. They work because our
# protocol is plain-text JSON, one message per line (EX2 protocol.md); in an
# encrypted flow (TLS) the payload is unreadable and they are None.
# =============================================================================

MS = 1000   # seconds -> milliseconds

EXTRA_FEATURE_INFO = {
    "connection_state": (
        "How the TCP connection ended: completed (FIN from both sides), refused (RST, no data), "
        "reset (RST after data) or open.",
        "In one word it separates a working conversation from a failed connection attempt "
        "and from a connection that was cut (e.g. the server crashed)."),
    "data_packet_ratio": (
        "Share of packets that carry data (payload > 0); the rest are only control packets (SYN / ACK / FIN / RST).",
        "Near 0 = only control traffic (a refused connection, a scan); higher = a real exchange of data."),
    "byte_ratio_server_to_client": (
        "Bytes server -> client divided by bytes client -> server.",
        "About 1 = balanced request / response (like our calc); much more than 1 = download; below 1 = upload."),
    "iat_max_ms": (
        "The longest pause between two packets of the flow (ms).",
        "A pause of seconds means a person (or a timer) between messages - interactive use; "
        "a file transfer or a stream has no such pauses."),
    "app_requests": (
        "Number of complete JSON requests from the client (lines ending with \\n).",
        "Counts real requests, not packets: one persistent TCP connection can carry many requests."),
    "proxy_cache": (
        "meta.proxy_cache of the responses: how many hit / miss / bypass.",
        "Present only when a proxy answered: it separates client <-> proxy flows from direct "
        "client <-> server flows, and shows how often the cache saved a trip to the server."),
}


def _read_json_lines(packets):
    """The complete JSON messages carried by these packets, in order (one per \\n)."""
    stream = b"".join(packet.payload for packet in packets)
    messages = []
    for line in stream.split(b"\n")[:-1]:      # the last part has no \n yet: incomplete
        try:
            message = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        if isinstance(message, dict):
            messages.append(message)
    return messages


def _connection_state(packets):
    flags = [packet.tcp_flags for packet in packets]
    has_data = any(packet.payload_len > 0 for packet in packets)
    if any("R" in f for f in flags):
        return "reset" if has_data else "refused"
    if sum("F" in f for f in flags) >= 2:
        return "completed"
    return "open"


def extra_features(flow, limit=FLOW_FEATURE_PACKETS):
    """Returns the Section 13 features of a flow as a dict (keys = EXTRA_FEATURE_INFO)."""
    packets = first_packets(flow, limit)
    basic = basic_features(flow, limit)
    client = [p for p in packets if p.direction == CLIENT_TO_SERVER]
    server = [p for p in packets if p.direction == SERVER_TO_CLIENT]

    iats_ms = [iat * MS for iat in basic["iats"][1:]]   # the first packet has no IAT
    bytes_c2s = basic["bytes_client_to_server"]

    requests = _read_json_lines(client)
    responses = _read_json_lines(server)
    # Readable = we found JSON messages, or there is no payload at all (then the counts are
    # simply 0). Payload that is not our JSON (e.g. encrypted) -> None = not available.
    readable = bool(requests or responses) or not any(p.payload_len > 0 for p in packets)
    proxy_cache = {}
    for response in responses:
        meta = response.get("meta")
        if isinstance(meta, dict) and "proxy_cache" in meta:
            proxy_cache[str(meta["proxy_cache"])] = proxy_cache.get(str(meta["proxy_cache"]), 0) + 1

    return {
        "connection_state": _connection_state(packets) if flow.protocol == "TCP" else None,
        "data_packet_ratio": round(sum(p.payload_len > 0 for p in packets) / len(packets), 3),
        "byte_ratio_server_to_client": round(basic["bytes_server_to_client"] / bytes_c2s, 3) if bytes_c2s else None,
        "iat_max_ms": round(max(iats_ms), 3) if iats_ms else None,
        "app_requests": len(requests) if readable else None,
        "proxy_cache": proxy_cache if readable else None,
    }
