# =============================================================================
# http_analysis.py - HTTP transaction reconstruction (Sections 27-29)
# =============================================================================
# Matches every HTTP request to its response over the same TCP 4-tuple stream
# and extracts all the fields needed for the manual Wireshark questions.
# =============================================================================

from scapy.all import TCP, Raw
from scapy.layers.http import HTTPRequest, HTTPResponse

from config import (
    HTTP_DEFAULT_VERSION,
    HTTP_HEADER_BODY_SEPARATOR,
    HTTP_LINE_SEPARATOR,
    HTTP_METHODS,
    HTTP_RESPONSE_PREFIX,
    MILLISECONDS_PER_SECOND,
    NO_RESPONSE,
    NOT_AVAILABLE,
    NOT_PRESENT,
)
from packet_analysis import get_ip_addresses


def decode_field(field_bytes, default=NOT_AVAILABLE):
    """Decodes a Scapy HTTP header field (bytes) to text, or returns the default if it is empty."""
    return field_bytes.decode('utf-8', errors='ignore') if field_bytes else default


def parse_raw_http_headers(raw_text):
    """
    Helper function to extract headers and body from raw HTTP text.
    Useful both as a fallback and for displaying the full HTTP Stream.
    """
    headers = {}
    body = ""
    if HTTP_HEADER_BODY_SEPARATOR in raw_text:
        header_part, body = raw_text.split(HTTP_HEADER_BODY_SEPARATOR, 1)
    else:
        header_part = raw_text

    lines = header_part.split(HTTP_LINE_SEPARATOR)
    first_line = lines[0] if lines else ""
    for line in lines[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()
    return first_line, headers, body


def parse_request(packet, raw_text):
    """Extracts the request fields, from Scapy's HTTPRequest layer when present, otherwise from the raw text."""
    first_line, headers, body = parse_raw_http_headers(raw_text)

    if packet.haslayer(HTTPRequest):
        http_request = packet[HTTPRequest]
        method = decode_field(http_request.Method)
        uri = decode_field(http_request.Path)
        host = decode_field(http_request.Host, headers.get("host", NOT_AVAILABLE))
        version = decode_field(http_request.Http_Version, HTTP_DEFAULT_VERSION)
        user_agent = decode_field(http_request.User_Agent, headers.get("user-agent", NOT_AVAILABLE))
        # Construct readable raw request text for "Follow HTTP Stream"
        request_raw = bytes(http_request).decode('utf-8', errors='replace')
    else:
        request_line_parts = first_line.split(" ")
        method = request_line_parts[0] if len(request_line_parts) > 0 else NOT_AVAILABLE
        uri = request_line_parts[1] if len(request_line_parts) > 1 else NOT_AVAILABLE
        version = request_line_parts[2] if len(request_line_parts) > 2 else HTTP_DEFAULT_VERSION
        host = headers.get("host", NOT_AVAILABLE)
        user_agent = headers.get("user-agent", NOT_AVAILABLE)
        request_raw = raw_text

    return {
        "method": method,
        "uri": uri,
        "host": host,
        "http_version": version,
        "user_agent": user_agent,
        "req_body": body.strip() if body else "None",
        "req_raw": request_raw,
    }


def parse_response(packet, raw_text):
    """Extracts the response fields, from Scapy's HTTPResponse layer when present, otherwise from the raw text."""
    first_line, headers, _body = parse_raw_http_headers(raw_text)

    if packet.haslayer(HTTPResponse):
        http_response = packet[HTTPResponse]
        status_code = decode_field(http_response.Status_Code)
        reason = decode_field(http_response.Reason_Phrase, "")
        server_header = decode_field(http_response.Server, headers.get("server", NOT_PRESENT))
        content_type = decode_field(http_response.Content_Type, headers.get("content-type", NOT_PRESENT))
        content_length = decode_field(http_response.Content_Length, headers.get("content-length", NOT_PRESENT))
        response_raw = bytes(http_response).decode('utf-8', errors='replace')
    else:
        status_line_parts = first_line.split(" ", 2)
        status_code = status_line_parts[1] if len(status_line_parts) > 1 else NOT_AVAILABLE
        reason = status_line_parts[2] if len(status_line_parts) > 2 else ""
        server_header = headers.get("server", NOT_PRESENT)
        content_type = headers.get("content-type", NOT_PRESENT)
        content_length = headers.get("content-length", NOT_PRESENT)
        response_raw = raw_text

    return {
        "status_code": f"{status_code} {reason}".strip(),
        "status_code_num": status_code,
        "server_header": server_header,
        "content_type": content_type,
        "content_length": content_length,
        "resp_raw": response_raw,
    }


# Response fields used for a request that never got an answer in the capture
UNANSWERED_RESPONSE = {
    "status_code": NO_RESPONSE,
    "status_code_num": NOT_AVAILABLE,
    "server_header": NOT_AVAILABLE,
    "content_type": NOT_AVAILABLE,
    "content_length": NOT_AVAILABLE,
    "tcp_segments": 0,
    "response_time_ms": None,
    "resp_frame": None,
    "resp_timestamp": None,
    "resp_raw": "No response recorded in capture.",
}


def build_transaction(request_info, response_info):
    """
    Builds one transaction record from a request and its response.
    Used both for answered requests and (with UNANSWERED_RESPONSE) for requests
    that got no response, so the two records always have the same fields.
    """
    return {
        "method": request_info["method"],
        "uri": request_info["uri"],
        "host": request_info["host"],
        "http_version": request_info["http_version"],
        "user_agent": request_info["user_agent"],
        "req_body": request_info["req_body"],
        "src_ip": request_info["src_ip"],      # Client address
        "dst_ip": request_info["dst_ip"],      # Server address
        "src_port": request_info["src_port"],
        "dst_port": request_info["dst_port"],
        "req_frame": request_info["req_frame"],
        "req_timestamp": request_info["req_time"],
        "req_raw": request_info["req_raw"],
        **response_info,
    }


def count_server_data_segments(packets, request_frame, response_frame, server_ip, server_port, client_ip, client_port):
    """
    Counts how many TCP data segments the server sent to the client between
    the request and the response (inclusive).
    """
    segment_count = 0
    for packet_index in range(request_frame - 1, response_frame):
        packet = packets[packet_index]
        if not packet.haslayer(TCP):
            continue
        packet_src_ip, packet_dst_ip = get_ip_addresses(packet)
        tcp_layer = packet[TCP]
        if (packet_src_ip == server_ip and packet_dst_ip == client_ip
                and tcp_layer.sport == server_port and tcp_layer.dport == client_port
                and len(tcp_layer.payload) > 0):
            segment_count += 1
    return segment_count


def extract_http_transactions(packets):
    """
    Extracts HTTP transactions and matches each request to its corresponding response.
    Also extracts all fields needed to answer the manual assignment questions:
    - Method, URI, Host, HTTP Version, User-Agent, Form/POST parameters
    - Status Code, Reason Phrase, Server Header, Content-Type, Content-Length
    - TCP segment count and Full HTTP Stream text
    """
    transactions = []
    # Dictionary mapping stream_key -> list of pending requests (queue for Keep-Alive connections)
    pending_requests = {}

    for packet_index, packet in enumerate(packets):
        frame_number = packet_index + 1
        if not packet.haslayer(TCP):
            continue  # HTTP always runs over TCP

        src_ip, dst_ip = get_ip_addresses(packet)
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
        packet_time = float(packet.time)

        # Raw payload as text (if exists)
        raw_text = packet[Raw].load.decode('utf-8', errors='replace') if packet.haslayer(Raw) else ""

        is_http_request = packet.haslayer(HTTPRequest) or raw_text.startswith(HTTP_METHODS)
        is_http_response = packet.haslayer(HTTPResponse) or raw_text.startswith(HTTP_RESPONSE_PREFIX)

        if is_http_request:
            # ──── HTTP Request: Client -> Server ────
            request_info = parse_request(packet, raw_text)
            request_info.update({
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "req_time": packet_time,
                "req_frame": frame_number,
            })
            stream_key = (src_ip, src_port, dst_ip, dst_port)
            pending_requests.setdefault(stream_key, []).append(request_info)

        elif is_http_response:
            # ──── HTTP Response: Server -> Client ────
            # Reversed stream key, so it matches the key of the request
            stream_key = (dst_ip, dst_port, src_ip, src_port)
            if not pending_requests.get(stream_key):
                continue  # A response without a known request

            request_info = pending_requests[stream_key].pop(0)
            response_info = parse_response(packet, raw_text)
            response_time_ms = (packet_time - request_info["req_time"]) * MILLISECONDS_PER_SECOND
            segment_count = count_server_data_segments(
                packets, request_info["req_frame"], frame_number,
                server_ip=src_ip, server_port=src_port, client_ip=dst_ip, client_port=dst_port,
            )
            response_info.update({
                "tcp_segments": max(1, segment_count),
                "response_time_ms": round(response_time_ms, 2),
                "resp_frame": frame_number,
                "resp_timestamp": packet_time,
            })
            transactions.append(build_transaction(request_info, response_info))

    # Add unanswered requests (edge case: no response received before capture ended)
    for request_list in pending_requests.values():
        for request_info in request_list:
            transactions.append(build_transaction(request_info, UNANSWERED_RESPONSE))

    # Sort transactions chronologically by Request Frame
    transactions.sort(key=lambda transaction: transaction["req_frame"])
    return transactions
