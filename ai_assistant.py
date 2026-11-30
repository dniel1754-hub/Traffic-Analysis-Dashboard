# =============================================================================
# ai_assistant.py - AI context building and Gemini calls (Sections 30-34)
# =============================================================================
# The AI never receives the binary PCAP file. It receives a structured text
# summary built from the data our Python code already extracted.
# =============================================================================

from datetime import datetime

from scapy.all import TCP, UDP
from scapy.layers.http import HTTPRequest, HTTPResponse

from config import (
    AI_MAX_PACKETS_IN_CONTEXT,
    AI_STREAM_PREVIEW_CHARS,
    DATETIME_FORMAT,
    DEFAULT_GEMINI_MODEL,
    TIME_FORMAT,
    TOP_ENDPOINTS_AI,
)


def describe_packet(packet, frame_number, protocol, src_ip, dst_ip):
    """
    Builds the one-line, frame-level description of a packet that is sent to the AI.
    Called once per packet when the capture is loaded (the result is cached).
    """
    time_text = datetime.fromtimestamp(float(packet.time)).strftime(TIME_FORMAT)
    line = f"Frame #{frame_number} | Time: {time_text} | Proto: {protocol} | {src_ip} -> {dst_ip} | Len: {len(packet)}B"

    if packet.haslayer(TCP):
        line += f" | TCP {packet[TCP].sport}->{packet[TCP].dport} [Flags: {packet[TCP].flags}]"
    elif packet.haslayer(UDP):
        line += f" | UDP {packet[UDP].sport}->{packet[UDP].dport}"

    if packet.haslayer(HTTPRequest):
        http_request = packet[HTTPRequest]
        method = http_request.Method.decode('utf-8', errors='ignore') if http_request.Method else ""
        path = http_request.Path.decode('utf-8', errors='ignore') if http_request.Path else ""
        host = http_request.Host.decode('utf-8', errors='ignore') if http_request.Host else ""
        line += f" | HTTP Request: {method} {host}{path}"
    elif packet.haslayer(HTTPResponse):
        http_response = packet[HTTPResponse]
        status = http_response.Status_Code.decode('utf-8', errors='ignore') if http_response.Status_Code else ""
        line += f" | HTTP Response: Status {status}"

    return line


def build_packet_summary(capture, selected_transaction=None):
    """
    Builds a structured text summary of the extracted PCAP data for the AI model.
    Includes general stats, endpoint counts, HTTP transactions, the currently
    selected stream (Section 31), and frame-level details with timestamps.

    Args:
        capture: CaptureData from pcap_loader.analyze_capture (already cached)
        selected_transaction: The transaction the user selected in Section 29, or None
    """
    summary_lines = ["=== PCAP CAPTURE SUMMARY ===", f"Total packets: {capture.packet_count}"]

    if capture.packet_count > 0:
        summary_lines.append(f"Start time: {capture.start_time.strftime(DATETIME_FORMAT)}")
        summary_lines.append(f"End time: {capture.end_time.strftime(DATETIME_FORMAT)}")
        summary_lines.append(f"Duration: {capture.duration_seconds:.3f} seconds")

    # Protocol distribution
    summary_lines.append("\n=== PROTOCOL DISTRIBUTION ===")
    for protocol, packet_count in capture.protocol_counts.most_common():
        summary_lines.append(f"{protocol}: {packet_count} packets")

    # Top endpoint IP addresses
    summary_lines.append("\n=== TOP ENDPOINT IP ADDRESSES ===")
    for ip_address, packet_count in capture.ip_counts.most_common(TOP_ENDPOINTS_AI):
        summary_lines.append(f"{ip_address}: {packet_count} packets")

    # Detailed HTTP Transactions
    if capture.transactions:
        summary_lines.append("\n=== EXTRACTED HTTP TRANSACTIONS ===")
        for transaction_index, transaction in enumerate(capture.transactions):
            summary_lines.append(
                f"Transaction #{transaction_index + 1}: Method={transaction['method']} | Host={transaction['host']} | URI={transaction['uri']} | "
                f"Version={transaction['http_version']} | Client={transaction['src_ip']}:{transaction['src_port']} -> Server={transaction['dst_ip']}:{transaction['dst_port']} | "
                f"Status={transaction['status_code']} | ResponseTime={transaction['response_time_ms']}ms | "
                f"ReqFrame=#{transaction['req_frame']} | RespFrame=#{transaction['resp_frame']} | "
                f"ServerHeader={transaction['server_header']} | ContentType={transaction['content_type']} | ContentLength={transaction['content_length']} | "
                f"UserAgent={transaction['user_agent']} | RequestBody/Params={transaction['req_body']}"
            )

    # Currently Selected Transaction / Stream (Directly supports Section 31!)
    if selected_transaction:
        summary_lines.append("\n=== CURRENTLY SELECTED HTTP STREAM / TRANSACTION BY USER ===")
        summary_lines.append(
            f"Selected Transaction: {selected_transaction['method']} {selected_transaction['host']}{selected_transaction['uri']} "
            f"(Request Frame #{selected_transaction['req_frame']}, Response Frame #{selected_transaction['resp_frame']})"
        )
        summary_lines.append(f"--- Client Request Stream ---\n{selected_transaction['req_raw'][:AI_STREAM_PREVIEW_CHARS]}")
        summary_lines.append(f"--- Server Response Stream ---\n{selected_transaction['resp_raw'][:AI_STREAM_PREVIEW_CHARS]}")

    # Frame-by-frame packet list (computed once when the capture was loaded)
    summary_lines.append(f"\n=== PACKET DETAILS (First {AI_MAX_PACKETS_IN_CONTEXT} Frames) ===")
    summary_lines.extend(capture.packet_detail_lines)

    return "\n".join(summary_lines)


def ask_ai(question, context, api_key, model_name=DEFAULT_GEMINI_MODEL):
    """
    Sends the user's question and extracted PCAP summary to Gemini AI.
    Forces the model to provide verifiable evidence (Frames, Timestamps, IPs).
    """
    try:
        # google-genai is Google's current SDK (google-generativeai is deprecated)
        from google import genai
        client = genai.Client(api_key=api_key)

        prompt = f"""You are a senior network traffic analysis expert assisting a computer science student.
Below is structured data extracted directly from a PCAP/PCAPNG file.

STRICT RULES:
1. Answer ONLY based on the extracted PCAP data provided below. Never invent or guess data.
2. ALWAYS include a dedicated "📌 Evidence from PCAP:" section in your answer citing exact Frame numbers (e.g., Frame #12), exact Timestamps, IP addresses, Ports, and HTTP headers/fields.
3. If the user asks about "the selected stream" or "selected transaction", refer to the section "=== CURRENTLY SELECTED HTTP STREAM / TRANSACTION BY USER ===".
4. Answer in the exact same language as the user's question (if asked in Hebrew, answer clearly in Hebrew).

=== EXTRACTED PCAP DATA ===
{context}
=== END OF DATA ===

User Question: {question}
"""
        response = client.models.generate_content(model=model_name, contents=prompt)
        return response.text
    except Exception as error:
        return f"❌ Error communicating with Gemini AI: {str(error)}"
