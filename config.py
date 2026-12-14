# =============================================================================
# config.py - Project-wide constants
# =============================================================================
# All "magic numbers" and fixed lists live here, so every module uses the
# same values and they can be changed in one place.
# =============================================================================

# ── Well-known ports ──
HTTP_PORT = 80
HTTPS_PORT = 443

# ── HTTP signatures (used to detect HTTP in raw TCP payloads) ──
# Each method is followed by a space, exactly as it appears on the request line.
HTTP_METHODS = ("GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ")
HTTP_RESPONSE_PREFIX = "HTTP/1."
HTTP_DEFAULT_VERSION = "HTTP/1.1"
HTTP_HEADER_BODY_SEPARATOR = "\r\n\r\n"
HTTP_LINE_SEPARATOR = "\r\n"
HTTP_ERROR_STATUS_PREFIXES = ("4", "5")  # 4xx client errors, 5xx server errors

# ── Protocol display names ──
PROTOCOL_HTTP = "HTTP"
PROTOCOL_HTTPS = "HTTPS/TLS"
PROTOCOL_DNS = "DNS"
PROTOCOL_UNKNOWN = "Unknown"

# Scapy layers that carry no protocol information of their own and are
# skipped when looking for the "highest" protocol of a packet.
TECHNICAL_LAYERS = ("Raw", "Padding", "Ether", "Dot1Q", "CookedLinux")

# ── Placeholder texts ──
NOT_AVAILABLE = "N/A"
NOT_PRESENT = "Not Present"
NO_RESPONSE = "No Response"

# ── UI limits ──
TOP_ENDPOINTS_UI = 10                 # Rows in the "Top Endpoint IPs" table/chart
STREAM_DISPLAY_MAX_CHARS = 4000       # Max response characters shown in "Follow HTTP Stream"
TRAFFIC_RESAMPLE_INTERVAL = "1s"      # Time bucket for the traffic-over-time chart

# ── AI context limits (keep the prompt within the model's token budget) ──
TOP_ENDPOINTS_AI = 15                 # Top endpoint IPs sent to the AI
AI_MAX_PACKETS_IN_CONTEXT = 500       # Frame-level lines sent to the AI
AI_STREAM_PREVIEW_CHARS = 1500        # Characters of the selected request/response stream

# ── Gemini models ──
# Checked against https://ai.google.dev/gemini-api/docs/models (Nov 2026).
# gemini-2.0-flash was retired on 2026-06-01 and must not be used.
GEMINI_MODELS = ["gemini-3.8-flash", "gemini-3.7-flash", "gemini-2.5-flash"]
DEFAULT_GEMINI_MODEL = GEMINI_MODELS[0]

# ── Time formats ──
TIME_FORMAT = "%H:%M:%S.%f"
DATETIME_FORMAT = "%Y-%m-%d %H:%M:%S.%f"
MILLISECONDS_PER_SECOND = 1000

# ── V2: flow features (Assignment 2, Sections 12-13) ──
FLOW_FEATURE_PACKETS = 30             # Features are computed on the first N packets of a flow
