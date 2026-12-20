# 🔍 PCAP / PCAPNG Network Traffic Analysis Dashboard (V2)

An interactive network traffic analysis dashboard built with **Python**, **Streamlit**, **Scapy**, **Plotly**, and **Google Gemini AI**.  
Developed for **Assignment 1 (Part C - Sections 23–34 & Creativity)** to automatically parse `.pcap` and `.pcapng` capture files, reconstruct manual Wireshark HTTP investigations, and answer free-form questions backed by concrete packet-level evidence.

**V2 (Assignment 2, Part C - Sections 11–13)** extends the same dashboard from HTTP to **any TCP/UDP traffic**: it splits a capture into flows, identifies the client and the server of each flow, and computes flow features for traffic classification. Everything from V1 is kept unchanged - a mode switch chooses between the two (see [V2](#5--v2-flow-analysis-assignment-2-sections-1113)).

---

## 🚀 Quick Start & Installation Guide

### 1. Prerequisites
- **Python 3.12** installed on your system (tested with 3.12). Check with `python --version`.
  Python 3.10 will **not** work: the pinned packages in `requirements.txt` (Streamlit 1.67, pandas 3.1,
  google-genai) need Python 3.11 or newer, and the NumPy version they install needs 3.12.
- **Npcap** (on Windows) or **libpcap** (on Linux/macOS) — automatically included if Wireshark is installed.

### 2. Installation
1. Extract the submitted `.zip` archive to a local folder and open a terminal in that directory.
2. (Recommended) Create and activate a virtual environment:
   - **Windows:**
     ```bash
     python -m venv .venv
     .venv\Scripts\activate
     ```
     If PowerShell refuses to run the activation script, skip activation and use
     `.venv\Scripts\python -m pip install -r requirements.txt` and
     `.venv\Scripts\python -m streamlit run app.py` instead.
   - **Linux / macOS / WSL:**
     ```bash
     python3 -m venv .venv
     source .venv/bin/activate
     ```
3. Install the required dependencies:
   ```bash
   pip install -r requirements.txt
   ```

### 3. Running the Dashboard
Launch the Streamlit application:
```bash
streamlit run app.py
```
The dashboard will automatically open in your default browser at `http://localhost:8501`.

---

## 📖 Dashboard Modules & Assignment Mapping

### 1. 📂 Load Capture File & Traffic Overview (Sections 23–26)
- **File Upload (Sec. 23):** Supports both `.pcap` and `.pcapng` files.
- **Capture Metrics (Sec. 24):** Displays total packet count, exact start time (`Frame #1`), end time, and total capture duration in seconds.
- **Main Endpoints & Protocols (Sec. 25):** Extracts and visualizes the Top 10 Endpoint IP Addresses (source/destination involvement) and full protocol distribution (`HTTP`, `HTTPS/TLS`, `DNS`, `TCP`, `UDP`, etc.) via interactive tables, bar charts, and donut charts.
- **Interactive Visualizations & Filtering (Sec. 26):** Plots traffic volume over time (`Bytes/Second`) and packet counts per protocol, with an interactive multi-protocol filter.

### 2. 🔄 HTTP Transaction Reconstruction (Sections 27–29)
- **Automated Request/Response Pairing (Sec. 27):** Matches HTTP requests and responses over the same TCP 4-tuple stream (`Client_IP:Client_Port <-> Server_IP:Server_Port`), including support for Keep-Alive queues and raw payload parsing.
- **Full Transactions Table (Sec. 28):** Displays `Method`, `Host`, `URI`, `Source IP`, `Src Port`, `Dest IP`, `Dst Port`, `Status Code`, `Response Time (ms)`, `Request Frame #`, and `Response Frame #`.
- **Deep Transaction & Stream Inspector (Sec. 29):** Select any transaction (click its row in the table, or use the dropdown) to view all fields required in the manual Wireshark section:
  - **Request:** Frame #, Timestamp, Method, HTTP Version, Host, URI, Client IP:Port, User-Agent, and sent POST/Form parameters (Body).
  - **Response:** Frame #, Timestamp, Delta Response Time (ms), Status Code, Server IP, Server header, Content-Type, Content-Length, and TCP segment count.
  - **Follow HTTP Stream:** Expandable viewer showing the complete raw HTTP Request and Response payloads side-by-side.

### 3. 💡 Creativity & Advanced Insights Module
- **HTTP Response Time & Error Detector:** Visualizes latency across all HTTP transactions, automatically highlights the slowest request, and flags HTTP `4xx`/`5xx` errors or unanswered requests.
- **HTTP vs. HTTPS (TLS) Visibility Analyzer:** Side-by-side comparison of unencrypted HTTP vs. encrypted HTTPS/TLS (Port 443) packets in the capture, explaining what remains visible (IPs, ports, sizes, timestamps, SNI) vs. encrypted, and why encrypted traffic is still vulnerable to traffic analysis (Questions 19–22).
- **One-Click Automated Markdown Report:** Generates and downloads a structured `.md` summary report of the capture.

### 4. 🤖 AI-Powered Traffic Assistant with Evidence (Sections 30–34)
- **Structured Context Extraction:** Instead of sending the raw binary PCAP to the LLM, the system extracts structured packet summaries, endpoint statistics, HTTP transactions, and the currently selected HTTP stream as grounded context.
- **Free-Form Q&A (Sec. 30–31):** Ask questions in Hebrew or English , for asking question you need to enter your API key (includes quick-select templates for slowest request, status codes, requests per host, and inspecting the selected stream).

- **Verifiable Evidence (Sec. 32):** The prompt enforces strict grounding — every answer cites exact `Frame #` numbers, `Timestamps`, IP addresses, and ports, accompanied by an expandable transparency viewer showing the exact extracted data sent to the model.
- **Security Note:** Your Gemini API Key is entered securely via a password input field in the UI and is never hardcoded or stored in the repository.

### 5. 🌊 V2: Flow Analysis (Assignment 2, Sections 11–13)
After the overview (Sections 23–26, shared by both versions) the user picks the mode:
**🔄 HTTP analysis (V1)** - everything above, unchanged - or **🌊 Flow analysis (V2)**.
In V2 one flow is chosen at the top, and three tabs show it (one per section). The main numbers are
shown first; long tables and explanations are in expanders, one click away.

**What is a flow.** One conversation, identified by its **5-tuple**
`(protocol, IP A, port A, IP B, port B)`. Both directions belong to the same flow (the key is
bidirectional). For TCP, a new `SYN` on a 5-tuple whose connection already ended (`FIN`/`RST`) starts a
**new** flow, like Wireshark's `tcp.stream` - e.g. five refused connection attempts from the same port are
five flows. Packets that are not TCP/UDP (ARP, ...) belong to no flow; their number is shown.

**Who is the client** (checked in this order; the rule used is shown on screen):
1. TCP: the side that sent the first `SYN` (without `ACK`).
2. No `SYN` in the capture (it started mid-connection): the side with the higher port - clients use
   temporary (ephemeral) ports, servers use fixed ones.
3. Equal ports: the sender of the first packet.

| Tab | Section | What it shows |
|---|---|---|
| 🌊 Flow | 11 | Client and server (IP, port, which rule), number of packets, start / end time, duration. Expanders: every packet with its direction and TCP flags (full names + what the packet does), all flows of the capture (click a row to choose), the definitions above. |
| 📐 Basic features | 12 | On the **first 30 packets**: size of every packet, direction, IAT, packets and bytes per direction, duration. Charts: size × direction, IAT (log scale). Expanders: per-packet table, the feature vector as JSON, the same features for all flows. |
| 🧩 Extra features | 13 | Six features we chose, each with what it describes and why it helps to classify the flow (below). |

**Section 12 - definitions and choices**
- **Size** = the whole frame in bytes (Wireshark's *Length*: headers + payload).
- **Direction** = `+1` client → server, `-1` server → client. A number (not text) so it can be used directly
  in calculations and by a classifier (e.g. size × direction = the signed-size chart). The packet list of
  Section 11 shows the same direction as text (`Client → Server`).
- **IAT** = seconds since the previous packet of the same flow (either direction); the first packet has no
  previous packet, so its IAT is 0.
- **Flows with fewer than 30 packets:** all their packets are used and **nothing is padded** - a made-up packet
  of size 0 would change the counts and the averages. The number of packets really used is kept with the
  features (`packets_used`) and shown on screen.

**Section 13 - the six extra features** (same first-30-packets window)

| Feature | What it describes | Why it helps to classify the flow |
|---|---|---|
| `connection_state` | How the TCP connection ended: completed / refused / reset / open | Separates a working conversation from a failed connection attempt and from a connection that was cut |
| `data_packet_ratio` | Share of packets that carry data (payload > 0) | Near 0 = only control traffic (refused connection, scan); higher = a real exchange of data |
| `byte_ratio_server_to_client` | Bytes server → client ÷ bytes client → server | ≈ 1 request / response, ≫ 1 download, < 1 upload |
| `iat_max_ms` | The longest pause inside the flow | Seconds-long pauses = a person between messages (interactive); transfers have none |
| `app_requests` | Complete JSON requests from the client (application layer) | Counts requests, not packets: one persistent connection can carry many |
| `proxy_cache` | `meta.proxy_cache` of the answers: hit / miss / bypass (application layer) | Separates client ↔ proxy flows from direct client ↔ server flows; shows how often the cache saved a trip |

The two application-layer features read the payload; they work because the EX2 protocol is plain-text JSON
(one message per line). In an encrypted flow (TLS) they show *not available*.

**Fix in V1 found while building V2:** in a loopback capture (`127.0.0.1 → 127.0.0.1`) the *Share of Capture*
of the endpoints table showed 200%, because a packet with the same source and destination IP was counted
twice. It is now counted once (`packet_analysis.count_endpoint_ips`).

**Test captures:** the three EX2 captures (`scenario1_server_only.pcapng`, `scenario2_server_proxy.pcapng`,
`scenario3_server_down.pcapng`) give 1, 2 and 7 flows - the same as Wireshark's *Statistics → Conversations*.

---

## 📁 Project Structure
```text
├── app.py              # Entry point: puts the UI sections together (run with `streamlit run app.py`)
├── config.py           # Constants: ports, display/AI limits, Gemini model names
├── pcap_loader.py      # Reads the capture file and caches the analysis (st.cache_data)
├── packet_analysis.py  # get_ip_addresses, get_protocol_name, per-packet table, IP & protocol counts
├── http_analysis.py    # parse_raw_http_headers, extract_http_transactions (request/response matching)
├── ai_assistant.py     # build_packet_summary (AI context) and ask_ai (Gemini call)
├── flow_analysis.py    # V2: splits the capture into flows, picks the client (Section 11)
├── flow_features.py    # V2: flow features on the first 30 packets (Sections 12-13)
├── ui/
│   ├── overview.py     # Sections 23–26: general info, endpoints & protocols, charts & filter
│   ├── transactions.py # Sections 27–29: transactions table, selected transaction, HTTP stream
│   ├── insights.py     # Creativity: response times & errors, HTTP vs HTTPS, report export
│   ├── ai_panel.py     # Sections 30–34: AI questions with evidence
│   ├── flows.py        # V2: flow choice + Section 11 tab
│   └── features.py     # V2: Section 12 and Section 13 tabs
├── requirements.txt    # Pinned Python packages (tested versions)
└── README.md           # Setup instructions and assignment documentation
```

### ⚡ Performance (Caching)
Streamlit re-runs the script on every interaction. The capture is parsed **once per file**:
`pcap_loader.analyze_capture()` is cached by the file's SHA-256 hash and computes the packet table,
protocol of each packet, IP counts, HTTP transactions, the AI frame summary and (V2) the flows in one pass.
Flow features read at most 30 packets per flow, so computing them (also for the all-flows tables) is cheap.
Selecting a transaction or a flow, or changing a filter, only reads the cached result.
