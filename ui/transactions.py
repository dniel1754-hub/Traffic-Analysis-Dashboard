# =============================================================================
# ui/transactions.py - HTTP transaction reconstruction (Sections 27-29)
# =============================================================================

from datetime import datetime

import pandas as pd
import streamlit as st

from config import MILLISECONDS_PER_SECOND, STREAM_DISPLAY_MAX_CHARS, TIME_FORMAT

TRANSACTIONS_TABLE_KEY = "transactions_table"
SELECTED_TRANSACTION_KEY = "selected_transaction_index"

# Double-clicking a cell in st.dataframe opens a "cell preview" overlay
# (#gdg-overlay-N, from the Glide Data Grid component that st.dataframe uses).
# The overlay is drawn in a fixed-position layer, so when the page scrolls it
# stays where it was and "floats" away from its cell (a known st.dataframe bug).
# We hide that overlay: the full content of the selected transaction is shown
# below the table anyway.
HIDE_CELL_OVERLAY_CSS = "<style>div[id^='gdg-overlay-'] { display: none !important; }</style>"

TABLE_COLUMNS = {
    "method": "Method",
    "host": "Host",
    "uri": "URI (Path)",
    "src_ip": "Source IP",
    "src_port": "Src Port",
    "dst_ip": "Dest IP",
    "dst_port": "Dst Port",
    "status_code": "Status Code",
    "response_time_ms": "Response Time (ms)",
    "req_frame": "Request Frame #",
    "resp_frame": "Response Frame #",
}


def sync_selectbox_with_table():
    """
    Called when the user selects a row in the transactions table.
    Copies the selected row into the selectbox, so both always show the same transaction.
    """
    selected_rows = st.session_state[TRANSACTIONS_TABLE_KEY].selection.rows
    if selected_rows:
        st.session_state[SELECTED_TRANSACTION_KEY] = selected_rows[0]


def format_timestamp(epoch_seconds):
    return datetime.fromtimestamp(epoch_seconds).strftime(TIME_FORMAT)


def render_transaction_details(transaction):
    request_col, response_col = st.columns(2)
    with request_col:
        st.markdown("### 📤 HTTP Request Details (Answers to Q8, Q13)")
        st.markdown(f"- **Request Frame Number:** `Frame #{transaction['req_frame']}`")
        st.markdown(f"- **Timestamp:** `{format_timestamp(transaction['req_timestamp'])}`")
        st.markdown(f"- **HTTP Method:** `{transaction['method']}`")
        st.markdown(f"- **HTTP Version:** `{transaction['http_version']}`")
        st.markdown(f"- **Host:** `{transaction['host']}`")
        st.markdown(f"- **Requested Path (URI):** `{transaction['uri']}`")
        st.markdown(f"- **Source (Client IP:Port):** `{transaction['src_ip']}:{transaction['src_port']}`")
        st.markdown(f"- **Destination (Server IP:Port):** `{transaction['dst_ip']}:{transaction['dst_port']}`")
        st.markdown(f"- **Client Details (User-Agent):** `{transaction['user_agent']}`")
        st.markdown(f"- **Sent Parameters / Body (POST/Form):** `{transaction['req_body']}`")

    with response_col:
        st.markdown("### 📥 HTTP Response Details (Answers to Q9, Q10, Q11)")

        response_frame_text = f"Frame #{transaction['resp_frame']}" if transaction['resp_frame'] else "No Response"
        st.markdown(f"- **Response Frame Number:** `{response_frame_text}`")

        if transaction['resp_timestamp']:
            st.markdown(f"- **Timestamp:** `{format_timestamp(transaction['resp_timestamp'])}`")

        response_time_ms = transaction['response_time_ms']
        if response_time_ms is not None:
            response_time_text = f"{response_time_ms} ms ({response_time_ms / MILLISECONDS_PER_SECOND:.4f} sec)"
        else:
            response_time_text = "N/A"
        st.markdown(f"- **Response Time (Delta):** `{response_time_text}`")

        st.markdown(f"- **Status Code:** `{transaction['status_code']}`")
        st.markdown(f"- **Server IP Address:** `{transaction['dst_ip']}`")
        st.markdown(f"- **Server Header:** `{transaction['server_header']}`")
        st.markdown(f"- **Content-Type:** `{transaction['content_type']}`")
        st.markdown(f"- **Content-Length:** `{transaction['content_length']}`")
        st.markdown(f"- **TCP Data Segments in Response:** `{transaction['tcp_segments']} segment(s)`")

    # Follow HTTP Stream view (Answers Q16-Q18)
    with st.expander("📜 Follow Full HTTP Stream (Request & Response Payload - Q16-Q18)", expanded=False):
        request_stream_col, response_stream_col = st.columns(2)
        with request_stream_col:
            st.markdown("**Client -> Server (Request Stream):**")
            st.code(transaction["req_raw"], language="http")
        with response_stream_col:
            st.markdown("**Server -> Client (Response Stream):**")
            st.code(transaction["resp_raw"][:STREAM_DISPLAY_MAX_CHARS], language="http")


def render_transactions(capture):
    """
    Renders Sections 27-29.
    Returns the transaction the user selected (or None), so the AI panel can use it (Section 31).
    """
    st.header("🔄 2. Reconstructing Manual HTTP Answers (סעיפים 27–29)")
    st.markdown("""
    Automatically matches **HTTP Requests** with their **HTTP Responses** over the same TCP 4-tuple stream
    (`Client_IP:Client_Port <-> Server_IP:Server_Port`) and extracts all fields from the manual Wireshark section.
    """)

    # ── Section 27: transactions were extracted once when the file was loaded (cached) ──
    transactions = capture.transactions
    selected_transaction = None

    if len(transactions) > 0:
        st.success(f"✅ Automatically matched **{len(transactions)}** HTTP transactions!")

        # ── Section 28: Table with ALL required columns (including Source & Dest Ports!) ──
        # Clicking a row selects that transaction (same as using the selectbox below).
        st.markdown(HIDE_CELL_OVERLAY_CSS, unsafe_allow_html=True)
        st.caption("👆 Click a row to inspect that transaction below.")
        transactions_df = pd.DataFrame(transactions)[list(TABLE_COLUMNS)].rename(columns=TABLE_COLUMNS)
        st.dataframe(
            transactions_df,
            width="stretch",
            hide_index=True,
            key=TRANSACTIONS_TABLE_KEY,
            on_select=sync_selectbox_with_table,
            selection_mode="single-row",
        )

        # ── Section 29: Select a transaction and inspect full manual details & HTTP Stream ──
        st.subheader("🔎 Inspect Selected HTTP Transaction & Follow HTTP Stream (סעיף 29)")

        transaction_options = [
            f"Transaction #{transaction_index + 1} | {transaction['method']} http://{transaction['host']}{transaction['uri']} | "
            f"Status: {transaction['status_code']} (Frames #{transaction['req_frame']} -> #{transaction['resp_frame']})"
            for transaction_index, transaction in enumerate(transactions)
        ]

        # A new file may have fewer transactions than the previous selection
        if st.session_state.get(SELECTED_TRANSACTION_KEY, 0) >= len(transactions):
            st.session_state[SELECTED_TRANSACTION_KEY] = 0

        selected_index = st.selectbox(
            "Select an HTTP Transaction to inspect its full details and stream:",
            range(len(transaction_options)),
            format_func=lambda option_index: transaction_options[option_index],
            key=SELECTED_TRANSACTION_KEY,
        )

        if selected_index is not None:
            selected_transaction = transactions[selected_index]
            render_transaction_details(selected_transaction)
    else:
        st.info("ℹ️ No unencrypted HTTP transactions were found in this capture file (the file may contain only HTTPS/TLS or other protocols).")

    st.markdown("---")
    return selected_transaction
