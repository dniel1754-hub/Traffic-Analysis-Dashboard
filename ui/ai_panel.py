# =============================================================================
# ui/ai_panel.py - AI-Powered Traffic Assistant (Sections 30-34)
# =============================================================================

import streamlit as st

from ai_assistant import ask_ai, build_packet_summary
from config import GEMINI_MODELS

FREE_QUESTION_OPTION = "כתוב שאלה חופשית משלך..."

# Quick-select sample questions (Directly supports Section 31 & 33!)
SAMPLE_QUESTIONS = [
    FREE_QUESTION_OPTION,
    "איזו בקשת HTTP הייתה הכי איטית, מה היה זמן התגובה שלה ואיזה Status Code חזר?",
    "כמה בקשות HTTP נשלחו לכל Host בהקלטה?",
    "מה קרה ב-Stream (טרנזקציה) שנבחר כרגע בדשבורד? מה נשלח מהלקוח ומה חזר מהשרת?",
    "באילו כתובות IP ופורטים השתמשו הלקוח והשרת בבקשת ה-HTTP הראשונה, ואיזה דפדפן (User-Agent) שלח אותה?",
    "מהו מספר החבילות הכולל בהקלטה, מה משך ההקלטה ומהם הפרוטוקולים המרכזיים?",
]


def render_ai_panel(capture, selected_transaction):
    """Renders Sections 30-34."""
    st.header("🤖 4. AI-Powered Traffic Assistant (סעיפים 30–34)")
    st.markdown("""
    Ask free-form questions in Hebrew or English! The AI receives **only the structured data extracted by our Python code**
    (not the raw binary PCAP file) and is strictly instructed to cite **Evidence** (`Frame #`, `Timestamps`, `IPs`).
    """)

    api_key_col, model_col = st.columns([2, 1])
    with api_key_col:
        api_key = st.text_input(
            "🔑 Enter your Gemini API Key:",
            type="password",
            help="Get a key from Google AI Studio (do NOT hardcode or submit your API key in the ZIP!)"
        )
    with model_col:
        model_choice = st.selectbox("🧠 Gemini Model:", GEMINI_MODELS, index=0)

    # ── Section 30: free-form question (with quick templates for Sections 31 & 33) ──
    st.markdown("**💡 Quick Question Templates (Click to populate or type your own below):**")
    chosen_template = st.selectbox("Choose a sample question or write your own:", SAMPLE_QUESTIONS)

    default_question = "" if chosen_template == FREE_QUESTION_OPTION else chosen_template
    user_question = st.text_area(
        "💬 Write your question for the AI:",
        value=default_question,
        placeholder="לדוגמה: איזו בקשה הייתה הכי איטית? מה קרה ב-Stream שנבחר?",
        height=100
    )

    if st.button("🚀 Ask the AI (with PCAP Evidence)", type="primary"):
        if not api_key:
            st.error("❌ Please enter a Gemini API Key first.")
        elif not user_question.strip():
            st.error("❌ Please enter a question.")
        else:
            with st.spinner("📝 Building structured context from extracted PCAP data..."):
                context = build_packet_summary(capture, selected_transaction)

            with st.spinner("🤖 Analyzing extracted traffic data and verifying frame evidence..."):
                answer = ask_ai(user_question, context, api_key, model_choice)

            # ── Section 32: answer with evidence ──
            st.markdown("### 📋 AI Answer & Evidence:")
            st.markdown(answer)

            with st.expander("🔍 View Exact Extracted Evidence Sent to the AI (Transparency Check)"):
                st.text(context)
