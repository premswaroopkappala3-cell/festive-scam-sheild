import re
from datetime import datetime
from urllib.parse import urlparse
import streamlit as st

# ==========================================
# 1. LINK-CHECKING ENGINE
# ==========================================
SUSPICIOUS_ENDINGS = (
    ".xyz", ".top", ".click", ".gq", ".tk", ".zip", ".ml", ".cf", ".ga",
    ".buzz", ".work", ".rest", ".support", ".online", ".shop"
)

SHORTENERS = (
    "bit.ly", "tinyurl.com", "t.co", "shorturl.at", "rb.gy", "is.gd", "cutt.ly"
)

SCAM_KEYWORDS = (
    "free-gift", "lucky-draw", "claim-now", "bonus", "diwali-offer",
    "win-prize", "free-recharge", "jackpot", "congratulations", "urgent",
    "verify-account", "kyc-update", "gift-card", "spin-wheel", "cashback-free"
)

TYPOSQUAT_PATTERNS = (
    r"amaz0n|amzon|arnazon",
    r"fl1pkart|flipkrt|flpkart",
    r"g00gle|gogle|goog1e",
    r"paytm[-_.]?(free|offer|kyc|gift)",
    r"phonepe[-_.]?(free|offer|reward|cashback)",
    r"jio[-_.]?(free|recharge|offer)",
    r"airtel[-_.]?(free|recharge|offer)",
    r"sbi[-_.]?(kyc|update|reward)",
    r"whatsapp[-_.]?(gift|prize|gold)"
)


def extract_urls(text: str) -> list[str]:
    pattern = r"(https?://[^\s]+|www\.[^\s]+|[a-zA-Z0-9-]+\.[a-zA-Z]{2,}(?:/[^\s]*)?)"
    found = re.findall(pattern, text)
    cleaned = []
    for link in found:
        link = link.rstrip(".,;:!?)\"'")
        if link not in cleaned:
            cleaned.append(link)
    return cleaned


def _normalize_url(url: str) -> str:
    url = url.strip()
    if not re.match(r"^https?://", url, re.IGNORECASE):
        return "http://" + url
    return url


def check_link(raw_input: str) -> tuple[str, int, list[str]]:
    raw = raw_input.strip()
    lower = raw.lower()
    normalized = _normalize_url(raw)
    parsed = urlparse(normalized)
    domain = (parsed.netloc or "").lower().split(":")[0]

    reasons = []
    score = 0

    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain):
        reasons.append("Uses a raw IP address instead of a trusted website name.")
        score += 45

    if any(domain.endswith(ext) for ext in SUSPICIOUS_ENDINGS):
        reasons.append("Uses a high-risk domain ending commonly abused in festival scams.")
        score += 35

    if any(domain == s or domain.endswith("." + s) for s in SHORTENERS):
        reasons.append("Uses a URL shortener that hides the actual website you'll visit.")
        score += 30

    for pattern in TYPOSQUAT_PATTERNS:
        if re.search(pattern, lower):
            reasons.append("Looks like a fake or misspelled version of a popular brand.")
            score += 45
            break

    matched_words = [w for w in SCAM_KEYWORDS if w in lower]
    if matched_words:
        reasons.append(f"Contains common scam/giveaway keywords ({', '.join(matched_words[:3])}).")
        score += 25

    if domain.count("-") >= 3:
        reasons.append("Domain contains an unusual number of hyphens.")
        score += 20
    if domain.count(".") >= 4:
        reasons.append("Domain has too many subdomains, which can mask the real site.")
        score += 20

    if lower.startswith("http://"):
        reasons.append("Does not use secure HTTPS encryption.")
        score += 15

    if "@" in raw:
        reasons.append("Contains an '@' symbol, a classic trick to disguise the real link.")
        score += 40

    score = min(score, 100)

    if score >= 50:
        verdict = "SCAM / DANGER"
    elif score >= 20:
        verdict = "SUSPICIOUS / CAUTION"
    else:
        verdict = "SAFE / NORMAL"

    return verdict, score, reasons


# ==========================================
# 2. WEB APP INTERFACE (STREAMLIT)
# ==========================================
st.set_page_config(
    page_title="Festive Scam Shield",
    page_icon="🛡️",
    layout="centered",
)

if "history" not in st.session_state:
    st.session_state.history = []
if "reports" not in st.session_state:
    st.session_state.reports = []

st.title("🛡️ Festive Scam Shield")
st.caption("Paste a suspicious festival link or an entire WhatsApp/SMS message to check for scam red flags.")

tab_scan, tab_report, tab_history = st.tabs(["🔍 Scan Message", "🚩 Report a Scam", "🕘 Scan History"])

with tab_scan:
    user_input = st.text_area(
        "Paste link or message here:",
        placeholder="Example: Congratulations! Claim your Diwali gift at http://amaz0n-diwali-offer.xyz/claim-now",
        height=120,
    )

    if st.button("Scan Now", type="primary", use_container_width=True):
        if not user_input.strip():
            st.warning("Please paste a link or message first.")
        else:
            links = extract_urls(user_input)
            if not links:
                st.info("No web links were detected in your text. Paste a URL starting with https://, www., or domain.com.")
            else:
                st.write(f"Found **{len(links)}** link(s) to analyze:")
                for link in links:
                    verdict, score, reasons = check_link(link)

                    with st.container(border=True):
                        st.markdown(f"**Link:** `{link}`")
                        st.progress(score / 100, text=f"Risk Score: {score}/100")

                        if verdict == "SCAM / DANGER":
                            st.error(f"### 🔴 {verdict}")
                        elif verdict == "SUSPICIOUS / CAUTION":
                            st.warning(f"### 🟡 {verdict}")
                        else:
                            st.success(f"### 🟢 {verdict}")

                        if reasons:
                            st.markdown("**Why it was flagged:**")
                            for r in reasons:
                                st.markdown(f"- {r}")
                        else:
                            st.write("No common festival scam patterns detected. Still avoid sharing OTPs or bank PINs.")

                    st.session_state.history.insert(
                        0,
                        {
                            "time": datetime.now().strftime("%H:%M:%S"),
                            "link": link,
                            "verdict": verdict,
                            "score": score,
                        },
                    )

with tab_report:
    st.subheader("Help Protect Others")
    st.write("Submit a scam link you received during the festive season.")
    report_url = st.text_input("Suspicious link:", placeholder="http://fake-offer.xyz")
    report_note = st.text_input("Where did you receive it? (optional)", placeholder="WhatsApp forward, SMS, Instagram ad...")

    if st.button("Submit Report", use_container_width=True):
        if not report_url.strip():
            st.warning("Please enter a link to report.")
        else:
            st.session_state.reports.append(
                {
                    "time": datetime.now().strftime("%Y-%m-%d %H:%M"),
                    "link": report_url.strip(),
                    "note": report_note.strip() or "Not specified",
                }
            )
            st.success("Thank you! Your report has been logged for this session.")

    if st.session_state.reports:
        st.divider()
        st.markdown("**Submitted Reports (This Session):**")
        for rep in reversed(st.session_state.reports):
            st.markdown(f"- `{rep['link']}` — *{rep['note']}* ({rep['time']})")

with tab_history:
    if not st.session_state.history:
        st.info("No links scanned yet. Scan a link in the first tab to see your history here.")
    else:
        if st.button("Clear History"):
            st.session_state.history = []
            st.rerun()

        for item in st.session_state.history[:20]:
            badge = "🔴" if "SCAM" in item["verdict"] else ("🟡" if "SUSPICIOUS" in item["verdict"] else "🟢")
            st.markdown(f"{badge} **`{item['link']}`** — {item['verdict']} ({item['score']}/100) · *{item['time']}*")
