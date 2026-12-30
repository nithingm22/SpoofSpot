import streamlit as st

from detector import (
    analyze_characters,
    detect_non_ascii,
    detect_scripts,
    detect_invisible,
    extract_domain,
    analyze_punycode,
    detect_lookalikes,
    detect_mixed_labels,
    calculate_risk
)

st.set_page_config(
    page_title="SpoofSpot",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ SpoofSpot")
st.caption("Looks legitimate. Is it?")
st.code("ex\u0430mple.example")

url = st.text_input(
    "Enter a URL or domain",
    placeholder="https://example.com"
)

if st.button("Analyze", type="primary"):

    if not url.strip():
        st.warning("Please enter a URL.")
        st.stop()

    domain = extract_domain(url)

    if not domain:
        st.error("Unable to extract a hostname.")
        st.stop()

    info = analyze_punycode(domain)

    decoded = info["unicode"]

    characters = analyze_characters(decoded)
    non_ascii = detect_non_ascii(decoded)
    scripts = detect_scripts(decoded)
    invisible = detect_invisible(domain)
    lookalikes = detect_lookalikes(decoded)
    mixed = detect_mixed_labels(decoded)
    risk = calculate_risk(
    decoded,
    info["valid"],
    invisible
)

    st.divider()
    st.subheader("Risk Assessment")

    level = risk["level"]

    if level == "High concern":
        st.error("🔴 HIGH CONCERN")
        st.write("Verify the domain before interacting with it.")

    elif level == "Review":
        st.warning("🟠 REVIEW RECOMMENDED")

    elif level == "Unable to assess":
        st.info("⚪ UNABLE TO ASSESS")

    else:
        st.success("🟢 NO CURRENT INDICATORS")

    for reason in risk["reasons"]:
        st.write("•", reason)

    st.caption(
        "Based on Unicode patterns only. "
        "This is not a guarantee of website safety."
    )

    st.subheader("Domain Information")

    st.write("Extracted hostname")
    st.code(domain)

    st.write("Unicode representation")
    st.code(decoded)

    if info["valid"]:
        st.write("ASCII representation")
        st.code(info["ascii"])
    else:
        st.error("Invalid or unsupported IDNA hostname.")

    st.subheader("Analysis Overview")

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Characters", len(decoded))
    col2.metric("Non-ASCII", len(non_ascii))
    col3.metric("Lookalikes", len(lookalikes))
    col4.metric("Invisible", len(invisible))

    st.subheader("Security Findings")

    if lookalikes:
        st.warning("Potential lookalike characters detected.")
        st.dataframe(lookalikes, hide_index=True)

    if mixed:
        st.warning("Mixed writing scripts detected.")
        st.dataframe(mixed, hide_index=True)

    if invisible:
        st.warning("Invisible characters detected.")
        st.write(invisible)

    if non_ascii:
        st.info("International characters present.")

    if (
        info["valid"]
        and not lookalikes
        and not mixed
        and not invisible
    ):
        st.success("No suspicious patterns detected by current checks.")

    st.write("Scripts identified:", ", ".join(scripts))

    with st.expander("View character breakdown"):
        st.dataframe(characters, hide_index=True)

    st.caption(
        "Pattern-based analysis only. "
        "This tool cannot guarantee website safety."
    )