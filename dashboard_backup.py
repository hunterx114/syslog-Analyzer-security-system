
from pathlib import Path
import pandas as pd
import streamlit as st
import plotly.express as px

st.set_page_config(
    page_title="Syslog Security Analyzer",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ Syslog Security Analyzer")
st.caption("Security Event Monitoring Dashboard")

report = Path(__file__).parent / "failed_login_report.csv"

if not report.exists():
    st.error("Report not found. Run analyzer.py first.")
    st.stop()

df = pd.read_csv(report)

required = {"IP Address", "Failed Logins"}
if not required.issubset(df.columns):
    st.error("Invalid CSV report format.")
    st.stop()

df["Failed Logins"] = pd.to_numeric(
    df["Failed Logins"], errors="coerce"
).fillna(0).astype(int)

col1, col2, col3 = st.columns(3)

col1.metric("IPs with Failed Logins", len(df))
col2.metric("Total Matched Failure Events", df["Failed Logins"].sum())
col3.metric("Highest Events per IP",
            df["Failed Logins"].max() if not df.empty else 0)

st.subheader("Failed Login Analysis")

search = st.text_input("Search IP Address")

filtered = df[
    df["IP Address"].astype(str).str.contains(
        search, regex=False, na=False
    )
]

st.dataframe(filtered, width="stretch")


if not filtered.empty:
    fig = px.bar(
        filtered,
        x="IP Address",
        y="Failed Logins",
        title="Failed Login Events by IP Address"
    )
    st.plotly_chart(fig, width="stretch")
else:
    st.info("No matching IP addresses.")


st.download_button(
    label="Download Security Report",
    data=df.to_csv(index=False),
    file_name="security_report.csv",
    mime="text/csv"
)
