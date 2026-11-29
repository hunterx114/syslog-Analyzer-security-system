
from pathlib import Path
import pandas as pd
import streamlit as st
import plotly.express as px

# --------------------------------------------------
# APPLICATION CONFIGURATION
# --------------------------------------------------

st.set_page_config(
    page_title="Syslog Security Analyzer Pro",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

BASE_DIR = Path(__file__).resolve().parent
EVENTS_FILE = BASE_DIR / "security_events.csv"
SUMMARY_FILE = BASE_DIR / "failed_login_report.csv"

EVENT_COLUMNS = [
    "Line Number",
    "IP Address",
    "Username",
    "Event Type",
    "Severity",
    "Raw Log",
]

# --------------------------------------------------
# PROFESSIONAL DASHBOARD STYLING
# --------------------------------------------------

st.markdown(
    """
    <style>
    .block-container {
        padding-top: 1.8rem;
        padding-bottom: 2rem;
    }

    h1, h2, h3 {
        letter-spacing: -0.5px;
    }

    [data-testid="stMetric"] {
        background: rgba(100, 116, 139, 0.08);
        border: 1px solid rgba(148, 163, 184, 0.18);
        border-radius: 12px;
        padding: 18px;
    }

    [data-testid="stMetricLabel"] {
        font-weight: 500;
    }

    div.stButton > button {
        border-radius: 8px;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# --------------------------------------------------
# DATA LOADING
# --------------------------------------------------

@st.cache_data(show_spinner=False)
def load_events(path, modified_time):
    df = pd.read_csv(path, dtype={"IP Address": str})

    missing = set(EVENT_COLUMNS) - set(df.columns)

    if missing:
        raise ValueError(
            "Missing columns: " + ", ".join(sorted(missing))
        )

    df["IP Address"] = df["IP Address"].fillna("Unknown")
    df["Username"] = df["Username"].fillna("Unknown")
    df["Event Type"] = df["Event Type"].fillna("Unknown")
    df["Severity"] = df["Severity"].fillna("Unknown")
    df["Raw Log"] = df["Raw Log"].fillna("")

    df["Line Number"] = pd.to_numeric(
        df["Line Number"], errors="coerce"
    )

    return df


@st.cache_data(show_spinner=False)
def load_summary(path, modified_time):
    df = pd.read_csv(path, dtype={"IP Address": str})

    required = {"IP Address", "Failed Logins"}

    if not required.issubset(df.columns):
        raise ValueError("Invalid failed-login summary format.")

    df["Failed Logins"] = pd.to_numeric(
        df["Failed Logins"], errors="coerce"
    ).fillna(0).astype(int)

    return df


# --------------------------------------------------
# HEADER
# --------------------------------------------------

st.title("🛡️ Syslog Security Analyzer Pro")
st.caption(
    "Security Operations Dashboard | "
    "SSH Authentication Monitoring & Log Intelligence"
)

header_left, header_right = st.columns([4, 1])

with header_right:
    if st.button("🔄 Refresh Data", use_container_width=True):
        st.cache_data.clear()
        st.rerun()

if not EVENTS_FILE.is_file():
    st.error(
        "security_events.csv not found. "
        "Run analyzer.py first."
    )
    st.code(
        r".\.venv\Scripts\python.exe analyzer.py",
        language="powershell",
    )
    st.stop()

try:
    events = load_events(
        EVENTS_FILE,
        EVENTS_FILE.stat().st_mtime_ns,
    )

    if SUMMARY_FILE.is_file():
        summary = load_summary(
            SUMMARY_FILE,
            SUMMARY_FILE.stat().st_mtime_ns,
        )
    else:
        summary = pd.DataFrame(
            columns=["IP Address", "Failed Logins"]
        )

except (ValueError, pd.errors.ParserError, OSError) as exc:
    st.error(f"Unable to load report: {exc}")
    st.stop()

# --------------------------------------------------
# SIDEBAR FILTERS
# --------------------------------------------------

st.sidebar.title("Security Controls")
st.sidebar.caption("Interactive Event Filtering")

event_types = sorted(
    events["Event Type"].dropna().unique().tolist()
)

severity_levels = sorted(
    events["Severity"].dropna().unique().tolist()
)

selected_events = st.sidebar.multiselect(
    "Event Types",
    options=event_types,
    default=event_types,
)

selected_severity = st.sidebar.multiselect(
    "Severity Levels",
    options=severity_levels,
    default=severity_levels,
)

ip_search = st.sidebar.text_input(
    "Search IP Address",
    placeholder="Example: 10.145.14.235",
)

username_search = st.sidebar.text_input(
    "Search Username",
    placeholder="Example: root",
)

filtered = events[
    events["Event Type"].isin(selected_events)
    & events["Severity"].isin(selected_severity)
].copy()

if ip_search.strip():
    filtered = filtered[
        filtered["IP Address"].str.contains(
            ip_search.strip(),
            case=False,
            regex=False,
            na=False,
        )
    ]

if username_search.strip():
    filtered = filtered[
        filtered["Username"].str.contains(
            username_search.strip(),
            case=False,
            regex=False,
            na=False,
        )
    ]

st.sidebar.divider()
st.sidebar.info(
    "Risk classifications are rule-based indicators, "
    "not confirmed security incidents."
)

# --------------------------------------------------
# SECURITY METRICS
# --------------------------------------------------

st.subheader("Security Overview")

failed_mask = filtered["Event Type"].str.startswith(
    "Failed Login", na=False
)

root_mask = (
    filtered["Event Type"] == "Successful Root Login"
)

successful_mask = filtered["Event Type"].isin([
    "Successful Login",
    "Successful Root Login",
])

total_events = len(filtered)
failed_events = int(failed_mask.sum())
root_events = int(root_mask.sum())
successful_events = int(successful_mask.sum())

unique_ips = filtered["IP Address"].nunique()

m1, m2, m3, m4, m5 = st.columns(5)

m1.metric("Total Events", f"{total_events:,}")
m2.metric("Failed Logins", f"{failed_events:,}")
m3.metric("Successful Logins", f"{successful_events:,}")
m4.metric("Root Logins", f"{root_events:,}")
m5.metric("Unique Event IPs", f"{unique_ips:,}")

st.caption(
    "Metrics reflect current filters. Events are log "
    "records, not necessarily distinct login sessions."
)

st.divider()

# --------------------------------------------------
# AUTHENTICATION EVENT DISTRIBUTION
# --------------------------------------------------

st.subheader("Authentication Event Intelligence")

left, right = st.columns(2)

event_counts = (
    filtered["Event Type"]
    .value_counts()
    .reset_index()
)

event_counts.columns = ["Event Type", "Count"]

with left:
    st.markdown("#### Event Distribution")

    if not event_counts.empty:
        fig = px.bar(
            event_counts,
            x="Event Type",
            y="Count",
            color="Event Type",
            text="Count",
            title="Authentication Events by Category",
        )

        fig.update_layout(
            showlegend=False,
            xaxis_title="Event Category",
            yaxis_title="Number of Events",
        )

        st.plotly_chart(fig, width="stretch")
    else:
        st.info("No events match the selected filters.")

with right:
    st.markdown("#### Severity Distribution")

    severity_counts = (
        filtered["Severity"]
        .value_counts()
        .reset_index()
    )

    severity_counts.columns = ["Severity", "Count"]

    if not severity_counts.empty:
        fig = px.pie(
            severity_counts,
            names="Severity",
            values="Count",
            hole=0.55,
            title="Rule-Based Event Severity",
        )

        st.plotly_chart(fig, width="stretch")
    else:
        st.info("No severity data available.")

st.divider()

# --------------------------------------------------
# FAILED LOGIN ANALYSIS
# --------------------------------------------------

st.subheader("Failed Login Investigation")

failed_data = filtered.loc[failed_mask].copy()

failed_by_ip = (
    failed_data.groupby("IP Address")
    .size()
    .reset_index(name="Failed Logins")
    .sort_values("Failed Logins", ascending=False)
)

top_ips = failed_by_ip.head(15)

left, right = st.columns([2, 1])

with left:
    st.markdown("#### Top IPs by Failed Events")

    if not top_ips.empty:
        fig = px.bar(
            top_ips,
            x="Failed Logins",
            y="IP Address",
            orientation="h",
            color="Failed Logins",
            color_continuous_scale="Reds",
            title="Top 15 IP Addresses",
        )

        fig.update_layout(
            yaxis={
                "categoryorder": "total ascending"
            }
        )

        st.plotly_chart(fig, width="stretch")
    else:
        st.info("No failed logins found.")

with right:
    st.markdown("#### Failed Login Summary")

    st.metric(
        "IPs with Failed Events",
        len(failed_by_ip),
    )

    st.metric(
        "Highest Failed Events per IP",
        int(failed_by_ip["Failed Logins"].max())
        if not failed_by_ip.empty else 0,
    )

    st.dataframe(
        failed_by_ip.head(10),
        hide_index=True,
        width="stretch",
    )

st.divider()

# --------------------------------------------------
# ACCOUNT ACTIVITY
# --------------------------------------------------

st.subheader("Account Activity")

account_counts = (
    filtered.groupby(["Username", "Event Type"])
    .size()
    .reset_index(name="Events")
    .sort_values("Events", ascending=False)
)

st.dataframe(
    account_counts.head(25),
    hide_index=True,
    width="stretch",
)

# --------------------------------------------------
# SECURITY EVENT EXPLORER
# --------------------------------------------------

st.divider()
st.subheader("Security Event Explorer")

st.caption(
    "Review the original log message and line number "
    "to verify each detected event."
)

st.dataframe(
    filtered[EVENT_COLUMNS],
    hide_index=True,
    width="stretch",
    height=420,
)

# --------------------------------------------------
# REPORT EXPORT
# --------------------------------------------------

st.divider()
st.subheader("Security Reports")

col1, col2, col3 = st.columns(3)

with col1:
    st.download_button(
        label="Download Filtered Events",
        data=filtered.to_csv(index=False).encode("utf-8"),
        file_name="filtered_security_events.csv",
        mime="text/csv",
        use_container_width=True,
    )

with col2:
    st.download_button(
        label="Download Failed Login Summary",
        data=failed_by_ip.to_csv(index=False).encode("utf-8"),
        file_name="failed_login_summary.csv",
        mime="text/csv",
        use_container_width=True,
    )

with col3:
    st.download_button(
        label="Download Full Event Report",
        data=events.to_csv(index=False).encode("utf-8"),
        file_name="full_security_events.csv",
        mime="text/csv",
        use_container_width=True,
    )

# --------------------------------------------------
# FOOTER
# --------------------------------------------------

st.divider()

st.caption(
    "Syslog Security Analyzer Pro | "
    "Python • Streamlit • Pandas • Plotly"
)

st.caption(
    "For educational and authorized security monitoring. "
    "All findings require contextual verification."
)
