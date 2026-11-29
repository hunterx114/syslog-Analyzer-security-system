
# Syslog Security Analyzer Pro

## Project Overview

Syslog Security Analyzer Pro is a Python-based
security log analysis and visualization system.

The application analyzes Linux syslog records,
identifies SSH authentication events, and
generates interactive security reports.

Developed as part of an IT / Computer Department
internship project at BSP Bhilai.

## Objectives

- Analyze Linux syslog files
- Identify successful and failed SSH logins
- Detect failed login attempts from invalid users
- Extract source IP addresses and usernames
- Classify authentication events
- Generate security statistics
- Visualize security activity
- Export investigation reports

## Technologies Used

- Python
- Pandas
- Streamlit
- Plotly
- Regular Expressions
- CSV

## Key Features

1. Automated Syslog Analysis
2. SSH Authentication Event Classification
3. Failed Login Investigation
4. IP Address and Username Filtering
5. Interactive Security Dashboard
6. Event Severity Visualization
7. Original Log Evidence Explorer
8. CSV Security Report Export

## Project Structure

Syslog-Security-Analyzer/
    analyzer.py
    dashboard.py
    syslog.log
    failed_login_report.csv
    security_events.csv
    requirements.txt
    README.md

## Installation

Create a Python virtual environment:

    python -m venv .venv

Activate it on Windows PowerShell:

    .\.venv\Scripts\Activate.ps1

Install dependencies:

    python -m pip install -r requirements.txt

## Running the Project

Step 1: Analyze the syslog file.

    python analyzer.py

Step 2: Launch the security dashboard.

    python -m streamlit run dashboard.py

Step 3: Open the local URL displayed
in the terminal.

## Analysis Results

The analyzed dataset produced:

- Total Security Events: 4,483
- Failed Login Events: 463
- Successful Login Events: 4,020
- Successful Root Login Events: 882
- Unique Event IP Addresses: 43
- IP Addresses with Failed Logins: 30

Results are based on the supplied syslog dataset.

## Generated Reports

- failed_login_report.csv
- security_events.csv

The dashboard also supports downloading
filtered events and security summaries.

## Limitations

- Analysis is based on supported syslog patterns.
- Severity levels are rule-based indicators.
- Detected events are not necessarily unique sessions.
- The system does not confirm security compromises.
- The dashboard currently analyzes local CSV data.

## Conclusion

Syslog Security Analyzer Pro demonstrates
automated log processing, authentication
event classification, security visualization,
and evidence-based investigation using Python.

The project provides a foundation for future
security monitoring and SIEM-related development.
