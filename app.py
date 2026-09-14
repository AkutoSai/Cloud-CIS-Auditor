from __future__ import annotations

import html
import json
import subprocess
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

from audit_engine import run_audit


ROOT = Path(__file__).resolve().parent
CATALOG = ROOT / "control_catalog.json"

st.set_page_config(page_title="Cloud Audit", page_icon="CA", layout="wide")
st.title("Cloud Audit")
st.caption("Read-only CIS benchmark assessment with local evidence and exportable findings.")


@st.cache_data(show_spinner="Reading local CIS benchmark PDFs...")
def load_catalog() -> tuple[list[dict], list[str]]:
    if not CATALOG.exists():
        completed = subprocess.run([sys.executable, "build_catalog.py"], cwd=ROOT, capture_output=True, text=True)
        if completed.returncode:
            raise RuntimeError(completed.stderr or "Catalog generation failed")
    payload = json.loads(CATALOG.read_text(encoding="utf-8"))
    return payload["controls"], payload.get("issues", [])


def credentials_form(platform: str) -> dict | None:
    with st.form("credentials"):
        if platform == "AWS":
            access_key = st.text_input("Access key ID")
            secret_key = st.text_input("Secret access key", type="password")
            session_token = st.text_input("Session token (optional)", type="password")
            region = st.text_input("Region", value="us-east-1")
            values = {"access_key": access_key, "secret_key": secret_key, "session_token": session_token, "region": region}
        elif platform == "GCP":
            project_id = st.text_input("Project ID")
            service_account_json = st.text_area("Service account JSON", height=180)
            values = {"project_id": project_id, "service_account_json": service_account_json}
        elif platform == "Azure":
            tenant_id = st.text_input("Tenant ID")
            client_id = st.text_input("Client ID")
            client_secret = st.text_input("Client secret", type="password")
            subscription_id = st.text_input("Subscription ID")
            values = {"tenant_id": tenant_id, "client_id": client_id, "client_secret": client_secret, "subscription_id": subscription_id}
        else:
            token = st.text_input("DigitalOcean personal access token", type="password")
            values = {"token": token}
        submitted = st.form_submit_button("Connect and scan", type="primary", use_container_width=True)
    return values if submitted else None


def make_html(frame: pd.DataFrame) -> str:
    table = frame.to_html(index=False, escape=True, classes="results")
    return f"""<!doctype html><html><head><meta charset=\"utf-8\"><title>Cloud Audit Results</title>
    <style>body{{font-family:Arial,sans-serif;margin:28px;color:#172033}}h1{{margin-bottom:4px}}table{{border-collapse:collapse;width:100%;font-size:12px}}th{{background:#1c4e80;color:white}}th,td{{border:1px solid #cbd5e1;padding:8px;text-align:left;vertical-align:top}}td{{white-space:pre-wrap}}tr:nth-child(even){{background:#f8fafc}}</style>
    </head><body><h1>Cloud Audit Results</h1><p>Generated locally by Cloud Audit.</p>{table}</body></html>"""


try:
    catalog, parse_issues = load_catalog()
except Exception as exc:
    st.error(f"Unable to build control catalog: {exc}")
    st.stop()

platform = st.sidebar.selectbox("Cloud platform", ["AWS", "GCP", "Azure", "DigitalOcean"])
platform_controls = [control for control in catalog if control["platform"] == platform]
benchmarks = sorted({control["benchmark"] for control in platform_controls})
selected_benchmarks = st.sidebar.multiselect("Benchmarks in scope", benchmarks, default=benchmarks)
scoped_controls = [control for control in platform_controls if control["benchmark"] in selected_benchmarks]
st.sidebar.metric("Controls in scope", len(scoped_controls))
st.sidebar.caption("Credentials remain in the active session only and are never written to disk or exports.")

if parse_issues:
    st.warning("Some benchmark PDFs could not be parsed. Review the catalog build output before relying on results.")

left, right = st.columns([1, 2])
with left:
    st.subheader("Connection")
    credentials = credentials_form(platform)
with right:
    st.subheader("Controls in Scope")
    st.dataframe(pd.DataFrame(scoped_controls)[["control_id", "control_name", "assessment", "source_pdf"]], use_container_width=True, height=310, hide_index=True)

if credentials is not None:
    if not all(value.strip() for key, value in credentials.items() if key != "session_token"):
        st.error("Complete all required credential fields before scanning.")
    elif not scoped_controls:
        st.error("Select at least one benchmark.")
    else:
        try:
            with st.spinner("Collecting read-only cloud evidence and evaluating controls..."):
                results, connection = run_audit(platform, credentials, scoped_controls)
            st.session_state["results"] = results
            st.session_state["connection"] = connection
            st.success(connection)
        except Exception as exc:
            st.error(f"Connection or evidence collection failed: {exc}")

if results := st.session_state.get("results"):
    st.subheader("Results")
    frame = pd.DataFrame(results)
    summary = frame["Pass/Fail"].value_counts()
    cols = st.columns(3)
    for column, status in zip(cols, ["PASS", "FAIL", "NOT ASSESSED"]):
        column.metric(status.title(), int(summary.get(status, 0)))
    statuses = st.multiselect("Result status", ["PASS", "FAIL", "NOT ASSESSED"], default=["PASS", "FAIL", "NOT ASSESSED"])
    view = frame[frame["Pass/Fail"].isin(statuses)]
    display = view.copy()
    display.insert(0, "S.No.", range(1, len(display) + 1))
    st.dataframe(display, use_container_width=True, height=560, hide_index=True)
    csv = display.to_csv(index=False).encode("utf-8")
    html_report = make_html(display).encode("utf-8")
    export_a, export_b = st.columns(2)
    export_a.download_button("Export CSV", csv, "cloud_audit_results.csv", "text/csv", use_container_width=True)
    export_b.download_button("Export HTML", html_report, "cloud_audit_results.html", "text/html", use_container_width=True)
else:
    st.info("Choose a platform, select the applicable benchmark documents, and run a scan to produce results.")
