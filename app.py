import streamlit as st  
from rdflib import Graph, Namespace, Literal, URIRef  
import pandas as pd  
from datetime import date  
import plotly.express as px  
from streamlit_sortables import sort_items  
from pathlib import Path  
  
# ===== CONFIG =====  
RDF_FILE = "graph.ttl"  
# ==================  
  
# Namespaces  
CVE = Namespace("http://example.org/cve#")  
SOFT = Namespace("http://example.org/software#")  
  
# -------- RDF FUNCTIONS --------  
def load_graph():  
    g = Graph()  
    if Path(RDF_FILE).exists():  
        g.parse(RDF_FILE, format="turtle")  
    return g  
  
def extract_vulnerabilities(g):  
    data = []  
    for software, _, vuln in g.triples((None, CVE.possibleVulnerability, None)):  
        sw_name = g.value(software, SOFT.product) or software  
        sw_vendor = g.value(software, SOFT.vendor) or "Unknown"  
        sw_version = g.value(software, SOFT.version) or "Unknown"  
  
        cve_id = g.value(vuln, CVE.cveId) or vuln  
        severity = g.value(vuln, CVE.severity) or "N/A"  
        score = g.value(vuln, CVE.cvssScore) or "N/A"  
        date_identified = g.value(software, CVE.dateIdentified) or ""  
        status = g.value(software, CVE.status) or "Open"  
        date_resolved = g.value(software, CVE.dateResolved) or ""  
  
        data.append({  
            "CVE URI": str(vuln),  
            "Software URI": str(software),  
            "CVE ID": str(cve_id),  
            "Software": str(sw_name),  
            "Vendor": str(sw_vendor),  
            "Version": str(sw_version),  
            "Severity": str(severity),  
            "CVSS Score": str(score),  
            "Date Identified": str(date_identified),  
            "Date Resolved": str(date_resolved),  
            "Status": str(status)  
        })  
  
    # If no CVEs found, return empty DataFrame with columns  
    if not data:  
        return pd.DataFrame(columns=[  
            "CVE URI", "Software URI", "CVE ID", "Software", "Vendor", "Version",  
            "Severity", "CVSS Score", "Date Identified", "Date Resolved", "Status"  
        ])  
      
    return pd.DataFrame(data)  
  
def save_status_to_rdf(g, df):  
    for _, row in df.iterrows():  
        sw_uri = URIRef(row["Software URI"])  
        g.set((sw_uri, CVE.status, Literal(row["Status"])))  
        if row["Status"] == "Resolved" and row["Date Resolved"]:  
            g.set((sw_uri, CVE.dateResolved, Literal(row["Date Resolved"])))  
        if row["Date Identified"]:  
            g.set((sw_uri, CVE.dateIdentified, Literal(row["Date Identified"])))  
    g.serialize(RDF_FILE, format="turtle")  
  
# Auto-detect new CVEs and set defaults  
def detect_and_initialize_new_cves(df):  
    updated_df = df.copy()  
    for idx, row in updated_df.iterrows():  
        if not row["Date Identified"]:  
            updated_df.at[idx, "Date Identified"] = str(date.today())  
        if not row["Status"]:  
            updated_df.at[idx, "Status"] = "Open"  
    return updated_df  
  
# -------- UI FUNCTIONS --------  
def dashboard_view(df):  
    st.subheader("📋 CVE Table with Search & Filter")  
  
    if df.empty:  
        st.warning("⚠ No CVE data found in RDF file.")  
        return  
  
    # Filters  
    search_id = st.text_input("🔍 Search by CVE ID")  
    search_vendor = st.text_input("🏢 Search by Vendor")  
    severity_filter = st.multiselect(  
        "⚠ Filter by Severity",  
        sorted(df["Severity"].dropna().unique())  
    )  
  
    filtered_df = df.copy()  
    if search_id:  
        filtered_df = filtered_df[filtered_df["CVE ID"].str.contains(search_id, case=False, na=False)]  
    if search_vendor:  
        filtered_df = filtered_df[filtered_df["Vendor"].str.contains(search_vendor, case=False, na=False)]  
    if severity_filter:  
        filtered_df = filtered_df[filtered_df["Severity"].isin(severity_filter)]  
  
    edited_df = st.data_editor(  
        filtered_df,  
        num_rows="dynamic",  
        use_container_width=True,  
        key="cve_editor",  
        column_config={  
            "Status": st.column_config.SelectboxColumn("Status", options=["Open", "In Progress", "Resolved"])  
        }  
    )  
  
    if st.button("💾 Save Table Changes"):  
        g = load_graph()  
        save_status_to_rdf(g, edited_df)  
        st.success("Changes saved to RDF!")  
  
    # Charts  
    st.subheader("📊 Statistics")  
    col1, col2 = st.columns(2)  
  
    with col1:  
        severity_counts = df["Severity"].value_counts().reset_index()  
        severity_counts.columns = ["Severity", "Count"]  
        fig_sev = px.bar(severity_counts, x="Severity", y="Count", title="CVE Count by Severity")  
        st.plotly_chart(fig_sev, use_container_width=True)  
  
    with col2:  
        status_counts = df["Status"].value_counts().reset_index()  
        status_counts.columns = ["Status", "Count"]  
        fig_status = px.pie(status_counts, names="Status", values="Count", title="CVE Distribution by Status")  
        st.plotly_chart(fig_status, use_container_width=True)  
  
# Severity color mapping  
def severity_color(severity):  
    sev = str(severity).lower()  
    if "high" in sev or "critical" in sev:  
        return "#ff4d4d"  # red  
    elif "medium" in sev:  
        return "#ffa64d"  # orange  
    elif "low" in sev:  
        return "#85e085"  # green  
    else:  
        return "#d9d9d9"  # gray  
  
  
# -------- MAIN APP --------  
st.set_page_config(page_title="CVE Lifecycle Manager", layout="wide")  
st.title("🔐 CVE Lifecycle Management System")  
  
page = st.sidebar.radio("Navigate", ["📊 Dashboard"])  
  
# Load data  
g = load_graph()  
df = extract_vulnerabilities(g)  
df = detect_and_initialize_new_cves(df)  
  
if page == "📊 Dashboard":  
    dashboard_view(df)  