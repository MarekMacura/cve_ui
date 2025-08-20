from flask import Flask, render_template, request, jsonify  
from rdflib import Graph, Namespace, Literal  
from datetime import date  
from pathlib import Path  
import pandas as pd  
  
app = Flask(__name__)  
  
# ===== RDF CONFIG =====  
RDF_FILE = "graph.ttl"  
CVE = Namespace("http://example.org/cve#")  
SOFT = Namespace("http://example.org/software#")  
  
# ===== Helper =====  
def severity_color(severity):  
    sev = str(severity).lower()  
    if "critical" in sev:  
        return "danger"  
    elif "high" in sev:  
        return "warning"  
    elif "medium" in sev:  
        return "info"  
    elif "low" in sev:  
        return "success"  
    else:  
        return "secondary"  
  
def load_graph():  
    g = Graph()  
    if Path(RDF_FILE).exists():  
        g.parse(RDF_FILE, format="turtle")  
    return g  
  
# ===== Data Extraction =====  
def extract_vulnerabilities():  
    """  
    Extract only vulnerabilities linked to software via cve:possibleVulnerability.  
    Skip:  
      - Software URIs starting with http://example.org/cpe/  
      - Vulnerability URIs not starting with http://example.org/cve/  
    Always return DataFrame with expected columns to avoid KeyErrors.  
    """  
    g = load_graph()  
    data = []  
  
    for software, _, vuln in g.triples((None, CVE.possibleVulnerability, None)):  
  
        # Skip CPE software entries  
        if str(software).startswith("http://example.org/cpe/"):  
            continue  
  
        # Skip non-CVE vulnerability URIs  
        if not str(vuln).startswith("http://example.org/cve/"):  
            continue  
  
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
            "CVE ID": str(cve_id),  
            "Software": str(sw_name),  
            "Vendor": str(sw_vendor),  
            "Version": str(sw_version),  
            "Severity": str(severity),  
            "SeverityColor": severity_color(severity),  
            "CVSS Score": str(score),  
            "Date Identified": str(date_identified),  
            "Date Resolved": str(date_resolved),  
            "Status": str(status)  
        })  
  
    # Ensure DataFrame always has expected columns  
    columns = [  
        "CVE ID", "Software", "Vendor", "Version",  
        "Severity", "SeverityColor", "CVSS Score",  
        "Date Identified", "Date Resolved", "Status"  
    ]  
    return pd.DataFrame(data, columns=columns)  
  
# ===== Update RDF =====  
def save_status_to_rdf(cve_id, new_status):  
    g = load_graph()  
    for software, _, vuln in g.triples((None, CVE.possibleVulnerability, None)):  
  
        if str(software).startswith("http://example.org/cpe/"):  
            continue  
        if not str(vuln).startswith("http://example.org/cve/"):  
            continue  
  
        if str(g.value(vuln, CVE.cveId)) == cve_id:  
            g.set((software, CVE.status, Literal(new_status)))  
            today_str = str(date.today())  
            if new_status == "Resolved":  
                g.set((software, CVE.dateResolved, Literal(today_str)))  
            if not g.value(software, CVE.dateIdentified):  
                g.set((software, CVE.dateIdentified, Literal(today_str)))  
    g.serialize(RDF_FILE, format="turtle")  
  
# ===== Routes =====  
@app.route("/")  
def index():  
    df = extract_vulnerabilities()  
    statuses = ["Open", "In Progress", "Resolved"]  
  
    grouped = {  
        status: df[df["Status"] == status].to_dict(orient="records")  
        for status in statuses  
    }  
  
    return render_template("board.html",  
                           df=df.to_dict(orient="records"),  
                           grouped=grouped,  
                           statuses=statuses)  
  
@app.route("/update_status", methods=["POST"])  
def update_status():  
    data = request.json  
    cve_id = data.get("cve_id")  
    status = data.get("status")  
    if cve_id and status:  
        save_status_to_rdf(cve_id, status)  
        return jsonify({"success": True})  
    return jsonify({"success": False}), 400  
  
if __name__ == "__main__":  
    app.run(debug=True)  
