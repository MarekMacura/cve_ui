import dash  
from dash import html, dcc, Input, Output, State, ALL  
import dash_bootstrap_components as dbc  
import pandas as pd  
from rdflib import Graph, Namespace, Literal  
from datetime import date  
from pathlib import Path  
  
# ===== CONFIG =====  
RDF_FILE = "vulnerabilities.ttl"  
APP_TITLE = "CVE Lifecycle Management Portal"  
APP_VERSION = "v3.6-nodrag-search"  
  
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
    return pd.DataFrame(data)  
  
def save_status_to_rdf(df):  
    g = load_graph()  
    for _, row in df.iterrows():  
        for software, _, vuln in g.triples((None, CVE.possibleVulnerability, None)):  
            if str(g.value(vuln, CVE.cveId)) == row["CVE ID"]:  
                g.set((software, CVE.status, Literal(row["Status"])))  
                if row["Status"] == "Resolved" and row["Date Resolved"]:  
                    g.set((software, CVE.dateResolved, Literal(row["Date Resolved"])))  
                if row["Date Identified"]:  
                    g.set((software, CVE.dateIdentified, Literal(row["Date Identified"])))  
    g.serialize(RDF_FILE, format="turtle")  
  
# -------- INITIAL DATA --------  
df_global = extract_vulnerabilities(load_graph())  
  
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
  
# -------- DASH APP --------  
app = dash.Dash(__name__, external_stylesheets=[dbc.themes.FLATLY])  
app.title = APP_TITLE  
  
app.layout = dbc.Container(fluid=True, children=[  
    dbc.NavbarSimple(  
        brand=f"{APP_TITLE} ({APP_VERSION})",  
        brand_href="#",  
        color="primary",  
        dark=True,  
    ),  
    html.Br(),  
    dcc.Tabs(id="tabs", value="tab-scrum", children=[  
        dcc.Tab(label="🗂 Scrum Board", value="tab-scrum"),  
    ]),  
    html.Div(id="tab-content"),  
    dcc.Store(id="df-store", data=df_global.to_dict("records")),  
    html.Div(id="autosave-msg", style={"color": "green", "marginTop": "10px"})  
])  
  
# -------- RENDER SCRUM BOARD --------  
@app.callback(Output("tab-content", "children"), Input("df-store", "data"))  
def render_scrum(df_data):  
    return html.Div([  
        dbc.Input(id="scrum-search", type="text", placeholder="🔍 Search CVE ID...", debounce=True, style={"marginBottom": "15px"}),  
        html.Div(id="scrum-board")  
    ])  
  
# -------- UPDATE BOARD WHEN SEARCH CHANGES --------  
@app.callback(Output("scrum-board", "children"), Input("scrum-search", "value"), State("df-store", "data"))  
def update_scrum_board(search_value, df_data):  
    df = pd.DataFrame(df_data)  
    statuses = ["Open", "In Progress", "Resolved"]  
    search_value = (search_value or "").strip().lower()  
  
    columns = []  
    for status in statuses:  
        cards = []  
        for _, row in df[df["Status"] == status].iterrows():  
            highlight = search_value and search_value in row["CVE ID"].lower()  
            cards.append(  
                dbc.Card(  
                    dbc.CardBody([  
                        html.H6(row["CVE ID"]),  
                        dbc.Badge(row["Severity"], color=severity_color(row["Severity"]), className="me-2"),  
                        html.Div(f"Vendor: {row['Vendor']}"),  
                        html.Div(f"Version: {row['Version']}"),  
                        html.Div(f"CVSS: {row['CVSS Score']}"),  
                        dcc.Dropdown(  
                            id={"type": "status-dropdown", "cve_id": row["CVE ID"]},  
                            options=[{"label": s, "value": s} for s in statuses],  
                            value=row["Status"],  
                            clearable=False  
                        )  
                    ]),  
                    style={  
                        "marginBottom": "10px",  
                        "backgroundColor": "#fff3cd" if highlight else "white",  
                        "border": "3px solid orange" if highlight else "1px solid #ccc"  
                    }  
                )  
            )  
        columns.append(  
            dbc.Col([  
                html.H5(status),  
                html.Div(cards)  
            ], md=4)  
        )  
  
    return dbc.Row(columns)  
  
# -------- AUTO-SAVE ON STATUS CHANGE --------  
@app.callback(  
    Output("df-store", "data"),  
    Output("autosave-msg", "children"),  
    Input({"type": "status-dropdown", "cve_id": ALL}, "value"),  
    State({"type": "status-dropdown", "cve_id": ALL}, "id"),  
    State("df-store", "data"),  
    prevent_initial_call=True  
)  
def auto_save_status(new_statuses, ids, df_data):  
    df = pd.DataFrame(df_data)  
    for status, id_dict in zip(new_statuses, ids):  
        cve_id = id_dict["cve_id"]  
        df.loc[df["CVE ID"] == cve_id, "Status"] = status  
        if status == "Resolved":  
            df.loc[df["CVE ID"] == cve_id, "Date Resolved"] = str(date.today())  
        if not df.loc[df["CVE ID"] == cve_id, "Date Identified"].values[0]:  
            df.loc[df["CVE ID"] == cve_id, "Date Identified"] = str(date.today())  
    save_status_to_rdf(df)  
    return df.to_dict("records"), "✅ Auto-saved"  
  
# -------- MAIN --------  
if __name__ == "__main__":  
    app.run(debug=True)  
