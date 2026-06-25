import streamlit as st
import pandas as pd

from frontend.services.ad_data_service import ADDataService
from frontend.components.findings_view import render_finding_cards
from frontend.components.metrics_view import render_dashboard_header 
from backend.controllers.remediation_controller import RemediationController

def load_data_and_enforce_schema():
    """Garante a higienização dos dados vindos do repositório antes da renderização."""
    df = ADDataService.get_scan_results()
    if not df.empty:
        if "status" not in df.columns: df["status"] = "open"
        if "backup_path" not in df.columns: df["backup_path"] = None
        if "resolved_at" not in df.columns: df["resolved_at"] = None
    return df

def view_open_findings():
    """Página: Vulnerabilidades Ativas (Aguardando Aprovação Humanos)."""
    st.title("Active Directory Misconfigurations Dashboard")
    df = load_data_and_enforce_schema()
    logs_content = ADDataService.get_system_logs(lines=15)
    df_open = df[df["status"] == "open"] if not df.empty else pd.DataFrame()
    
    if df_open.empty:
        st.markdown("### System Logs")
        st.code(logs_content, language="log")
        if st.button("Refresh Logs", key="ref_empty", width="stretch"): st.rerun()
        render_custom_navigation()
        st.info("No active misconfigurations. Run a scan or check other panels!")
        return

    render_dashboard_header(df_open, logs_content)
    render_custom_navigation()
    st.subheader("Scan Results & Remediation Approval")
    
    f_col1, f_col2, f_col3 = st.columns([2, 1, 2])
    with f_col1: sel_sev = st.multiselect("Severity", ["Critical", "High", "Medium", "Low", "Info"], default=["Critical", "High","Medium", "Low", "Info"])
    with f_col2: sel_host = st.multiselect("Detected on", list(df_open['detected_on'].unique()) if 'detected_on' in df_open.columns else [])
    with f_col3: sel_type = st.multiselect("Type", list(df_open['type'].unique()) if 'type' in df_open.columns else [])

    df_view = df_open[df_open['severity'].isin(sel_sev)]
    if sel_host and 'detected_on' in df_open.columns: df_view = df_view[df_view['detected_on'].isin(sel_host)]
    if sel_type and 'type' in df_open.columns: df_view = df_view[df_view['type'].isin(sel_type)]

    render_finding_cards(df_view, RemediationController(), page="open")

def view_accepted_risks():
    """Página: Gestão de Exceções e Política de Riscos Aceites."""
    st.title("Accepted Risks")
    df = load_data_and_enforce_schema()
    df_accepted = df[df["status"] == "risk_accepted"] if not df.empty else pd.DataFrame()
    
    if df_accepted.empty:
        render_custom_navigation()
        st.info("No accepted risks. All detected vulnerabilities are active or resolved.")
        return

    ac_col1, ac_col2, ac_col3 = st.columns(3)
    with ac_col1: st.metric("Total Accepted Risks", len(df_accepted))
    with ac_col2: st.metric("Critical Risks", len(df_accepted[df_accepted["severity"] == "Critical"]))
    with ac_col3: st.metric("High Risks", len(df_accepted[df_accepted["severity"] == "High"]))

    render_custom_navigation()

    fa_col1, fa_col2 = st.columns(2)
    with fa_col1: sel_sev_ac = st.multiselect("Severity", ["Critical", "High", "Medium", "Low", "Info"], default=["Critical", "High","Medium", "Low", "Info"])
    with fa_col2: sel_host_ac = st.multiselect("Detected on", list(df_accepted['detected_on'].unique()) if 'detected_on' in df_accepted.columns else [])

    df_view_ac = df_accepted[df_accepted['severity'].isin(sel_sev_ac)]
    if sel_host_ac and 'detected_on' in df_accepted.columns: df_view_ac = df_view_ac[df_view_ac['detected_on'].isin(sel_host_ac)]

    render_finding_cards(df_view_ac, RemediationController(), page="accepted")

def view_history():
    """Página: Histórico de Alterações e Rollback Operacional."""
    st.title("Remediation History & Systems Rollback")
    df = load_data_and_enforce_schema()
    df_closed = df[df["status"] == "closed"] if not df.empty else pd.DataFrame()
    
    if df_closed.empty:
        render_custom_navigation()
        st.info("No remediation history recorded yet.")
        return

    cl_col1, cl_col2, cl_col3 = st.columns(3)
    with cl_col1: st.metric("Resolved Misconfigurations", len(df_closed))
    with cl_col2: st.metric("Safety Backups Available", len(df_closed[df_closed["backup_path"].notna()]))
    with cl_col3: st.metric("Security Compliance Index", "100%")

    render_custom_navigation() 

    st.subheader("Remediation Log")
    
    fh_col1, fh_col2 = st.columns(2)
    with fh_col1: sel_sev_cl = st.multiselect("Severity", ["Critical", "High", "Medium", "Low", "Info"], default=["Critical", "High","Medium", "Low", "Info"])
    with fh_col2: sel_host_cl = st.multiselect("Detected on", list(df_closed['detected_on'].unique()) if 'detected_on' in df_closed.columns else [])

    df_view_cl = df_closed[df_closed['severity'].isin(sel_sev_cl)]
    if sel_host_cl and 'detected_on' in df_closed.columns: df_view_cl = df_view_cl[df_view_cl['detected_on'].isin(sel_host_cl)]

    render_finding_cards(df_view_cl, RemediationController(), page="closed")

# Instanciação estrita dos objetos st.Page expostos para o router
page_open = st.Page(view_open_findings, title="Open Findings", default=True)
page_risks = st.Page(view_accepted_risks, title="Accepted Risks")
page_history = st.Page(view_history, title="Remediation History")

def render_custom_navigation():
    """Gera o bloco visual de abas no meio do ecrã principal através de st.page_link."""
    st.markdown("<br>", unsafe_allow_html=True)
    nav_col1, nav_col2, nav_col3 = st.columns(3)
    
    with nav_col1:
        st.page_link(page_open, label="Open Findings", width='stretch')
    with nav_col2:
        st.page_link(page_risks, label="Accepted Risks", width='stretch')
    with nav_col3:
        st.page_link(page_history, label="Remediation History", width='stretch')
        
    st.markdown("---")