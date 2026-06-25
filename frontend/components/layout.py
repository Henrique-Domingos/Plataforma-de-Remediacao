import datetime
import streamlit as st
from streamlit_autorefresh import st_autorefresh

from backend.utils.logger import setup_logger
from frontend.services.ad_data_service import ADDataService
from backend.controllers.scan_controller import ScanController
from backend.utils.scheduler import agendar_scan

logger = setup_logger("FrontendLayout")

def init_styles():
    """Injeta os estilos CSS globais para a personalização da interface escura."""
    st.markdown("""
    <style>
    .block-container { padding-top: 2rem !important; padding-bottom: 2rem !important; max-width: 95% !important; }
    [data-testid="stMetric"] { background-color: #111827; border: 1px solid #1e293b; padding: 15px 20px; border-radius: 6px; box-shadow: 0 4px 6px -1px rgba(0,0,0,0.2); }
    [data-testid="stMetricLabel"] { color: #64748b !important; font-size: 13px !important; text-transform: uppercase; font-weight: 600; letter-spacing: 0.5px; }
    [data-testid="stMetricValue"] { color: #f8fafc !important; font-size: 28px !important; font-weight: 700; }
    [data-testid="stExpander"] { border: 1px solid #1e293b !important; background-color: #111827 !important; border-radius: 6px !important; }
    [data-testid="stExpander"] details summary { font-weight: 600 !important; transition: all 0.2s ease !important; }
    [data-testid="stExpander"] details summary:hover, [data-testid="stExpander"] details summary:hover * { color: #3b82f6 !important; }
    .badge { padding: 4px 10px; border-radius: 4px; font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.5px; display: inline-block; }
    .badge-critical { background-color: rgba(220, 38, 38, 0.15); color: #ef4444; border: 1px solid rgba(220, 38, 38, 0.3); }
    .badge-high     { background-color: rgba(234, 88, 12, 0.15); color: #f97316; border: 1px solid rgba(234, 88, 12, 0.3); }
    .badge-medium   { background-color: rgba(202, 138, 4, 0.15);  color: #eab308; border: 1px solid rgba(202, 138, 4, 0.3); }
    .badge-low      { background-color: rgba(22, 163, 74, 0.15);  color: #22c55e; border: 1px solid rgba(22, 163, 74, 0.3); }
    .badge-info     { background-color: rgba(37, 99, 235, 0.15); color: #3b82f6; border: 1px solid rgba(37, 99, 235, 0.3); }
    .stCodeBlock { background-color: #070B12 !important; border: 1px solid #1e293b !important; border-radius: 4px !important; }
    .status-pending { color: #f59e0b; font-weight: 500; font-size: 13px; text-align: center; letter-spacing: 0.5px; }
    .status-remediated { color: #10b981; font-weight: 500; font-size: 13px; text-align: center; letter-spacing: 0.5px; }
    iframe[title="streamlit_autorefresh.st_autorefresh"] { display: none !important; height: 0px !important; width: 0px !important; margin: 0px !important; padding: 0px !important; }
    [data-testid="StyledFullScreenButton"] { display: none !important; }
    h1 a, h2 a, h3 a, h4 a, h5 a, h6 a { display: none !important; visibility: hidden !important; opacity: 0 !important; width: 0 !important; height: 0 !important; }
    [data-testid="stHeaderActionElements"] { display: none !important; }
    
    /* Custom Links transformados visualmente em abas de conteúdo */
    [data-testid="stPageLink-NavLink"] {
        background-color: #111827;
        border: 1px solid #1e293b;
        border-radius: 6px;
        text-align: center;
        padding: 10px;
        transition: all 0.2s ease;
    }
    [data-testid="stPageLink-NavLink"]:hover {
        border-color: #3b82f6;
        background-color: #1e293b;
    }
    </style>
    """, unsafe_allow_html=True)

def render_sidebar():
    """Renderiza a barra lateral com comandos administrativos."""
    with st.sidebar:
        st.title("PTRAD-Alpha")
        st.caption("AD Auto-Remediation")
        st.markdown("---")
        
        user = st.session_state.get('logged_in_user', 'Unknown')
        st.write(f"**Operator:** `{user}`")
        st.markdown("---")
        
        if st.button("INITIATE SCAN", width='stretch', type="primary"):
            logger.warning(f"User '{user}' executing FULL AD SCAN.")
            with st.status("Analyzing Active Directory Misconfigurations...", expanded=True) as status:
                ScanController().run_full_scan()
                status.update(label="Scan completed successfully!", state="complete", expanded=False)
            logger.info("Full AD Scan completed successfully.")
            st.rerun()

        with st.expander("Schedule Auto-Scan", expanded=False):
            with st.form("form_agendamento"):
                tipo_agendamento = st.radio("Frequency of Auto-Scan", options=["Daily", "Once"], horizontal=True)
                hora_escolhida = st.time_input("Select Time", value=datetime.time(2, 0))
                if st.form_submit_button("Save schedule", width='stretch'):
                    hora_formatada = hora_escolhida.strftime("%H:%M")
                    with st.spinner("Saving on Windows Task Scheduler..."):
                        sucesso, mensagem = agendar_scan(tipo_agendamento, hora_formatada)
                        if sucesso: st.success(f"Scheduled: {hora_formatada} ({tipo_agendamento})")
                        else: st.error(mensagem)

        report_json = ADDataService.get_report_raw()
        if report_json:
            st.download_button(
                label="Export Full Findings Report",
                data=report_json, file_name="reports.json", mime="application/json", width='stretch',
                on_click=lambda: logger.info(f"User '{user}' exported the JSON Report.")
            )

        st.markdown("---")
        st_autorefresh(interval=60000, limit=None, key="ad_dashboard_refresh")
        st.markdown("<br><br><br><br><br>", unsafe_allow_html=True)
        if st.button("Logout", width='stretch'):
            logger.info(f"User '{user}' logged out.")
            st.session_state.authenticated = False
            st.session_state.logged_in_user = None
            st.rerun()