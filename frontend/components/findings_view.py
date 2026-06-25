import streamlit as st
import pandas as pd
import math
import os
from backend.utils.logger import setup_logger
from frontend.services.ad_data_service import ADDataService

# 1. Inicializar o logger para a interface
logger = setup_logger("FrontendUI")

def render_finding_cards(df_view: pd.DataFrame, remediation_ctrl, page:str="open"):
    """Renderiza a lista de vulnerabilidades com paginação tipo Google no fundo."""
    if df_view.empty:
        st.warning("No findings matching the current filters.")
        return

    ITEMS_PER_PAGE = 20
    total_pages = math.ceil(len(df_view) / ITEMS_PER_PAGE)
    
    if 'current_page' not in st.session_state:
        st.session_state.current_page = 1

    if st.session_state.current_page > total_pages:
        st.session_state.current_page = 1
        
    current_page = st.session_state.current_page

    start_idx = (current_page - 1) * ITEMS_PER_PAGE
    end_idx = start_idx + ITEMS_PER_PAGE
    
    df_page = df_view.iloc[start_idx:end_idx]
    
    st.caption(f"Showing findings {start_idx + 1} to {min(end_idx, len(df_view))} of {len(df_view)}")

    for idx, vuln in df_page.iterrows():
        v_id = vuln.get('id', str(idx))
        unique_key = f"{v_id}_{idx}"
        v_sev = vuln.get('severity', 'Info')
        v_class = f"badge-{v_sev.lower()}"
        
        with st.expander(f"[{v_sev.upper()}] {vuln.get('type', 'Unknown')} | Target: {vuln.get('affected_object', 'N/A')}"):
            info_col, action_col = st.columns([3, 1])
            
            with info_col:
                st.markdown(f"<span class='badge {v_class}'>{v_sev}</span>", unsafe_allow_html=True)
                st.markdown(f"<br>**Description:** {vuln.get('description', 'N/A')}", unsafe_allow_html=True)
                st.info(f"**Technical Evidence:** {vuln.get('details', 'N/A')}")
            
            with action_col:
                _render_action_buttons(unique_key, v_id, remediation_ctrl, vuln)

    if total_pages > 1:
        st.markdown("<br>", unsafe_allow_html=True)
        _render_google_pagination(total_pages, current_page)


def _render_google_pagination(total_pages: int, current: int):
    """Gera os botões de paginação dinâmicos no fundo da página."""
    window_size = 5
    start_page = max(1, current - window_size // 2)
    end_page = min(total_pages, start_page + window_size - 1)
    
    if end_page - start_page + 1 < window_size:
        start_page = max(1, end_page - window_size + 1)
        
    num_cols = (end_page - start_page + 1) + 2
    _ , *btn_cols, _ = st.columns([2] + [1]*num_cols + [2])
    
    def set_page(p):
        logger.info(f"User navigated to findings page {p}")
        st.session_state.current_page = p

    with btn_cols[0]:
        st.button("❮ Prev", disabled=(current == 1), on_click=set_page, args=(current - 1,), width='stretch')
        
    for i, page_num in enumerate(range(start_page, end_page + 1)):
        with btn_cols[i + 1]:
            btn_type = "primary" if page_num == current else "secondary"
            st.button(str(page_num), key=f"page_btn_{page_num}", type=btn_type, on_click=set_page, args=(page_num,), width='stretch')
            
    with btn_cols[-1]:
        st.button("Next ❯", disabled=(current == total_pages), on_click=set_page, args=(current + 1,), width='stretch')


def _render_action_buttons(unique_key, v_id, remediation_ctrl, vuln):
    vuln_type = vuln.get('type', 'Unknown')
    status = vuln.get('status', 'open')
    
    if status == "open":
        st.markdown("<div class='status-pending'>AWAITING APPROVAL</div>", unsafe_allow_html=True)
        
        if vuln_type == "AD CS Hosted on DC":
            st.warning("Requires manual remediation.")
            st.button("EXECUTE REMEDIATION", key=f"fix_{unique_key}", disabled=True)
        else:
            approve = st.checkbox("I authorize this modification", key=f"chk_{unique_key}")
            
            # Executar Remediação
            if st.button("EXECUTE REMEDIATION", key=f"fix_{unique_key}", disabled=not approve, type="primary", width='stretch'):
                logger.info(f"User approved and triggered REMEDIATION for finding ID: {v_id}")
                with st.spinner("Applying fix..."):
                    success, msg = remediation_ctrl.remediate(finding_id=v_id, user_approved=True)
                    if success:
                        logger.info(f"UI updated: Remediation successful for ID: {v_id}")
                        st.toast(f"Success: {msg}")
                        st.rerun()
                    else:
                        logger.error(f"UI updated: Remediation FAILED for ID: {v_id}. Reason: {msg}")
                        st.error(f"Execution Failed: {msg}")
            
            # Aceitar Risco
            if st.button("ACCEPT RISK", key=f"accept_{unique_key}", type="secondary", width='stretch'):
                logger.warning(f"User marked finding ID {v_id} as ACCEPTED RISK")
                success = ADDataService.update_finding_status(v_id, "risk_accepted")
                if success:
                    st.toast("Finding marked as accepted risk.")
                    st.rerun()
                else:
                    st.error("Failed to accept risk.")
                    
    elif status == "risk_accepted":
        st.markdown("<div class='status-pending' style='color: #a8a29e;'>RISK ACCEPTED</div>", unsafe_allow_html=True)
        
        if st.button("RE-OPEN FINDING", key=f"reopen_{unique_key}", type="primary", width='stretch'):
            logger.warning(f"User re-opened finding ID: {v_id}")
            success = ADDataService.update_finding_status(v_id, "open")
            if success:
                st.toast("Finding returned to active pool.")
                st.rerun()
            else:
                st.error("Failed to re-open finding.")
                
    elif status == "closed":
        st.markdown("<div class='status-remediated'>OBJECT SECURED</div>", unsafe_allow_html=True)
        
        backup_path = vuln.get("backup_path")
        backup_name = os.path.basename(backup_path) if backup_path else "N/A"
        
        st.markdown(f"<small>**Backup:** `{backup_name}`</small>", unsafe_allow_html=True)
        
        if st.button("ROLLBACK", key=f"rb_{unique_key}", type="secondary", width='stretch'):
            logger.warning(f"User triggered ROLLBACK for finding ID: {v_id}")
            with st.spinner("Restoring state from safety backup..."):
                rb_ok, rb_msg = remediation_ctrl.rollback(v_id)
                if rb_ok:
                    logger.info(f"UI updated: Rollback successful for ID: {v_id}")
                    st.toast("Object restored to original vulnerable state.")
                    st.rerun()
                else:
                    logger.error(f"UI updated: Rollback FAILED for ID: {v_id}. Reason: {rb_msg}")
                    st.error(f"Rollback Error: {rb_msg}")
